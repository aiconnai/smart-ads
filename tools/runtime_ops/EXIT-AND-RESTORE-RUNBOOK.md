# Runbook de Restauração e Saída PostgreSQL 18 (NON-PRODUCTION)

Este documento descreve o procedimento portátil para os ensaios `R-01`, `R-04`, `R-05`, `R-06`, `R-07` e `A-19` da `ADR-0002` §§3.7, 6, 7.5 e 9, em ambiente descartável com `effect_authorized: false` (`NON-PRODUCTION`).

> Este runbook não cria infraestrutura de produção, não contém credenciais e não autoriza efeitos externos (`effect_authorized: false`).

## Pré-requisitos e Princípios

1. Origem e destino executam PostgreSQL 18 sem extensões proprietárias e sem recursos exclusivos de fornecedor.
2. Nenhuma escrita de `d4_runtime`, `catalog_runtime` ou `provider_runtime` pode permanecer ativa durante a janela de corte (`ADR-0002` §7.5).
3. Antes da captura no banco de origem:
   - Drene os executores de provedor e execute `ReservationLedger.recover(include_unclaimed=True)` sob trava exclusiva.
   - Confirme ausência de `intent` pendente no catálogo via `DurableCatalogTransactionService.reconcile()`.

## Eventos `ledger_event` na Mesma Transação

1. Instale `ledger_event` em um schema próprio com `install_ledger_event_schema(...)`. Não o instale no schema de outro runtime: `compute_schema_inventory(...)` recusa tabelas fora do inventário de cada `runtime_kind`.
2. Conceda ao papel de cada runtime `USAGE` nesse schema e `SELECT, INSERT` na tabela. Não conceda `UPDATE`, `DELETE` nem `TRUNCATE`.
3. Construa o gravador com `make_in_tx_event_recorder(schema_name=...)` e injete-o como `tx_event_recorder` no catálogo e no provedor. Evento e transição confirmam ou são desfeitos juntos.
4. Injete `make_tx_retryable_failure_observer(sink, observed_at_utc=...)` como `retryable_failure_observer`, um por thread. Cada aborto `40001` ou `40P01` emite `tx_retryable_failure_total`. Nenhum runtime repete a transação nem o efeito externo.
5. `append_ledger_event_in_tx(...)` recusa conexão fora de transação aberta. A trava da cadeia serializa os gravadores até o `COMMIT`: mantenha essas transações curtas e grave o evento por último.
6. Um schema `ledger_event` criado antes do tipo `catalog_publication_pinned` recusa esse evento e falha em `verify_ledger_event_schema(...)`. Antes de ligar o gravador do catálogo, execute `upgrade_ledger_event_schema(...)`, conforme a seção seguinte. Não reinstale o schema: uma cadeia nova ficaria atrás da âncora externa assinada.

`append_ledger_event(...)` continua disponível para eventos avulsos, em transação própria.

### Atualização de uma Cadeia `ledger_event` Existente

1. Execute `upgrade_ledger_event_schema(connect)` com o papel dono da tabela e `search_path` no schema de `ledger_event`. O papel de runtime, com apenas `SELECT, INSERT`, não consegue alterar a tabela.
2. A função troca somente a restrição `CHECK` de `event_type`, em uma única transação. Linhas, sequências, digests, gatilhos e permissões não mudam, e a âncora externa assinada continua válida.
3. O retorno `True` indica que o schema foi atualizado; `False`, que já estava atual. Repetir a chamada é seguro.
4. Colunas, gatilhos ou restrições diferentes do esquema anterior e do atual causam `LedgerEventError`, sem alteração. Investigue a divergência; não corrija a tabela manualmente.
5. A troca exige trava exclusiva da tabela e desiste após 5 s de espera. Drene os gravadores e aguarde o fim de qualquer `pg_dump` antes de executá-la.
6. Depois, execute `verify_ledger_event_schema(...)`, `export_ledger_events(...)` e `verify_restored_against_external_anchor(...)`.

Linhas antigas cujo `entity_ref` contém caracteres de controle, como `U+007F`, continuam exportáveis e verificáveis pelo digest original. Eventos novos com esses caracteres são recusados.

## Bootstrap de Papéis no Destino (`D4`)

Em um cluster PostgreSQL 18 de destino novo, aplique uma vez os papéis de grupo (`NOLOGIN`, sem superusuário) apontando explicitamente para o DSN administrativo do cluster de destino (`$TARGET_ADMIN_DSN`):

```sh
psql -X -1 -v ON_ERROR_STOP=1 --dbname="$TARGET_ADMIN_DSN" -f tools/d4_runtime/sql/000_roles.sql
```

Em clusters PostgreSQL 18 gerenciados onde o usuário administrativo possui `CREATEROLE` sem `SUPERUSER`, conceda ao próprio papel executor os três papéis de grupo antes de aplicar `tools/d4_runtime/sql/001_schema.sql` e `002_decomposition_head.sql` (`SET ROLE smart_ads_d4_owner`):

```sql
GRANT smart_ads_d4_owner, smart_ads_d4_runtime, smart_ads_d4_admin TO CURRENT_USER;
```

Provisione no destino papéis `LOGIN` dedicados com credenciais gerenciadas via cofre/gerenciador externo (sem embutir segredos no repositório), concedendo `smart_ads_d4_runtime` ao papel de runtime e `smart_ads_d4_admin` ao papel administrativo:

```sql
CREATE ROLE <app_d4_runtime_login> LOGIN;
GRANT smart_ads_d4_runtime TO <app_d4_runtime_login>;
CREATE ROLE <app_d4_admin_login> LOGIN;
GRANT smart_ads_d4_admin TO <app_d4_admin_login>;
```

Nunca conceda `smart_ads_d4_owner` ou `SUPERUSER` aos papéis `LOGIN` de aplicação. Crie o banco de destino vazio com encoding `UTF8`.

## Extração e Restauração Portáteis (`R-01` / `R-07`)

1. Registre a identidade do cluster de origem e de destino com `read_pg_system_identifier(...)` e meça o RTO entre o início da extração e a conclusão da verificação pós-restauração (`R-07`).
2. Calcule o inventário canônico antes do corte em cada schema com `compute_schema_inventory(connect, runtime_kind=..., schema_name=...)` para `"d4"`, `"catalog"`, `"provider"`, `"ledger_event"` e `"mcp"` (ponteiro servido e histórico).
3. Execute `pg_dump` e `pg_restore` em formato personalizado (`--format=custom`), apenas SQL padrão e restauração em transação única (`--single-transaction`):
   - **D4 (`smart_ads_d4`, preservando donos e `GRANT` dos papéis):**
     ```sh
     pg_dump --format=custom --strict-names --schema=smart_ads_d4 --dbname="$SOURCE_DSN" \
       | pg_restore --format=custom --single-transaction --exit-on-error --dbname="$TARGET_DSN"
     ```
   - **Catálogo, Provedor, `ledger_event` e `mcp` (portáveis, sem vínculo com nomes de papel de origem; execute uma vez por schema, com `$SCHEMA` igual ao nome de cada um dos quatro):**
     ```sh
     pg_dump --format=custom --strict-names --no-owner --no-privileges --schema="$SCHEMA" --dbname="$SOURCE_DSN" \
       | pg_restore --format=custom --single-transaction --exit-on-error --no-owner --no-privileges --dbname="$TARGET_DSN"
     ```

## Verificação Pós-Restauração (`R-01`, `R-05`, `R-06`, `R-07`)

1. **Paridade por tabela e digest:** execute `compute_schema_inventory(...)` no banco restaurado e confirme igualdade exata de contagens e digests via `verify_inventory_parity(...)` (com `ORDER BY ... COLLATE "C"` nas chaves textuais). Para `runtime_kind="d4"`, use papel de inspeção com leitura da tabela (`pg_read_all_data` ou superusuário administrativo), pois `smart_ads_d4_runtime` e `smart_ads_d4_admin` não possuem `SELECT` direto em `smart_ads_d4.installation`.
2. **D4 (`verify_d4_post_restore`):** abra `open_protected_runtime(...)` usando os pins verificados e confirme `head`, `floor` e `observe_coherent_state_and_clock()`, além de validar que gatilhos de proteção seguem ativos.
3. **Catálogo × Object Store (`R-06` / `verify_catalog_post_restore`):** confirme `verify_ledger()`, `reconcile().status == "clean"`, igualdade de `committed_cuts` e `observe_publication(cut_id=...)` sobre o object store imutável após a restauração.
4. **Provedor (`verify_provider_post_restore`):** valide `ReservationLedger.from_connection_factory(...)` (triggers e esquema intactos via `verify_pg_schema`), integridade das linhas `consumed`, `in_doubt` e `reserved`, e bloqueio de reuso de nonces.
5. **Cadeia `ledger_event` (`verify_ledger_event_schema` / `export_ledger_events`):** se a origem usava o esquema anterior, execute antes `upgrade_ledger_event_schema(...)` no destino. Em seguida, valide a integridade de esquema/gatilhos e a verificação de digests da tabela `ledger_event` restaurada.
6. **Relatório estruturado:** emita `build_restore_drill_report(...)` e verifique seu JSON canônico (`canonical_json()`), livre de credenciais ou DSNs. São aceitos `R-01` a `R-07` e `F-01` a `F-03`. Um ensaio `passed` exige `rto_ms` de até 1.800.000 (30 min); `rpo_seconds`, quando informado, não pode passar de 300 (5 min) em nenhum ensaio `passed`; `R-03` exige que ele tenha sido medido. Registre com `status="failed"` o ensaio que estourar esses limites; a paridade e as verificações continuam obrigatórias.

## Quarentena e Troca de Pins Antes de Reabrir Escritas (`ADR-0002` §§3.7 e 7.5)

Após restaurar para outra instância ou ponto no tempo:

1. **Troque os pins e verifique âncoras externas (`R-05`):** confirme com `verify_restored_against_external_anchor(...)` que o head do catálogo, o floor do D4 e a cadeia `ledger_event` no banco restaurado não regrediram atrás da âncora externa assinada mais recente (incluindo prova de ancestralidade quando o banco estiver à frente da âncora).
2. **Abra quarentena de restauração (`R-04` / §3.7):** enquanto os executores estiverem drenados, registre `ReservationLedger.enter_restoration_quarantine(...)` com o instante restaurado, o fim estimado do intervalo perdido e os pares `(nonce, authorization_digest | None)` derivados de `diff_external_export(...)` (por exemplo `[(n, None) for n in diff.lost_window_nonces]`). Durante a quarentena ativa, toda nova reserva e toda transição de avanço sobre reservas existentes falham fechado.
3. **Reconcilie e suspenda com assinatura:** somente levante a quarentena via `ReservationLedger.lift_restoration_quarantine(...)` apresentando um `SignedReconciliation` verificado (`ReconciliationVerifierPort`). Qualquer autorização emitida com janela sobreposta ao intervalo perdido permanece permanentemente bloqueada, mesmo com exportação incompleta (`export_complete=False`), exigindo nova autorização humana e nonce inédito.
4. **Emita telemetria redigida (`A-19` / §6):** colete o estado pós-restauração com `collect_pg_observability_snapshot(...)` garantindo ausência de credenciais, payloads ou identificadores privados de campanha/tenant, mantendo `effect_authorized: false`.
