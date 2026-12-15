# Runbook de Restauração e Saída PostgreSQL 18 (NON-PRODUCTION)

Este documento descreve o procedimento portátil para os ensaios `R-01`, `R-04`, `R-05`, `R-06`, `R-07` e `A-19` da `ADR-0002` §§3.7, 6, 7.5 e 9, em ambiente descartável com `effect_authorized: false` (`NON-PRODUCTION`).

> Este runbook não cria infraestrutura de produção, não contém credenciais e não autoriza efeitos externos (`effect_authorized: false`).

## Pré-requisitos e Princípios

1. Origem e destino executam PostgreSQL 18 sem extensões proprietárias e sem recursos exclusivos de fornecedor.
2. Nenhuma escrita de `d4_runtime`, `catalog_runtime` ou `provider_runtime` pode permanecer ativa durante a janela de corte (`ADR-0002` §7.5).
3. Antes da captura no banco de origem:
   - Drene os executores de provedor e execute `ReservationLedger.recover(include_unclaimed=True)` sob trava exclusiva.
   - Confirme ausência de `intent` pendente no catálogo via `DurableCatalogTransactionService.reconcile()`.

## Bootstrap de Papéis no Destino (`D4`)

Em um cluster PostgreSQL 18 de destino novo, aplique uma vez os papéis de grupo (`NOLOGIN`, sem superusuário) apontando explicitamente para o DSN administrativo do cluster de destino (`$TARGET_ADMIN_DSN`):

```sh
psql -X -1 -v ON_ERROR_STOP=1 --dbname="$TARGET_ADMIN_DSN" -f tools/d4_runtime/sql/000_roles.sql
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
2. Calcule o inventário canônico antes do corte em cada schema com `compute_schema_inventory(connect, runtime_kind=..., schema_name=...)` para `"d4"`, `"catalog"` e `"provider"`.
3. Execute `pg_dump` e `pg_restore` em formato personalizado (`--format=custom`), apenas SQL padrão e restauração em transação única (`--single-transaction`):
   - **D4 (`smart_ads_d4`, preservando donos e `GRANT` dos papéis):**
     ```sh
     pg_dump --format=custom --strict-names --schema=smart_ads_d4 --dbname="$SOURCE_DSN" \
       | pg_restore --format=custom --single-transaction --exit-on-error --dbname="$TARGET_DSN"
     ```
   - **Catálogo, Provedor e `ledger_event` (portáveis, sem vínculo com nomes de papel de origem):**
     ```sh
     pg_dump --format=custom --strict-names --no-owner --no-privileges --schema="$SCHEMA" --dbname="$SOURCE_DSN" \
       | pg_restore --format=custom --single-transaction --exit-on-error --no-owner --no-privileges --dbname="$TARGET_DSN"
     ```

## Verificação Pós-Restauração (`R-01`, `R-05`, `R-06`, `R-07`)

1. **Paridade por tabela e digest:** execute `compute_schema_inventory(...)` no banco restaurado e confirme igualdade exata de contagens e digests via `verify_inventory_parity(...)` (com `ORDER BY ... COLLATE "C"` nas chaves textuais). Para `runtime_kind="d4"`, use papel de inspeção com leitura da tabela (`pg_read_all_data` ou superusuário administrativo), pois `smart_ads_d4_runtime` e `smart_ads_d4_admin` não possuem `SELECT` direto em `smart_ads_d4.installation`.
2. **D4 (`verify_d4_post_restore`):** abra `open_protected_runtime(...)` usando os pins verificados e confirme `head`, `floor` e `observe_coherent_state_and_clock()`, além de validar que gatilhos de proteção seguem ativos.
3. **Catálogo × Object Store (`R-06` / `verify_catalog_post_restore`):** confirme `verify_ledger()`, `reconcile().status == "clean"`, igualdade de `committed_cuts` e `observe_publication(cut_id=...)` sobre o object store imutável após a restauração.
4. **Provedor (`verify_provider_post_restore`):** valide `ReservationLedger.from_connection_factory(...)` (triggers e esquema intactos via `verify_pg_schema`), integridade das linhas `consumed`, `in_doubt` e `reserved`, e bloqueio de reuso de nonces.
5. **Cadeia `ledger_event` (`verify_ledger_event_schema` / `export_ledger_events`):** valide a integridade de esquema/gatilhos e a verificação de digests da tabela `ledger_event` restaurada.
6. **Relatório estruturado:** emita `build_restore_drill_report(...)` e verifique seu JSON canônico (`canonical_json()`), livre de credenciais ou DSNs.

## Quarentena e Troca de Pins Antes de Reabrir Escritas (`ADR-0002` §§3.7 e 7.5)

Após restaurar para outra instância ou ponto no tempo:

1. **Troque os pins e verifique âncoras externas (`R-05`):** confirme com `verify_restored_against_external_anchor(...)` que o head do catálogo, o floor do D4 e a cadeia `ledger_event` no banco restaurado não regrediram atrás da âncora externa assinada mais recente (incluindo prova de ancestralidade quando o banco estiver à frente da âncora).
2. **Abra quarentena de restauração (`R-04` / §3.7):** enquanto os executores estiverem drenados, registre `ReservationLedger.enter_restoration_quarantine(...)` com o instante restaurado, o fim estimado do intervalo perdido e os pares `(nonce, authorization_digest | None)` derivados de `diff_external_export(...)` (por exemplo `[(n, None) for n in diff.lost_window_nonces]`). Durante a quarentena ativa, toda nova reserva e toda transição de avanço sobre reservas existentes falham fechado.
3. **Reconcilie e suspenda com assinatura:** somente levante a quarentena via `ReservationLedger.lift_restoration_quarantine(...)` apresentando um `SignedReconciliation` verificado (`ReconciliationVerifierPort`). Qualquer autorização emitida com janela sobreposta ao intervalo perdido permanece permanentemente bloqueada, mesmo com exportação incompleta (`export_complete=False`), exigindo nova autorização humana e nonce inédito.
4. **Emita telemetria redigida (`A-19` / §6):** colete o estado pós-restauração com `collect_pg_observability_snapshot(...)` garantindo ausência de credenciais, payloads ou identificadores privados de campanha/tenant, mantendo `effect_authorized: false`.
