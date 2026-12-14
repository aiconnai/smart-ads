# Runbook de Restauração e Saída PostgreSQL 18 (NON-PRODUCTION)

Este documento descreve o procedimento portátil para os ensaios `R-01`, `R-06` e `R-07` da `ADR-0002` §§7.5 e 9, em ambiente descartável com `effect_authorized: false` (`NON-PRODUCTION`).

> Este runbook não cria infraestrutura de produção, não contém credenciais e não autoriza efeitos externos (`effect_authorized: false`).

## Pré-requisitos e Princípios

1. Origem e destino executam PostgreSQL 18 sem extensões proprietárias e sem recursos exclusivos de fornecedor.
2. Nenhuma escrita de `d4_runtime`, `catalog_runtime` ou `provider_runtime` pode permanecer ativa durante a janela de corte (`ADR-0002` §7.5).
3. Antes da captura no banco de origem:
   - Drene os executores de provedor e execute `ReservationLedger.recover(include_unclaimed=True)` sob trava exclusiva.
   - Confirme ausência de `intent` pendente no catálogo via `DurableCatalogTransactionService.reconcile()`.

## Bootstrap de Papéis no Destino (`D4`)

Em um cluster PostgreSQL 18 de destino novo, aplique uma vez os papéis de cluster sem superusuário nem `LOGIN`:

```sh
psql -X -1 -v ON_ERROR_STOP=1 -d postgres -f tools/d4_runtime/sql/000_roles.sql
```

Crie o banco de destino vazio com encoding `UTF8`.

## Extração e Restauração Portáteis (`R-01` / `R-07`)

1. Registre a identidade do cluster de origem e de destino com `read_pg_system_identifier(...)` e meça o RTO entre o início da extração e a conclusão da verificação pós-restauração (`R-07`).
2. Calcule o inventário canônico antes do corte em cada schema com `compute_schema_inventory(connect, runtime_kind=..., schema_name=...)` para `"d4"`, `"catalog"` e `"provider"`.
3. Execute `pg_dump` e `pg_restore` em formato personalizado (`--format=custom`), apenas SQL padrão:
   - **D4 (`smart_ads_d4`, preservando donos e `GRANT` dos papéis):**
     ```sh
     pg_dump --format=custom --strict-names --schema=smart_ads_d4 "$SOURCE_DSN" \
       | pg_restore --format=custom --exit-on-error --dbname="$TARGET_DSN"
     ```
   - **Catálogo e Provedor (portáveis, sem vínculo com nomes de papel de origem):**
     ```sh
     pg_dump --format=custom --strict-names --no-owner --no-privileges --schema="$SCHEMA" "$SOURCE_DSN" \
       | pg_restore --format=custom --exit-on-error --no-owner --no-privileges --dbname="$TARGET_DSN"
     ```

## Verificação Pós-Restauração (`R-01`, `R-06`, `R-07`)

1. **Paridade por tabela e digest:** execute `compute_schema_inventory(...)` no banco restaurado e confirme igualdade exata de contagens e digests via `verify_inventory_parity(...)`.
2. **D4 (`verify_d4_post_restore`):** abra `open_protected_runtime(...)` usando os pins verificados e confirme `head`, `floor` e `observe_coherent_state_and_clock()`, além de validar que gatilhos de proteção seguem ativos.
3. **Catálogo × Object Store (`R-06` / `verify_catalog_post_restore`):** confirme `verify_ledger()`, `reconcile().status == "clean"` e `observe_publication(cut_id=...)` sobre o object store imutável após a restauração.
4. **Provedor (`verify_provider_post_restore`):** valide `ReservationLedger.from_connection_factory(...)` (triggers e esquema intactos via `verify_pg_schema`), integridade das linhas `consumed`, `in_doubt` e `reserved`, e bloqueio de reuso de nonces.
5. **Relatório estruturado:** emita `build_restore_drill_report(...)` e verifique seu JSON canônico (`canonical_json()`), livre de credenciais ou DSNs.

## Quarentena e Troca de Pins Antes de Reabrir Escritas (`ADR-0002` §§3.7 e 7.5)

Após restaurar para outra instância ou ponto no tempo:

- Troque os pins confiáveis e credenciais para apontar exclusivamente para o novo banco antes de reiniciar serviços.
- Confirme âncoras externas monotônicas (`R-05`) e mantenha a **quarentena de restauração** (§3.7 / `R-04`) ativa até concluir reconciliação assinada de eventuais autorizações emitidas antes do corte.
