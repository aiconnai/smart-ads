# Governança

## Fontes históricas preservadas

- [`RUNTIME-CONTRACT.ratified.md`](decomposition/ratification/RUNTIME-CONTRACT.ratified.md): bytes ratificados em 2026-09-08T02:50:28Z.
- [`ratification-record.json`](decomposition/ratification/ratification-record.json): registro original, preservado byte a byte pela emenda.
- [`RUNTIME-CONTRACT.ratified-to-main.diff`](decomposition/ratification/RUNTIME-CONTRACT.ratified-to-main.diff): delta M2, fora do registro original.

## Fontes vigentes

- [`RUNTIME-CONTRACT.proposed.md`](decomposition/RUNTIME-CONTRACT.proposed.md): contrato de `main`, ratificado com M2.
- [`ratification-amendment-M2.json`](decomposition/ratification/ratification-amendment-M2.json): emenda posterior, aditiva.
- [Decomposição](decomposition/README.md) e [RATIFICATION.md](decomposition/ratification/RATIFICATION.md).
- [Runbook](../../tools/governance/RUNBOOK.md).

## Verificação D4

Os recibos de [admissão](stage4-5/params/decomposition_admission.out) e de [head D4](stage4-5/params/decomposition_head_d4_tip.out) registram `authority_mode: local_file_runtime_non_production` e `effect_authorized: false`. Eles documentam a execução local histórica. A validação no ambiente alvo exige runtime protegido, pins vigentes, relógio autenticado e autorização por efeito.

## Pré-requisitos de readback

Pins da execução, estado do runtime local, checkout legado vinculado (`mbras-campaigns` em `d26c73d`) e limites de relógio. Esses insumos não estão versionados e devem ser fornecidos separadamente.

## Bytes excluídos dos testes

`dispositions.json` e `unit-decisions.reviewed.json` são externos (só o hash consta no registro). `candidate.ratified.json` é derivado e não versionado. [`test_ratification_artifacts.py`](../../tests/governance/test_ratification_artifacts.py) confere a declaração desses itens no registro.

Execute a verificação com `uv run --locked --python 3.12 pytest tests/governance/test_ratification_artifacts.py`.


## Evidência exigida para validação operacional

- **Coleta live.** O fluxo do ambiente alvo precisa demonstrar revalidação
  após materializar a credencial e antes de iniciar I/O, e persistir o resultado
  da reserva em caso de sucesso ou efeito ambíguo. O contrato está no
  [ADR-0001](../adr/ADR-0001-smart-ads-read-gateway.md).
- **Catálogo.** Uma tentativa ambígua reserva o genesis no ledger
  compartilhado. A instância pode repetir o corte com os mesmos bytes. Após
  perda do estado da instância, a reconciliação precisa vincular ledger, recibo
  e head no runtime alvo antes de liberar uma nova tentativa.
