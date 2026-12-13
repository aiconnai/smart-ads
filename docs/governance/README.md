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

## Compatibilidade temporal de 7A e GOV1

Antes de solicitar uma emissão, confira no armazenamento privado se já existe
um par assinado de 7A e GOV1 para o build escolhido. No checkout do Smart Ads,
compare o registro público assinado com o corpus da revisão exata.

```shell
uv run --locked --python 3.12 python -m tools.governance.gov1_chronology \
  --commit "$(git rev-parse HEAD)" --tenant mbras \
  --registry-locator docs/governance/stage4-5/params/registry_epoch5_store_put.out
```

O comando verifica a assinatura do registro e consulta o corpus do commit
selecionado. A saída `BLOCKED` retorna código 1. A saída
`NO_TIME_CONFLICT_DETECTED` retorna 0 e indica apenas compatibilidade temporal.
Os dois resultados mantêm `authority=none` e `effect_authorized=false`.

- Para uma nova execução, o perfil `run-v1` verifica os 11 papéis do tenant
  desde o instante consultado até 300 segundos depois. Esse intervalo
  cobre apenas o teste de limite de tempo (watchdog). A vigência inclui
  o início e exclui o fim. Reserve tempo adicional para o teste de CPU,
  os demais casos e a admissão.
  Para simular um instante, acrescente `--run-at-utc 2026-12-12T13:00:00Z`.
  Essa opção existe apenas no diagnóstico. Ela não ajusta o relógio do executor.
  Um erro de assinatura, de leitura ou de revisão interrompe o diagnóstico sem
  emitir parecer de compatibilidade.
- Para reproduzir a restrição original, acrescente `--historical`. Commits
  anteriores ao novo perfil usam esse modo automaticamente. A admissão de
  7 de setembro e a recuperação simulada limitam a emissão do snapshot,
  do build e do perfil de sandbox. D4 também verifica os responsáveis pelo
  contrato e pelo inventário no início dos casos que os utilizam. O Epoch 5
  só permite esses cinco papéis a partir de 8 de dezembro de 2026.

```mermaid
flowchart TD
    A["Conferir registro assinado e corpus do commit"] --> B{"Perfil do diagnóstico"}
    B -->|Histórico| C["Usar as datas originais do corpus"]
    B -->|run-v1| D["Validar o modelo e projetar os quatro casos"]
    C --> E["Comparar os limites históricos com a vigência dos papéis"]
    D --> F["Conferir os 11 papéis durante os 300 s do watchdog"]
    E --> G{"Há conflito de vigência?"}
    F --> G
    G -->|Sim| H["BLOCKED"]
    G -->|Não| I["NO_TIME_CONFLICT_DETECTED"]
```

### Como reproduzir o tempo nos casos 7A

O corpus de setembro permanece no Git com o mesmo SHA-256. Só o snapshot
assinado com ID `registry-snapshot:7a-run-v1` ativa a projeção do modelo
conhecido. Para os outros IDs, o replay preserva os valores originais.

1. A emissão do snapshot fixa o segundo de admissão simulado. Os quatro
   casos preservam os deslocamentos de fração de segundo e a incerteza
   de 100 ms. O inventário e as respostas sintéticas usam o dia anterior
   em São Paulo segundo a regra UTC−03 do corpus.
2. O supervisor registra início e fim pelo relógio UTC local, com resolução
   de um segundo. O sinal de início fixa a recuperação simulada e deve
   ocorrer em um segundo posterior ao da admissão.
   O build, a resolução dos blobs e a emissão do perfil usam o relógio da
   execução. Os verificadores interrompem o replay se os horários retrocederem
   ou se a janela UTC não cobrir os segundos inteiros do temporizador monotônico.
3. O verificador do wheel e o de governança recalculam os casos com o
   snapshot, o corpus original e os horários vinculados às evidências.
   Os resultados esperados continuam `complete`, `failed`, `partial` e `partial`.

A mudança no verificador exige reconstruir o wheel e obter novas evidências
para o commit escolhido. Antes da emissão, confira o registro vigente e a
validade de cada assinatura no instante efetivo. O diagnóstico não valida
o estado privado de D4. Os candidatos OCI com chaves efêmeras servem apenas
ao ensaio e não podem ser promovidos a registros finais.

O relógio do supervisor mede o ensaio. O instante de convergência alimenta
apenas o runtime D4 efêmero. Uma admissão protegida exige o relógio autenticado
do ambiente e a verificação das assinaturas na cadeia vigente. Nem a simulação
nem o diagnóstico fornecem essa prova.

Para testar o diagnóstico e o replay em modo portátil, com o perfil OCI ao vivo
desativado, execute no checkout da revisão escolhida

```shell
SMART_ADS_LIVE_OCI_TESTS=0 uv run --locked --python 3.12 python -m pytest -q -W error \
  tests/governance/test_gov1_chronology.py tests/governance/test_gov1_oci_runtime.py
```
