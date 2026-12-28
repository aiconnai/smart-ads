# Smart Ads Read Gateway

Implementação do Read Gateway e da migração de governança definida no [ADR-0001](docs/adr/ADR-0001-smart-ads-read-gateway.md). O pacote Python fica em [src/smart_ads](src/smart_ads). Os comandos de governança ficam em [tools/governance](tools/governance).

O [ADR-0002](docs/adr/ADR-0002-runtime-infrastructure.md) ratificou Fly.io, Neon PostgreSQL 18 e Tigris. Os ensaios em nuvem usaram recursos descartáveis. Consulte a [arquitetura](docs/ARCHITECTURE.md) e o [quadro de prontidão](docs/READINESS.md) antes de interpretar resultados do CI.

O [mapa de processos em PDF](docs/bpmn/smart-ads.pdf) e o [BPMN editável](docs/bpmn/smart-ads.bpmn) mostram os fluxos do projeto. O fluxo 03 detalha a [publicação e a retomada do snapshot](tools/catalog_runtime/SETUP-AND-RECOVERY.md#publish-and-resume-a-snapshot).
O [roteiro da certificação 7B](docs/operations/certification-7b.md) separa a pré-checagem, o ensaio com duas fontes e a recuperação. Veja o [BPMN 7B](docs/bpmn/certificacao-7b.bpmn) e o [PDF em doze páginas](docs/bpmn/certificacao-7b.pdf). O [ensaio supervisionado H3.1](docs/operations/h31-rehearsal.md) usa dados sintéticos e mantém bloqueada a operação real.

O ensaio de campanhas acompanha a coleta simulada até a consulta MCP, incluindo a retomada após perda de confirmação. Veja o [PDF do ensaio](docs/bpmn/campanhas.pdf), o [BPMN editável](docs/bpmn/campanhas.bpmn) e as [instruções dos testes](tests/integration/README.md).

O [ADR-0003](docs/adr/ADR-0003-smart-ads-outcomes.md) propõe um ensaio offline de contribuição por safra. Consulte o [contrato mínimo e exemplo sintético](docs/outcomes/README.md), o [BPMN do Outcomes](docs/bpmn/outcomes.bpmn) e o [PDF do fluxo](docs/bpmn/outcomes.pdf).

## Rodar localmente

Use CPython 3.12 para reproduzir o CI e os seletores AST da decomposição. O ambiente de desenvolvimento é definido pelo [uv.lock](uv.lock).

```shell
uv sync --locked --python 3.12
uv run --locked --python 3.12 python -m tools.governance.cli --help
uv run --locked --python 3.12 python -m tools.ci.run_parallel_pytest --workers 4
```

Em cada PR para `main` e push nessa branch, o GitHub Actions executa o CI
em runners Ubuntu hospedados pelo GitHub. O check obrigatório
[`pytest`](.github/workflows/pytest.yml) exige sucesso em dois ramos paralelos.

- A suíte geral divide os arquivos entre quatro jobs (shards), cada um com
  até quatro processos. Uma falha em um shard deixa os outros terminarem.
- A integração usa DuckDB CLI com versão e SHA-256 fixados para verificar
  o replay dos dados e a interoperabilidade com Parquet. Esse job exige o
  binário mesmo quando a suíte geral pula testes por falta do DuckDB.

Para repetir um teste que falhou, selecione **Re-run failed jobs**.
Reexecutar apenas o agregador reutiliza os resultados das dependências.

O [PostgreSQL descartável](.github/workflows/runtime-postgres.yml) roda em
workflow separado. O check obrigatório [`oci-governance`](.github/workflows/gov1-etapa11-oci.yml)
avalia o escopo do PR e exige a suíte OCI completa em cada push para `main`.

## Estado da governança

| Frente | Evidência versionada |
| --- | --- |
| Etapas 4 e 5 | Registry Epoch 5, cadeia D4, manifesto ratificado de 122 unidades e head inicial publicados. Os recibos registram admissão e transição de head em runtime local de arquivos. [Decomposição](docs/governance/decomposition/README.md) · [Recibos Stage 4–5](docs/governance/stage4-5/params) |
| Subprojeto 17 | Contratos, verificadores de encerramento e perfis cumulativos do wheel implementados. Os comandos de verificação operam em modo somente leitura. [CLI de encerramento](tools/governance/retirement_cli.py) · [PR #37](https://github.com/aiconnai/smart-ads/pull/37) |
| Integridade da ratificação | Índice de fontes, verificação D4 local versus alvo e pré-requisitos de readback. [Índice](docs/governance/README.md) |

O recibo de admissão publicado identifica o ambiente como `local_file_runtime_non_production` e registra `effect_authorized: false`. Antes de registrar avanço operacional, confirme no ambiente alvo a instalação protegida, os valores fixados da instalação, o relógio autenticado e a leitura do head e dos checkpoints. Para o encerramento do legado, reúna as autorizações, as leituras de implantação e os artefatos assinados requeridos pelos verificadores. [Recibo de admissão](docs/governance/stage4-5/params/decomposition_admission.out) · [Runbook](tools/governance/RUNBOOK.md) · [Glossário](GLOSSARY.md)
