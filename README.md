# Smart Ads Read Gateway

Implementação do Read Gateway e da migração de governança definida no [ADR-0001](docs/adr/ADR-0001-smart-ads-read-gateway.md). O pacote Python fica em [src/smart_ads](src/smart_ads). Os comandos de governança ficam em [tools/governance](tools/governance).

Proposta de infraestrutura de runtime (topologia transacional PostgreSQL, com Fly.io e Neon como candidatos pendentes de confirmação): [ADR-0002](docs/adr/ADR-0002-runtime-infrastructure.md). Status: proposto, sem operação ao vivo.

O [mapa de processos em PDF](docs/bpmn/smart-ads.pdf) e o [BPMN editável](docs/bpmn/smart-ads.bpmn) mostram os fluxos do projeto. O fluxo 03 detalha a [publicação e a retomada do snapshot](tools/catalog_runtime/SETUP-AND-RECOVERY.md#publish-and-resume-a-snapshot).

O ensaio de campanhas acompanha a coleta simulada até a consulta MCP, incluindo a retomada após perda de confirmação. Veja o [PDF do ensaio](docs/bpmn/campanhas.pdf), o [BPMN editável](docs/bpmn/campanhas.bpmn) e as [instruções dos testes](tests/integration/README.md).

## Rodar localmente

Use CPython 3.12 para reproduzir o CI e os seletores AST da decomposição. O ambiente de desenvolvimento é definido pelo [uv.lock](uv.lock).

```shell
uv sync --locked --python 3.12
uv run --locked --python 3.12 python -m tools.governance.cli --help
uv run --locked --python 3.12 python -m tools.ci.run_parallel_pytest --workers 4
```

O check obrigatório `pytest` tenta o runner `macbook-ci-1` quando elegível. Se o runner não ficar disponível na janela local de 75 segundos, os shards do Ubuntu executam a suíte. O resumo do job indica o runner, a espera observada e o motivo do fallback. O check `oci-governance` valida o resultado OCI em PRs no escopo. A suíte OCI completa também roda nos pushes para `main`. [Pytest](.github/workflows/pytest.yml) · [OCI](.github/workflows/gov1-etapa11-oci.yml)

O mesmo check exige um job de integração no Ubuntu com DuckDB CLI fixado por
versão e SHA-256 para verificar replay de dados e interoperabilidade com Parquet.
Na suíte geral, testes que dependem do DuckDB registram skip quando ele estiver
indisponível.

Se o job de integração falhar, use **Re-run failed jobs** para repeti-lo
junto com a checagem agregadora. Reexecutar só o agregador reaproveita o
resultado anterior da integração.

No resumo, `queue-timeout` indica que o coordenador não observou o início do job a tempo. Abra o link do worker para conferir a atribuição e o estado da fila. `worker-infrastructure` indica que o worker terminou sem um resultado válido da suíte. Uma falha registrada pelo pytest reprova o check.

## Estado da governança

| Frente | Evidência versionada |
| --- | --- |
| Etapas 4 e 5 | Registry Epoch 5, cadeia D4, manifesto ratificado de 122 unidades e head inicial publicados. Os recibos registram admissão e transição de head em runtime local de arquivos. [Decomposição](docs/governance/decomposition/README.md) · [Recibos Stage 4–5](docs/governance/stage4-5/params) |
| Subprojeto 17 | Contratos, verificadores de encerramento e perfis cumulativos do wheel implementados. Os comandos de verificação operam em modo somente leitura. [CLI de encerramento](tools/governance/retirement_cli.py) · [PR #37](https://github.com/aiconnai/smart-ads/pull/37) |
| Integridade da ratificação | Índice de fontes, verificação D4 local versus alvo e pré-requisitos de readback. [Índice](docs/governance/README.md) |

O recibo de admissão publicado identifica o ambiente como `local_file_runtime_non_production` e registra `effect_authorized: false`. Antes de registrar avanço operacional, confirme no ambiente alvo a instalação protegida, os valores fixados da instalação, o relógio autenticado e a leitura do head e dos checkpoints. Para o encerramento do legado, reúna as autorizações, as leituras de implantação e os artefatos assinados requeridos pelos verificadores. [Recibo de admissão](docs/governance/stage4-5/params/decomposition_admission.out) · [Runbook](tools/governance/RUNBOOK.md) · [Glossário](GLOSSARY.md)
