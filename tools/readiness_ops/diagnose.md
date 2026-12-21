# Diagnóstico offline da preparação 7B

Execute na raiz do checkout com as dependências do projeto. O comando não importa testes, não resolve credenciais e não acessa provedores. Use uma área privada controlada pelo operador com arquivos regulares locais. Não use links, arquivos especiais ou dados de campanha. Uma pasta vazia retorna pendências.

```sh
PYTHONPATH=src python -B -m tools.readiness_ops.diagnose report --inputs /private/rehearsal --pins /private/trust/pins.json
PYTHONPATH=src python -B -m tools.readiness_ops.diagnose report --inputs /private/rehearsal --pins /private/trust/pins.json --format markdown
```

| Comando | Escopo cumulativo |
| --- | --- |
| `verify-release` | Material candidato, origem e admissão final, sem exigir Gate 3 |
| `inspect` | Adiciona o inventário da cerimônia |
| `rehearse` | Adiciona a inspeção de composição para início novo sem despacho |
| `report` | Recalcula o mesmo diagnóstico completo, sem confiar em relatórios anteriores |

### Arquivos de entrada

- `packet.json` contém exatamente `evidence` da [cerimônia](CEREMONY.md), `ci` do [manifesto](RELEASE.md), as respostas REST do GitHub `run` e `artifact`, `at` em UTC e `uncertainty_ms` inteiro. Use observações autenticadas e previamente verificadas. Não inclua cabeçalhos HTTP.
- `artifact.zip` é o arquivo original do GitHub e `candidate.whl` contém os bytes da wheel aprovada.
- `composition.json` contém `candidate` e `reference` com a configuração dos adaptadores, `candidate_slot`, `reference_slot`, `clock` com o documento assinado já autenticado pelo responsável e `clock_limit` em milissegundos. Use JSON estrito sem floats. Omita o timeout para usar o padrão 5.0 ou use segundos inteiros aprovados. Os slots são identificadores opacos. O instante e a incerteza devem coincidir com a amostra.
- Forneça `--pins` por canal independente, com as referências da cerimônia, `release`, `github` com `repository_id` e `workflow_id`, `composition_digest` da [composição](operational_composition.md) e `host` com os campos do [HostContract](operational_host.md), incluindo journal absoluto e checkpoint previamente aprovado. Nunca gere as referências do pacote a ser admitido.

### Interpretação

O contrato `smart_ads/readiness/v1` usa `checks` e `owners` por etapa. A primeira falha interrompe a sequência. Código 0 indica aprovação no escopo solicitado, 1 indica bloqueio e 2 indica erro de argumentos. `MISSING` pede material ausente, `EXPIRED` requer nova evidência, `BLOCKED` exige investigar a inconsistência e `NOT_EVALUATED` indica ausência de avaliação.

Os digests e o instante identificam a observação. A expiração do ZIP não prolonga a validade de outras evidências. `engineering` cobre somente a composição local. O ensaio dos provedores e a restauração têm provas separadas. `operational` e `authorization` ficam sem avaliação. A decisão final é humana e requer nova admissão. O relatório não comprova disponibilidade, atualidade do relógio, custódia ou exclusividade entre máquinas.
