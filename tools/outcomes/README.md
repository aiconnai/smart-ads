# Ensaio local de Outcomes

O [contrato v0.1](../../docs/outcomes/README.md) limita o cálculo a uma safra por conjunto de revisões. A implementação nesta pasta aceita exclusivamente `source=synthetic`. Use apenas exemplos fictícios. Nenhum parâmetro de linha de comando autentica usuários ou concede permissão de uso de dados reais.

Na raiz do repositório, com Python 3.12 ou posterior, execute

```sh
python -m tools.outcomes docs/outcomes/piloto.json
python -m tools.outcomes --finance docs/outcomes/piloto.json
python -m tools.outcomes --finance docs/outcomes/piloto.json docs/outcomes/revisao-externa.json
```

Sem `--finance`, a CLI não abre os arquivos nem revela se eles existem. Nesse modo, o único resultado é `{"status":"suppressed"}`. A opção explícita `--finance` mostra a projeção restrita do ensaio. O piloto apresenta saldo de R$ 16.500,00 e saldo de −R$ 8.500,00 sem o maior negócio. A segunda revisão suspende a ordenação financeira por caixa excluído. A CLI escreve JSON no terminal e não salva, publica nem envia o resultado. Retorna 0 para a projeção suprimida ou uma seleção sem rejeições, 1 para diagnósticos de admissão ou conflito e 2 para erro de argumentos ou de leitura no modo financeiro. Consulte o estado no recibo antes de interpretar qualquer resultado financeiro.

## Uso em Python

```python
from pathlib import Path
from tools.outcomes import evaluate_outcomes

raw = Path("docs/outcomes/piloto.json").read_bytes()
report = evaluate_outcomes([raw], scope="finance")
```

Forneça a história completa, em bytes originais, em cada avaliação. No modo financeiro, uma lista vazia retorna `disposition=empty` e cada item deve ser `bytes` ou a função levanta `TypeError`. Preserve os arquivos na origem. O cálculo é puro, não mantém estado de publicação e não solicita decisões. A saída mostra a seleção vigente mesmo que tenham chegado arquivos inválidos ou mais antigos. Um consumidor deve deduplicar o recibo por identidade da série, revisão, SHA-256 e versão de cálculo. A chegada de um arquivo rejeitado não gera nova seleção. Em conflitos, `contested` lista os hashes afetados, sem emitir recibo. Escopos diferentes juntos bloqueiam a seleção.

Os seguintes campos ajudam a interpretar a saída financeira.

- `receipt` registra cobertura, suspensão e valores sem atribuição em centavos. `bridge` preserva os inteiros de entrada. Em `rows`, `totals` e `media_attributed`, os valores monetários são strings em reais e as margens são percentuais. O consolidado `totals` inclui UNKNOWN. A visão `media_attributed` exclui essa origem.
- `rank` usa posição 1 para a melhor métrica dentro da mesma frente, segmento e custo positivo. Empates têm a mesma posição. Sem comparação, a posição é omitida. Mudanças de ordem, inclusive desempates, de sinal e sensibilidades incompletas exigem atenção. `concentration` só indica teste local quando ocorreu retirada na frente e no segmento.
- `previous_d30` identifica a revisão anterior mais recente com D30 completo, ou usa nulo se ausente. `previous_d30_order_change` fica nulo quando não há comparação possível. Com caixa externo ou tardio, manter a identificação da revisão anterior e suspender também a comparação histórica de posições financeiras. A comparação histórica usa as mesmas campanhas com custo inalterado e marco definido. A decisão do gestor e seu histórico ficam fora do relatório.
- `media_status=declared` indica ausência de vínculo certificado. O ensaio não verifica autoria dos controles, contatos, negócios, rateio individual nem titularidade. Não integra o wheel, o MCP ou a certificação 7B.
