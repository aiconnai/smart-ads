# H3.1 · Ensaio Sintético de Comparação em Par (`h31_pair`)

Somente ensaio offline de transporte e reconciliação sintética. Nenhuma saída
deste componente constitui certificação real nem autoriza efeitos operacionais,
credenciais, provisionamento, acesso a anúncios, novas tentativas ou liberação
(`synthetic=true`, `effect_authorized=false`, `operational=BLOCKED`).

## Escopo e Isolamento

O módulo `tools/runtime_host/h31_pair.py` compara um par sintético exato
`{"candidate", "reference"}` usando apenas a biblioteca padrão do Python 3.12+:

- Dispara dois subprocessos locais independentes via `sys.executable` absoluto
  em modo isolado (`-I`), apontando para o caminho absoluto confiável do próprio
  módulo com flag fixa (`--h31-worker candidate` e `--h31-worker reference`),
  `shell=False`, `close_fds=True` e ambiente mínimo (`TZ=UTC`, `LC_ALL=C`,
  `LANG=C`), sem herdar credenciais ou `PYTHONPATH`.
- Cada worker recebe **somente** o próprio payload via `stdin` limitado e não
  possui acesso a banco de dados, rede ou autoridade.
- O vínculo externo da entrada assinada completa fica sob responsabilidade do
  supervisor externo em etapa posterior.

## Esquemas Sintéticos Aceitos

Ambos exigem os mesmos metadados sintéticos fixos (`synthetic:h31:account`,
`UTC`, `BRL`, `daily`, `h31.v1`), o mesmo `utc_day` (`YYYY-MM-DD`) e o mesmo
conjunto não vazio de chaves únicas de linha (`impressions`, `clicks` e gasto
como inteiros não negativos limitados):

- **Candidate** (`smart_ads.h31.candidate.v1`): `rows` com `row_key`,
  `impressions`, `clicks` e `spend_brl_micros` (inteiro em micros de BRL).
- **Reference** (`smart_ads.h31.reference.v1`): `records` com `key` e `metrics`
  contendo `impressions`, `clicks` e `spend_brl` (string decimal exata em BRL,
  até 6 casas decimais, sem sinal, espaços ou notação científica).

## Execução Offline e Verificação

CLI offline com entrada JSON limitada em `stdin`:

```bash
python -m tools.runtime_host.h31_pair < par_sintetico.json
```

Chamada no supervisor: `compare(candidate, reference)` ou `compare(par)` (ou
`compare()` lendo `stdin` não interativo). Para validar a suíte de testes:

```bash
pytest tests/runtime_host/test_h31_pair.py
```

## Critério Fail-Closed e Interpretação

Qualquer erro fecha em `BLOCKED` (código de saída `1` na CLI): chaves extras ou
duplicadas em JSON ou linhas, `float`, `NaN`/`Infinity`, `bool`, valores fora de
faixa, decimal inválido, entrada vazia ou acima do limite, `timeout`, saída
parcial/inconsistente de worker ou divergência entre `candidate` e `reference`.

A saída contém apenas status (`VERIFIED` ou `BLOCKED`), código de motivo fixo,
contagem de linhas (quando `VERIFIED`), digests SHA-256 determinísticos
(`envelope_sha256`, `*_source_sha256`, `*_canonical_sha256`, `result_sha256`) e
as flags imutáveis `synthetic=true`, `effect_authorized=false`,
`operational=BLOCKED`. Payloads brutos, segredos e erros brutos nunca são
emitidos. Em caso de `BLOCKED`, retenha os digests para investigação externa sem
repetir efeitos nem liberar operação.

O prazo é compartilhado. O supervisor confere cada digest de origem e interrompe na primeira falha. A CLI recusa entrada interativa.
