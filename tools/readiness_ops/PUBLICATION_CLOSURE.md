# Reconciliação administrativa de publicação incerta

**NON-PRODUCTION · effect_authorized: false**

Vale para um journal em `publication_in_doubt`. A ferramenta lê o journal sob trava e acrescenta uma decisão a um livro separado. Não coleta, não publica, não faz CAS e não altera o journal nem o checkpoint.

## Entradas

- Livro: diretório existente, privado (`0700`), fora do journal.
- Evidência `smart_ads/publication_evidence/v1`, com exatamente os campos `schema`, `run`, `record`, `source`, `observer`, `observed_at`, `head`, `history_complete` e `writer_fenced`. `run`, `record` e `head` são digests hexadecimais de 64 caracteres, sem `sha256:`. `head` é `null` quando nada foi encontrado. `source` é `publication_store_readback` ou `publication_store_audit`.
- Pedido: `disposition`, `responsible`, `reason` e `decided_at`. Identidades usam o formato `principal:nome`. O responsável não pode ter sido observador de nenhuma evidência do caso.
- Referências independentes (`pins`): `journal_snapshot`, `evidence` (um digest por documento, na ordem) e `tip` (digest da última decisão, `null` na primeira). Obtenha-as por canal separado do pacote.

## Classificação

| Decisão | Condição |
| --- | --- |
| `confirmed` | Um único head observado, igual ao recibo do journal quando houver, sem leitura vazia no mesmo instante ou depois |
| `proven_absent` | Nenhum head observado, sem recibo no journal, e uma observação com histórico completo e escritor bloqueado no destino |
| `insufficient` | Qualquer outro caso, inclusive conflito |
| `closed_inconclusive` | Encerramento pelo responsável, somente após `insufficient` e enquanto a evidência continuar insuficiente |

As evidências anteriores permanecem na avaliação. Um conflito não pode ser descartado em decisão posterior.

## Reentrada

Em nenhum caso há nova coleta ou publicação no mesmo run. O campo `reentry` informa a regra.

| Decisão | Mesmo run | Nova cerimônia | Nova decisão |
| --- | --- | --- | --- |
| `confirmed` | Somente releitura (`resume` pode concluir o journal) | Não se aplica | Final |
| `proven_absent` | Encerrado | Exige novo run e novas autorizações | Final |
| `insufficient` | Somente releitura | Proibida | Aberta |
| `closed_inconclusive` | Encerrado | Proibida | Reabre só com evidência conclusiva |

Com o journal já em `recorded`, um caso aberto aceita apenas `confirmed`. Sem caso aberto, não há o que encerrar.

## Uso

```sh
PYTHONPATH=src python3 -B -m tools.readiness_ops.publication_closure reconcile \
  --journal "$JOURNAL" --run-digest "$RUN" --ledger "$LEDGER" --inputs "$INPUTS" --pins "$PINS"
PYTHONPATH=src python3 -B -m tools.readiness_ops.publication_closure review \
  --ledger "$LEDGER" --run-digest "$RUN" --tip "$TIP"
```

`INPUTS` contém `request` e `evidence`. Guarde `entry_digest` fora do livro. `review` recusa cadeia truncada, estendida ou alterada em relação a esse digest. Após interrupção, repita o mesmo pedido com as mesmas referências. A decisão já gravada é devolvida sem duplicação. Se o journal mudou nesse intervalo, use `review`.

## Limites

- Os pins comprovam o conteúdo recebido, não a autoria. Evidências e responsável não são assinados. A independência e o bloqueio do escritor dependem do processo externo.
- O head não é verificado criptograficamente aqui. O observador deve fazer a verificação completa antes de atestar.
- O orquestrador não consulta o livro. A proibição de nova cerimônia é administrativa. Um head que surja após `proven_absent` ou `closed_inconclusive` deve ser tratado como incidente.
