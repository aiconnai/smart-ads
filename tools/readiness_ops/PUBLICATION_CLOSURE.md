# Reconciliação administrativa de coleta ou publicação incerta

**NON-PRODUCTION · effect_authorized: false**

Use `reconcile` em `publication_in_doubt` ou `reconcile-collection` em `collection_in_doubt`. A ferramenta lê o journal sob trava e acrescenta uma decisão a um livro separado. Não coleta, não publica, não faz CAS e não altera o journal nem o checkpoint.

## Entradas

- Livro: diretório existente, privado (`0700`), fora do journal.
- Evidência `smart_ads/publication_evidence/v2`, com exatamente os campos `schema`, `run`, `record`, `journal_snapshot`, `source`, `observer`, `observed_at`, `head`, `history_complete` e `writer_fenced`. `run`, `record` e `head` são digests hexadecimais de 64 caracteres, sem `sha256:`. `head` é `null` quando nada foi encontrado. `source` é `publication_store_readback` ou `publication_store_audit`.
- Pedido: `disposition`, `responsible`, `reason` e `decided_at`. Identidades usam o formato `principal:nome`. O responsável não pode ter sido observador de nenhuma evidência do caso.
- Referências independentes (`pins`): `journal_snapshot`, `evidence` (um digest por documento, na ordem) e `tip` (digest da última decisão, `null` na primeira). Obtenha-as por canal separado do pacote.

## Classificação da publicação

| Decisão | Condição |
| --- | --- |
| `confirmed` | Um único head observado, igual ao recibo do journal quando houver, sem leitura vazia no mesmo instante ou depois |
| `proven_absent` | Nenhum head observado, sem recibo no journal, e uma observação com histórico completo e escritor bloqueado no destino |
| `insufficient` | Qualquer outro caso, inclusive conflito |
| `closed_inconclusive` | Encerramento pelo responsável, somente após `insufficient` e enquanto a evidência continuar insuficiente |

O observador inclui em `journal_snapshot` o digest do diário após a intenção, conferido com o canal independente. Evidências e entradas de publicação v1 não comprovam esse vínculo e não são aceitas para retomar. Preserve o histórico anterior em arquivo separado e exija nova avaliação do incidente antes de qualquer reentrada.

Para provar ausência, a auditoria completa precisa ser estritamente posterior a toda observação que indique um escritor sem bloqueio. Um empate é inconclusivo. Para coleta, confira essa ordem separadamente em cada lado.

As evidências anteriores permanecem na avaliação. Um conflito não pode ser descartado em decisão posterior.

## Reentrada após publicação

Em nenhum caso há nova coleta ou publicação no mesmo run. O campo `reentry` informa a regra.

| Decisão | Mesmo run | Nova cerimônia | Nova decisão |
| --- | --- | --- | --- |
| `confirmed` | Somente releitura (`resume` pode concluir o journal) | Não se aplica | Final |
| `proven_absent` | Encerrado | Exige novo run e novas autorizações | Final |
| `insufficient` | Somente releitura se não houver conflito. Em caso de conflito, apenas revisão administrativa | Proibida | Aberta |
| `closed_inconclusive` | Encerrado | Proibida | Reabre só com evidência conclusiva |

Com o journal já em `recorded`, um caso aberto aceita apenas `confirmed`. Sem caso aberto, não há o que encerrar.

## Coleta pendente

Ao perder a resposta de coleta, suspenda o escritor. Se a recuperação automática de recibos não resolver o caso, abra o incidente. Use o mesmo pedido e as mesmas referências independentes da publicação. Em `evidence`, forneça zero ou mais auditorias de coleta. Cada documento tem exatamente estes campos.

| Campo | Conteúdo |
| --- | --- |
| `schema` | `smart_ads/collection_audit/v1` |
| `run`, `journal_snapshot` | Run hexadecimal sem prefixo e digest independente do diário com prefixo `sha256:` |
| `side` | `candidate` ou `reference` |
| `observer`, `observed_at` | Principal independente e instante UTC até a decisão |
| `history_complete`, `writer_fenced`, `dispatch_observed` | Booleanos que atestam completude, revogação e observação do envio |

- Sem prova conclusiva, registre `insufficient`. O caso fica restrito à revisão administrativa. Após revisão, admita `closed_inconclusive` enquanto faltar prova. Nenhum dos estados permite novo envio ou nova matrícula.
- Para `proven_absent`, exija histórico completo com escritor impedido nos dois lados, sem envio observado em nenhuma auditoria e sem registro `collected`. Essa prova também permite reabrir um encerramento inconclusivo para registrar ausência definitiva. Somente um novo run com novas autorizações pode ser considerado.
- Um efeito observado impede provar ausência. O encerramento de coleta nunca reconhece publicação ou certificação. Não reutilize o mesmo run para outro incidente.

## Verificação pelo executor

O supervisor conserva o livro privado fora do volume restaurável da cerimônia. O aprovador obtém seu último digest por canal independente e assina `closure_tip` na admissão v2, ou `null` se comprovou ausência de entradas. Uma admissão anterior, outro digest, livro ausente ou decisão futura impedem a retomada. Use somente o diretório de confiança injetado pela implantação. Trocar o livro por uma cópia antiga e aceitar também uma admissão antiga invalida a comprovação de custódia.

O executor reavalia o histórico sob a trava do diário e compara a decisão com a fase e o registro. Uma confirmação exige que o head relido coincida com a decisão antes de gravar a conclusão. O comando `review` segue disponível fora da janela operacional. Nenhuma decisão administrativa renova o prazo da release.

## Uso

```sh
PYTHONPATH=src python3 -B -m tools.readiness_ops.publication_closure reconcile \
  --journal "$JOURNAL" --run-digest "$RUN" --ledger "$LEDGER" --inputs "$INPUTS" --pins "$PINS"
PYTHONPATH=src python3 -B -m tools.readiness_ops.publication_closure reconcile-collection \
  --journal "$JOURNAL" --run-digest "$RUN" --ledger "$LEDGER" --inputs "$INPUTS" --pins "$PINS"
PYTHONPATH=src python3 -B -m tools.readiness_ops.publication_closure review \
  --ledger "$LEDGER" --run-digest "$RUN" --tip "$TIP"
```

`INPUTS` contém `request` e `evidence`. Guarde `entry_digest` fora do livro. `review` recusa cadeia truncada, estendida ou alterada em relação a esse digest. Após interrupção, repita o mesmo pedido com as mesmas referências. A decisão já gravada é devolvida sem duplicação. Se o journal mudou nesse intervalo, use `review`.

## Limites

- Os pins comprovam o conteúdo recebido, não a autoria. Evidências e responsável não são assinados. A independência e o bloqueio do escritor dependem do processo externo.
- O head não é verificado criptograficamente aqui. O observador deve fazer a verificação completa antes de atestar.
- O executor consulta o livro da execução atual. A proibição de nova cerimônia permanece administrativa. Um head que surja após `proven_absent` ou `closed_inconclusive` deve ser tratado como incidente.
