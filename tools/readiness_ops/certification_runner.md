# Ensaio de certificação 7B — NON-PRODUCTION

A saída sempre declara `effect_authorized: false`. O ensaio usa dados sintéticos e um diretório privado já criado, sem links simbólicos, fora do repositório e separado do armazenamento de evidências. Use um único diretório persistente por host de ensaio. O identificador corresponde ao SHA-256 dos bytes canônicos do contexto de migração assinado, com ou sem o prefixo `sha256:`.

## Ensaio local reproduzível

Na raiz, com o wheel e dependências de testes instalados, execute:

```sh
python -B -m pytest -q -p no:cacheprovider tests/readiness_ops/test_certification_runner.py
```

A suíte constrói uma base assinada sintética, executa a CLI, simula perda da confirmação após publicação atômica em SQLite e reabre a cadeia assinada. Nenhum provedor externo é necessário.

## CLI independente

Forneça os mesmos parâmetros de confiança e diretório de objetos da operação `verify-7b-full` descrita em [Readiness Ops](README.md). Fixe os parâmetros esperados e a âncora de confiança independentemente dos objetos avaliados. Não inclua chaves privadas. Na ausência de parâmetros, somente `status` funciona fora do host.

```sh
python -m tools.readiness_ops.certification_runner status --journal "$JOURNAL" --run-digest "$RUN"
python -m tools.readiness_ops.certification_runner preflight --journal "$JOURNAL" --run-digest "$RUN" --params "$PARAMS" --store "$STORE"
python -m tools.readiness_ops.certification_runner simulate --journal "$JOURNAL" --run-digest "$RUN" --params "$PARAMS" --store "$STORE"
python -m tools.readiness_ops.certification_runner verify --journal "$JOURNAL" --run-digest "$RUN" --params "$PARAMS" --store "$STORE"
```

`preflight` exige diário novo para o contexto e verifica o conjunto sintético completo (`fixture_ready`). `simulate` e `verify` reproduzem a verificação de evidências já coletadas sem registrar intenções. `verified` indica verificação da evidência fornecida. A CLI não atesta que o banco ainda aponta para esse certificado. Para conferir o estado corrente, o host precisa reler o banco. `status` descreve somente o diário. Um erro ou estado incerto retorna código 1, e erro de argumentos retorna 2.

## Host de ensaio isolado

O host confiável injeta as dependências em Python. Não há configuração de produção, descoberta de plugins nem caminho para passar credenciais pela CLI. Construa `OfflinePair` com dois transportes simulados, o mesmo armazenamento de evidências usado pelo verificador e um selador que grave o par assinado e a referência recuperável antes de retornar. Construa `Publication` com o serviço de certificação, a mesma política do verificador e tempos de ensaio explícitos. Esta versão cobre publicação inicial em identidade descartável sem antecessor.

```python
from tools.readiness_ops.certification_runner import CertificationRunner, OfflineSteps

steps = OfflineSteps(
    preflight=check_offline_admission,
    collect=pair.collect,
    recover=read_signed_subject,
    verify=publication.verify,
    publish=publication.publish,
    read_head=publication.read_head,
)
runner = CertificationRunner(journal, pair.run.content_digest, steps)
report = runner.run()
```

Também é possível passar `steps` a `main(argv, steps=steps)`. Os comandos `run` e `resume` sem um host injetado são bloqueados. A admissão deve comprovar isolamento, validade, escopo e vínculo com o contexto antes da coleta e novamente antes de publicar. A função de recuperação só lê resultados assinados e já persistidos para o mesmo contexto, sem fechar lacunas com nova chamada. O host injetado faz parte da base de confiança. Não conecte transportes reais.

## Interrupções e retomada

O diário usa arquivos JCS imutáveis por etapa, com publicação exclusiva, sincronização em disco e releitura. Ele é um controle local de retomada. As reservas e o CAS continuam sendo as autoridades transacionais.

| Estado local | Conduta |
| --- | --- |
| `new` | Checar a admissão e gravar a intenção antes da coleta dupla. |
| `collection_in_doubt` | Usar `resume` após parar o executor anterior. Sem par recuperável, manter em quarentena. Nunca repetir a coleta. |
| `sealed` | Revalidar as assinaturas e a admissão. Somente `resume` pode avançar uma execução interrompida até a primeira intenção de publicação. |
| `publication_in_doubt` | Reler a cadeia e o head. Conferir também o digest confirmado se disponível. Nunca repetir a publicação. |
| `recorded` | Revalidar a cadeia e comparar com o head persistido via `verify` do host. |
| `blocked` | Uma divergência conhecida do par grava `rejected` e impede a retomada com evidência substituta. Interromper e investigar conteúdo divergente, evidência ausente ou admissão inválida. |

Em caso de perda do diretório, não inicie outro ensaio com o mesmo contexto. Isole os artefatos e reconcilie reservas, recibos e head antes de qualquer decisão. `complete` é um resultado de ensaio com releitura bem-sucedida. Não concede aprovação operacional.

## Vínculo da retomada

O checkpoint `collected` fixa o digest do registro recebido antes da primeira verificação. Se a verificação falhar, a retomada só pode reavaliar o mesmo registro. Uma intenção sem resultado exige recuperação dos recibos originais nos ledgers. A verificação somente leitura pode devolver `verified` sem criar o selo. Ela nunca publica. Diários antigos com selo e sem `collected` ficam bloqueados para reconciliação manual. Não recrie a execução nem edite os checkpoints.

A consulta `status` sempre lê apenas o diário. Nos demais comandos, não misture as opções de verificação de arquivos com um host injetado.

### Recuperação sem seleção local

Use o método `recover` de [ConsumedPairRecovery](certification_recovery.py)
como callback de `OfflineSteps`. Forneça o contexto da execução, a seleção
Gate 3 e os dois localizadores de autorização fixados **antes da coleta**,
os ledgers independentes, o armazenamento enumerável e o verificador
completo vinculado à política original. O parâmetro opcional `checkpoint`
recebe o caminho de `selection.json` se o host produzir esse arquivo.

Depois de parar o escritor, use um espaço isolado com listagem completa e
consistente. A busca lê os objetos do espaço inteiro. Não use uma listagem
parcial, um índice eventual ou um bucket compartilhado. Um registro elegível
deve vincular as duas reservas consumidas, as execuções, os consumos e os
resultados assinados. A recuperação revalida a cadeia completa. A ausência
de seleção local permite essa busca. Uma seleção presente e incorreta bloqueia
a retomada. Nenhum checkpoint arbitra entre duas cadeias possíveis.

Veja os [ensaios com interrupção do processo](REHEARSAL.md#interrupção-e-retomada).
