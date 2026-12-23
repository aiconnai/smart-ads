# Executor operacional (`NON-PRODUCTION`, desligado por padrão)

`operational_executor.py` compõe, para uma homologação futura, a admissão de release, a reobservação temporal, a
cerca PostgreSQL e o `CertificationRunner` existente. Ele não substitui o `OfflineHost`. Esta versão só executa em
ensaio sintético: não há fonte de credencial real nem candidato com rede, e a referência só aceita HTTP em
`127.0.0.1` ou `::1`. Abrir qualquer um desses limites exige outra versão revisada, não configuração.

## Uso

```python
executor = OperationalExecutor(
    admission, admission_key, pins, release_dir, release_pin, contract, composition, clock,
    Custody(connect, lease), candidate, reference, certification, closure_ledger)
executor.execute("run")          # preflight, run, resume, verify ou status
main(["run"], executor=executor)  # imprime o mesmo resultado em JSON
```

Sem executor injetado, a linha de comando responde `blocked` e sai com código 1. Não existe opção, variável de
ambiente ou módulo que o ligue. A saída traz só `status`, `effect_authorized: false`, digests e `time_floor`.

## Admissão assinada

`smart_ads/operational_admission/v2` é um documento fechado, assinado em Ed25519 por uma chave que não pode constar
do registro da cerimônia. Ele fixa ambiente, ação (`run` ou `resume`), cerimônia, head, geração, evidência, pins,
recibo de CI, piso de tempo, datas da publicação, validade e o digest independente `closure_tip`.
Use `null` assinado somente quando o supervisor comprovar a ausência de decisões para o run. A versão 1 é recusada. Relatório v3, booleano ou dicionário sem essa
assinatura nunca autoriza.

## O que é verificado e quando

1. Antes de tocar banco, relógio ou diário: assinatura, escopo, transportes, geração e digests.
2. Em cada amostra de relógio: lease e head no PostgreSQL, assinatura do relógio, piso de tempo e validade.
3. Antes de cada credencial e da publicação: também o inventário completo, com margem de 60 segundos.
4. Antes de cada reserva, credencial, chamada e publicação: uma [marca de início](TRANSITION_CUSTODY.md) permanente,
   que um escritor revogado não consegue gravar.
5. Na publicação: o efeito `publication:initial` e o head são gravados na mesma transação cercada.

O executor consulta o [livro de incidentes](PUBLICATION_CLOSURE.md) sob a mesma trava do diário antes de
entregar qualquer comando ao runner. Uma decisão terminal sem sucesso bloqueia o comando. O operador
consulta o motivo pelo comando separado `review`. A confirmação exige releitura do mesmo head.

Uma execução altera o diário, então a mesma admissão não inicia outra. Coleta incerta nunca é repetida.

## Passagens entre responsáveis

| Quem | Entrega |
| --- | --- |
| Supervisor | Matrícula da cerimônia, lease e, após parada, `replace`, `inspect_checkpoint` e `advance` |
| Aprovador | Nova admissão para o head atual, com o último `time_floor` conhecido |
| Implantação | Portas confiáveis, chave do aprovador, banco único para cerca e head, papéis do banco |
| Operador | Executa um comando e devolve o resultado ao supervisor |

Para `publication_in_doubt`, o supervisor avança o head e o aprovador assina `resume`, que apenas relê. Se a janela
de evidência já venceu, use a [reconciliação administrativa](PUBLICATION_CLOSURE.md).

## Garantias pendentes

- A chave do aprovador e as portas injetadas são raízes de confiança. As barreiras pegam erro de montagem, não um
  processo hostil.
- A cerca cobre só a transação do head e as marcas de início. Transição, certificado, reservas e chamadas ficam fora
  dela, com a custódia conferida ao gravar a marca. O diário não tem marca.
- `live_certification_head` não tem gatilho de destino. O acesso direto precisa ser retirado por permissões do banco.
- A composição matriculada descreve endpoints HTTPS futuros e não está vinculada ao transporte local do ensaio.
- As datas assinadas são verificadas em ordem. Antes do CAS, o instante publicado deve estar no passado ou no limite inferior da amostra autenticada. A data continua declarada pelo aprovador.
- O [piso persistente](TIME_FLOOR.md) cobre o banco vigente. Após restaurar, exija uma referência externa recente.
- Para coleta inconclusiva, use `reconcile-collection`. A custódia do livro e a prevenção de nova matrícula indevida dependem do supervisor.
- Os testes usam SQLite no lugar da cerca. Bloqueio, gatilhos e reinício só são exercitados nos casos PostgreSQL,
  pulados sem um banco descartável.
