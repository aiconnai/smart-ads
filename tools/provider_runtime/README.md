# Execução de referência de chamadas autorizadas

Este módulo fica fora do wheel. Suporta SQLite em disco local (WAL, `synchronous=FULL`,
`fcntl.flock`) e **PostgreSQL 18** via fábrica de conexões diretas `autocommit=True`
(`ReservationLedger.from_connection_factory` + `POSTGRESQL_DIALECT`), migrações SQL versionadas em
`tools/provider_runtime/sql/` (`apply_pg_migrations`) e travas consultivas de sessão por esquema
(`pg_advisory_lock_shared` / `pg_try_advisory_lock` — ADR-0002 §3.5 / D5). Em PostgreSQL, conecte
diretamente sem pooler em modo transação; a perda da sessão da trava impede a finalização e exige
`recover()`. A perda ou restauração de qualquer backend exige quarentena (§3.7). Não execute duas
réplicas SQLite independentes nem use volume de rede.

## Integração

1. O instalador confiável injeta portas de admissão, autorização, seleção,
   relógio, autoridade, credencial, assinatura e transporte. Verifique
   assinaturas e proveniência no limite de confiança. Os objetos resolvidos
   em memória pressupõem essa verificação. Os testes usam dados sintéticos.
2. Use `LiveReservationService.reserve_admitted_call` antes de consultar a
   credencial. O serviço valida a autorização e reserva o par digest e nonce.
3. Use `execute_live_call` com o mesmo ledger e os mesmos resolvedores.
   Ele mantém a trava compartilhada durante execução e finalização. O
   método isolado `fetch_observations` não finaliza o consumo.
4. Depois de obter a credencial, o executor persiste a intenção de despacho.
   A marca indica que pode haver efeito externo. A checagem final acontece
   depois dessa escrita, imediatamente antes de construir o transporte.
   Ao receber a resposta, o executor grava na mesma transação o digest
   da resposta, o instante e o limite inferior do relógio da segunda
   checagem. A finalização recusa o recuo de qualquer um desses valores
   temporais e coloca a reserva em `in_doubt`. Uma chamada concorrente
   recusada antes de obter a reserva não altera o estado da vencedora.
   A transação de consumo lê e valida a reserva sob a mesma trava de
   escrita que protege a gravação. Se o executor for interrompido durante
   a limpeza após o envio, a reserva passa a `in_doubt` e o erro se propaga.
   Se a gravação do consumo falhar sem resposta clara, o executor faz uma
   única leitura do consumo gravado daquela reserva (`observe_consumption` via
   `tools/runtime_readback.py`), sem escrever nada.
   Só devolve sucesso se a cadeia verificada tiver os mesmos bytes canônicos
   que ele montou. Nos demais casos, devolve `finalization_failed`. Sem
   consumo gravado ou com falha na leitura, a reserva passa a `in_doubt`.
   Com consumo divergente, a linha continua terminal em `consumed`. O
   executor nunca repete a gravação nem o envio. Consumo divergente não se
   resolve pela recuperação exclusiva, que só trata linhas `reserved`: trate
   esse caso pela reconciliação descrita abaixo. A linha só fica `reserved`
   se a própria marcação `in_doubt` falhar; nesse caso o erro de
   armazenamento se propaga e a recuperação exclusiva é obrigatória antes
   de retomar.
5. Leia os registros persistidos e verifique os artefatos assinados antes de
   usar o resultado como evidência. O modo sem assinante serve para ensaios.

## Eventos na mesma transação e abortos repetíveis

`ReservationLedger(...)` e `ReservationLedger.from_connection_factory(...)` aceitam dois ganchos opcionais.
Sem eles, o comportamento não muda. Este pacote não importa `tools.runtime_ops`: o instalador confiável
constrói os ganchos e os injeta.

- `tx_event_recorder(cursor, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc)` roda como último
  comando antes do `COMMIT` da própria transição. Se ele falhar, a transição inteira é desfeita. Eventos:
  `reservation_created`, `reservation_claimed`, `reservation_dispatch_started`, `reservation_response_received`,
  `reservation_consumed` e `reservation_in_doubt` (`runtime_kind="provider"`), `quarantine_entered` e
  `quarantine_lifted` (`runtime_kind="quarantine"`). O gancho não pode abrir conexão nem encerrar a transação.
- Em PostgreSQL, o runtime exige que o servidor responda `COMMIT`. Se o gancho engolir um erro SQL, o servidor
  responde `ROLLBACK` sem levantar exceção: a transição falha com `commit_not_confirmed` e nada é despachado. A
  conexão injetada precisa expor `cursor.statusmessage`; sem essa resposta, o runtime também falha fechado.
- Com o gravador ligado, um `quarantine_id` novo que o registro de eventos recusaria é rejeitado antes de qualquer
  trava. Uma quarentena já ativa com um ID assim continua podendo ser levantada: o evento usa
  `quarantine_ref:sha256:<sha256 do ID>`.
- `recorded_at_utc` é o instante autenticado mais recente conhecido pela transição, nunca o relógio do
  processo. Na recuperação, é o último instante gravado na linha. Em `quarantine_entered`, informe
  `authenticated_clock_us`; sem ele, o evento usa o fim do intervalo perdido.
- `retryable_failure_observer(runtime_kind, sqlstate)` é chamado uma vez por aborto `40001` ou `40P01`, depois
  do `ROLLBACK` e antes de o erro ser redigido. O runtime só conta: nunca repete a transação nem o despacho.
  Falha do observador não substitui o erro original.

`apply_pg_migrations` e a verificação de esquema não usam esses ganchos.

## Recuperação

Antes de atualizar, drene os executores e faça um backup consistente do
SQLite. Ao abrir um ledger das versões `20260101` ou `20261212` em SQLite, o runtime verifica o
esquema e atualiza para a versão `20261214`, em uma
transação. Em PostgreSQL 18, aplique previamente `apply_pg_migrations(...)`
antes de abrir o esquema v1 com `ReservationLedger.from_connection_factory(...)`.
Os registros existentes são preservados. Respostas antigas
pendentes na fase 3 não têm a segunda amostra e exigem reconciliação.
Não preencha esses campos manualmente nem misture versões do executor.
O executor anterior recusa o esquema atualizado.

Drene os executores e execute `ReservationLedger.recover(include_unclaimed=True)`
com a trava exclusiva. Inspecione cada linha em `in_doubt` e reconcilie com
o registro externo. Nunca apague, reabra ou repita uma reserva terminal.
O estado local de quarentena não substitui os registros assinados do ADR-0001
§12.4. Qualquer nova tentativa exige reconciliação assinada, autorização humana
e nonce novo. Uma cópia restaurada pode ter perdido consumos posteriores ao
backup. Mantenha a coleta suspensa até reconciliar o intervalo inteiro.

## Validação

Execute no backend SQLite:
`uv run --locked --python 3.12 python -m pytest -q -W error tests/provider_runtime`

Execute em SQLite e PostgreSQL 18 descartável (`psycopg` instalado):
`SMART_ADS_TEST_POSTGRES_DSN='<dsn descartável PG 18>' SMART_ADS_REQUIRE_POSTGRES=1 python -m pytest -q -W error tests/provider_runtime`

Os testes injetam falhas, encerram sessões/processos filhos e inspecionam contadores
de despacho. Nenhum teste acessa uma conta de anúncios. O uso operacional
depende de integração privada e de comprovação do ciclo completo no alvo.

Para integrar com o D4, injete `AuthorityHeadReader(runtime.observe_key_head_identity)`
de `tools.provider_runtime.ports` depois de confirmar que o registrador de chaves
é a autoridade configurada para a coleta. Um registro assinado anterior a
uma reserva recusada não comprova que a transação foi aceita. Após perda
da confirmação de consumo, releia a linha e os comprovantes antes de classificar
o resultado. A quarentena de restauração da seção 3.7 da `ADR-0002` (`R-04`) está
disponível em `ReservationLedger.enter_restoration_quarantine` e
`ReservationLedger.lift_restoration_quarantine` (mantendo `effect_authorized: false` e caráter não produtivo).
