# Runbook H3.1 — Emissor One-Shot de Permissão (`h31_permit`)

**Escopo estrito:** ambiente **NÃO-PRODUÇÃO** e cluster **PostgreSQL 18 descartável** (`provider_test_*`) apenas. Este componente **nunca** habilita efeitos operacionais, retentativas automáticas ou autorização de release.

## 1. Fronteira de Confiança

- **Supervisor (`PermitIssuer`):** único detentor da fábrica de conexão proprietária (`owner`), com `schema` descartável, `broker_pid`, `receipt_digest`, `expected_payload` e `timeout_s` fixados independentemente na criação.
- **Publicador (`pipe_issuer`):** recebe apenas uma ponta de `multiprocessing.Pipe` e o callback `issue(tx, schema, receipt_digest, payload)` para uso em `private_managed.publish(..., issue=...)` (mutuamente exclusivo com `authority=`). Não recebe `owner`, credenciais nem DSN.

## 2. Contrato IPC e Falha Fechada

- **Transporte:** somente `send_bytes` / `recv_bytes` sobre `multiprocessing.Pipe` com JSON UTF-8 estrito limitado a `16_384` bytes na requisição e `256` bytes na resposta (`pickle` é proibido e rejeitado).
- **Validação estrita:** chaves exatas `{"v", "tx", "schema", "receipt_digest", "payload"}` com `v == 1`, rejeição de chaves duplicadas, `NaN`/`Infinity`, campos extras (como `dsn`) e divergência de tipo ou digest.
- **Sem vazamento:** exceções `PermitError` e respostas IPC emitem apenas códigos estáticos fechados (`denied`, `invalid`, `tamper`, `session`, `replay`, `timeout`), nunca payloads brutos, segredos, DSN ou mensagens internas do banco.

## 3. Verificações no PostgreSQL 18

Na transação proprietária com `statement_timeout` e `lock_timeout` locais ao prazo restante:
1. Confirma o esquema proprietário via `private_roles._target`.
2. Consulta `pg_catalog.pg_stat_activity` exigindo `server_version_num / 10000 = 18`, `pid` igual ao `broker_pid` fixado, `datname = current_database()`, `usename = private_broker_*`, `backend_type = 'client backend'`, estado em `('idle in transaction', 'active')`, `backend_xid` compatível com `tx` e `pg_catalog.pg_xact_status(tx::xid8) = 'in progress'`.
3. Insere a linha exata em `<schema>.publication_permit` usando exclusivamente os valores fixados pelo supervisor e o `tx` verificado.

## 4. Política de Replay, Timeout e Incidentes

- O emissor e o cliente IPC são estritamente **one-shot**: qualquer chamada (bem-sucedida, adulterada, expirada ou com erro de banco) consome a instância e bloqueia qualquer reuso (`replay`).
- **Nunca faça retry** após erro de permissão ou timeout. Como o recibo de publicação é consumido antes da emissão, qualquer falha ou incerteza exige **quarentena** (`private_managed.quarantine`) e **reconciliação manual** (`private_reconciliation.reconcile`), sem liberar ou repetir a publicação.

## 5. Verificação

```bash
pytest tests/readiness_ops/test_h31_permit.py
```

Os testes com adaptadores controlados validam IPC, limites, vazamentos, timeouts e replay sem banco; os testes com `direct()` exercitam o fluxo completo contra o PostgreSQL 18 descartável de CI após a integração do parâmetro `issue=` em `private_managed.publish`.

O teste funcional abre uma sessão de broker com login transitório e inicia o
emissor em processo separado por `spawn`. O publicador recebe somente o canal
de emissão, sem a fábrica proprietária. O ambiente descartável de CI administra
os dois lados e usa autenticação local de teste. Isso não comprova isolamento
de credenciais por sistema operacional nem autoriza conexão gerenciada.

O código local `unconfirmed` identifica confirmação perdida após gravar a permissão.
O broker pode ter visto somente o canal fechado. Preserve a evidência em ambos
os lados e mantenha o recibo consumido. A permissão não prova o commit do head.
