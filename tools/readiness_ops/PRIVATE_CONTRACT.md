# Contrato de preparação da homologação privada

NON-PRODUCTION. `private_contract.py` confere, offline, se a preparação de um ambiente privado está coerente. Não executa, não lê credenciais, não consulta provedores e não substitui o [executor](OPERATIONAL_EXECUTOR.md). Mesmo com `preparation=PASS`, `status` e `operational` continuam `BLOCKED`, `authorization` continua `NOT_GRANTED`, e `dispatch_available` e `effect_authorized` continuam falsos.

## Uso

```python
subject = bind(decisao_v3, evidence, "env:homologacao-1")  # exige engenharia PASS
entrada = transport_entry("candidate", descritor, "slot:synthetic-candidato")
relatorio = assess(contrato, referencia, retida, subject, at=instante, uncertainty_ms=incerteza)
```

1. Recalcule a [decisão v3](DECISION.md) e gere o `subject` a partir dela. Não o copie do contrato recebido.
2. Monte o contrato com a política `POLICY` sem alterações.
3. O custodiante confere o contrato, calcula seu digest e emite a referência de sequência 1 por canal independente.
4. Chame `assess` com a referência atual e a última retida. Na primeira conferência, as duas são a de sequência 1.
5. O custodiante retém a referência válida indicada por `retain_digest` mesmo quando uma parada, revogação ou divergência de escopo bloqueia a preparação. Serialize a atualização e confira o predecessor antes de aceitar outra consulta. Sem esse campo ou se a gravação falhar, mantenha a suspensão, sem voltar à referência anterior.

## Contrato `smart_ads/private_preparation/v1`

Os objetos são fechados. Qualquer campo extra bloqueia.

| Campo | Conteúdo |
| --- | --- |
| `subject` | Repositório, branch, SHA, cerimônia, checkpoint, escopo, `environment=private_homologation` e `environment_ref` |
| `policy` | Cópia exata de `POLICY`: ambiente do [ADR-0002](../../docs/adr/ADR-0002-runtime-infrastructure.md), escopo de leitura, relógio, permissões, parada e autoridade negada |
| `principals` | Um `principal:` opaco e distinto para cada papel |
| `transports` | Para `candidate` (Pipeboard) e `reference` (Meta), provedor, digest do descritor e `slot:synthetic-*` |
| `issued_at_utc`, `valid_until_utc` | Janela da preparação. O fim encerra o contrato |

| Papel | Permissões |
| --- | --- |
| `release` | Atestar a release |
| `custodian` | Reter a referência, revogar e parar |
| `supervisor` | Matricular, substituir e revogar o escritor, avançar o head |
| `executor` | Registrar efeito e piso temporal |
| `reviewer` | Comparar provedores |
| `approver` | Revisar evidências. O contrato não registra aprovação |

`DATABASE_GRANTS` traz como dados as permissões de banco de [TRANSITION_CUSTODY.md](TRANSITION_CUSTODY.md). Só `executor` e `supervisor` têm acesso ao banco. A política privada retira INSERT e UPDATE do executor nas tabelas de publicação e histórico. A publicação direta fica proibida.

## Referência `smart_ads/private_reference/v1`

Contém `contract_digest`, `sequence`, `predecessor`, `state`, `time_floor`, `revoked`, `issued_at_utc` e `valid_until_utc`.

- **Sucessão:** só vale a própria referência retida ou a sucessora direta, com o digest da anterior em `predecessor`. Revogações, estado e piso temporal nunca regridem.
- **Atualidade:** a validade e a idade máxima de 900 s precisam superar o instante, a incerteza e a margem de 60 s.
- **Relógio:** o instante e seu limite inferior não podem ficar abaixo do piso. A incerteza máxima é de 1.000 ms.
- **Revogação:** `revoked` aceita digests do contrato, da cerimônia ou do descritor, principais e slots.
- **Parada:** `state` avança de `open` para `stopped` ou `terminated`, sem volta.

## Tratar bloqueios

| Estado | Ação |
| --- | --- |
| `MISSING` | Solicitar ao custodiante a referência atual ou a retida |
| `EXPIRED` | Em `reference`, obter a sucessora direta se vigente. Se a intermediária expirou sem retenção, suspender e preparar outro contrato com o custodiante. Em `clock`, encerrar e preparar outro contrato |
| `ROLLBACK` | Parar. Foi apresentada uma referência anterior à retida |
| `REVOKED` | Suspender o item e preparar outro contrato |
| `STOPPED`, `TERMINATED` | Revogar o escritor, congelar o diário, preservar as evidências e reconciliar sem repetir |
| `BLOCKED` | Conferir o campo indicado em `next_actions` |

## Limites

- O contrato e a referência não são assinados. A confiança depende do canal independente do custodiante.
- A ferramenta não guarda a última referência. Se a retida estiver desatualizada, um retrocesso até ela não é detectado.
- `at` deve vir de amostra já autenticada. A função não verifica a assinatura do relógio.
- Principais distintos não provam pessoas distintas, e a política não aplica permissões no banco.
- O descritor é vinculado só pelo digest. Seu conteúdo precisa ser conferido à parte.
- As condições e etapas de parada são declaradas. Nada é interrompido automaticamente.

## Testes

[`_private_contract.py`](../../tests/readiness_ops/_private_contract.py) oferece `private_world` e `successor` para outras suítes.

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -W error tests/readiness_ops/test_private_contract.py \
  tests/readiness_ops/test_readiness_ops_hygiene.py
```
