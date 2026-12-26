# Inspeção da composição privada

NON-PRODUCTION. `private_composition.py` confere, offline, se os descritores do candidato Pipeboard e da referência Meta correspondem ao [contrato privado](PRIVATE_CONTRACT.md), à decisão v3 e à composição registrada. Não cria transportes, não lê ambiente nem credenciais e não altera o [executor sintético](OPERATIONAL_EXECUTOR.md). Mesmo com `composition=PASS`, `activation` é `DENIED`, `status` e `operational` são `BLOCKED`, `authorization` é `NOT_GRANTED`, e `dispatch_available` e `effect_authorized` são falsos.

## API

```python
# Custodiante, por canal independente:
registrado = composition_digest(subject, descritores, slots)  # subject vem de private_contract.bind

# Conferência:
relatorio = inspect(contrato, referencia, retida, decision_report=decisao_v3, evidence=evidencias,
                    environment_ref="env:homologacao-1", descriptors=descritores,
                    registered_digest=registrado, at=instante, uncertainty_ms=incerteza)
```

Os descritores são objetos fechados:

| Lado | Campos | Valor exigido |
| --- | --- | --- |
| `candidate` | `provider`, `base_url`, `driver_contract_digest` | `pipeboard`, `https://candidate.invalid`, o do Gate 3 |
| `reference` | `provider`, `base_url`, `selected_meta_api_version` | `meta`, `https://reference.invalid`, a do Gate 3 |

Os slots vêm do contrato e só aceitam `slot:synthetic-candidate` e `slot:synthetic-reference`, com sufixo numérico opcional de até três dígitos (`-2`) para substituir um slot revogado.

## Runbook

1. Recalcule a [decisão v3](DECISION.md). Não use a que veio no pacote.
2. O custodiante confere os descritores e registra `composition_digest` para o SHA, o escopo e o ambiente. Nunca calcule o digest esperado a partir do material em conferência.
3. Prepare o contrato e a referência conforme o [contrato privado](PRIVATE_CONTRACT.md), com os mesmos descritores e slots.
4. Chame `inspect` e trate os bloqueios.
5. Se `private.retain_digest` existir, retenha a referência como no contrato privado, mesmo com a composição bloqueada.

| Verificação bloqueada | Ação |
| --- | --- |
| `preparation` | Seguir `private.next_actions` |
| `profile` | Conferir descritores, destinos, slots e fatos do Gate 3 |
| `binding` | Refazer os transportes do contrato a partir dos descritores aprovados |
| `registration` | Obter do custodiante o digest deste SHA, escopo e ambiente |

`profile`, `binding` e `registration` são avaliadas em sequência: um bloqueio mantém as seguintes bloqueadas.

## Limites

- Somente destinos reservados `.invalid`. Inspecionar um destino real exige nova release revisada.
- O digest registrado não é assinado. A confiança depende do canal do custodiante.
- `decision_report` e `at` devem vir de fonte confiável. Use a mesma amostra de tempo e incerteza na decisão e na inspeção. A função não os recalcula nem autentica.
- Revogação e parada seguem o contrato privado (contrato, cerimônia, descritor, principal ou slot). O digest da composição não é item revogável.
- A composição não cobre relógio, alvos da execução, caminho, timeouts ou limite de resposta dos transportes.
- Um relatório não é admissão operacional e não habilita ativação.

## Testes

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -W error tests/readiness_ops/test_private_composition.py \
  tests/readiness_ops/test_private_contract.py tests/readiness_ops/test_readiness_ops_hygiene.py
```
