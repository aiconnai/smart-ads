# Custódia das transições (`NON-PRODUCTION`)

Antes de cada operação protegida, o [executor](OPERATIONAL_EXECUTOR.md) grava na [cerca](POSTGRES_FENCE.md) uma marca de início permanente. Quem perdeu a concessão não grava a marca e, por isso, não inicia a operação. O executor continua desligado por padrão, e nenhum resultado autoriza efeito operacional.

## Ordem

1. O executor confere custódia, relógio e validade, como antes.
2. Ele grava a marca em uma transação que bloqueia a cerimônia e confere concessão, geração e head.
3. A operação só começa depois do COMMIT.
4. Depois de construir o transporte e antes de chamar o provedor, o executor revalida a cerimônia, a admissão, a release, a concessão, o head e o piso. Reserva cinco segundos adicionais na verificação dos vencimentos para preservar a margem integral da chamada. O tempo monotônico desde o início da leitura autenticada até a última conferência de custódia precisa caber nesses cinco segundos. O cálculo de validade não altera o piso assinado.

| Marca de início | Operação | O que a conclui |
| --- | --- | --- |
| `transition:reserve:<lado>` | Reserva no livro | `transition:credential:<lado>` |
| `transition:credential:<lado>` | Entrega da credencial | `transition:dispatch:<lado>` |
| `transition:dispatch:<lado>` | Chamada ao provedor | `transition:response:<lado>` |
| `transition:publication` | Assinaturas, objetos e head | `publication:initial` |

`<lado>` é `candidate` ou `reference`. Cada marca é única por cerimônia, inclusive entre gerações.

## API

```python
TransitionCustody(connect, lease, head_digest, admission_digest).record(transition)  # escritor
inspect_transitions(connect, ceremony_digest)                                        # supervisor, após revoke
```

## Depois de uma parada

1. Isole o processo antigo e chame `PostgresFence.revoke`. Quando ele retorna, nenhuma marca nova entra.
2. Chame `inspect_transitions`. Com a concessão ativa, a consulta é recusada.
3. Aja conforme o estado e só então use `replace`.

| Estado | Significado | Ação |
| --- | --- | --- |
| `not_started` | Este executor não iniciou a operação | Nada a reconciliar nela |
| `in_doubt` | Falta a marca de início ou a de conclusão. A operação pode ter ocorrido, estar em andamento ou não ter começado | Consulte o livro de reservas, o provedor ou o head. Não repita. |
| `settled` | A operação retornou a um escritor válido | Confirme o consumo no livro de reservas |

`collection_in_doubt` continua sem retomada, mesmo com tudo em `not_started`. Para `publication_in_doubt`, `resume` apenas relê. Se a publicação não começou, use a [reconciliação administrativa](PUBLICATION_CLOSURE.md).

## Papéis do banco

Execute como dono do esquema, com permissão para criar papéis, depois de instalar a cerca e o head. Troque `fence_schema` pelo esquema real e associe cada papel a um login distinto.

```sql
CREATE ROLE fence_executor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE fence_supervisor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE ON SCHEMA fence_schema TO fence_executor, fence_supervisor;

GRANT SELECT ON fence_schema.ceremony_writer_fence TO fence_executor;
GRANT UPDATE (floor_instant_us, floor_lower_us, floor_generation, floor_attestation, floor_proof)
    ON fence_schema.ceremony_writer_fence TO fence_executor;
GRANT SELECT, INSERT ON fence_schema.ceremony_writer_effect TO fence_executor;
GRANT SELECT, INSERT ON fence_schema.live_certification_head TO fence_executor;
GRANT UPDATE (row_digest) ON fence_schema.live_certification_head TO fence_executor;
GRANT SELECT, INSERT ON fence_schema.live_certification_head_history TO fence_executor;

GRANT SELECT, INSERT ON fence_schema.ceremony_writer_fence TO fence_supervisor;
GRANT UPDATE (head_digest, head_json, head_sequence, generation, lease_hash, lease_state, authority)
    ON fence_schema.ceremony_writer_fence TO fence_supervisor;
GRANT SELECT ON fence_schema.ceremony_writer_effect TO fence_supervisor;
```

- O executor não consegue matricular, substituir, revogar nem avançar o head da cerimônia. `advance` fica com o supervisor.
- `UPDATE (row_digest)` existe só porque `SELECT ... FOR UPDATE` exige alguma permissão de escrita. O gatilho recusa alterar essa coluna sozinha.
- Nenhum dos dois pode ser dono das tabelas. O dono e um superusuário conseguem desligar os gatilhos.
- Entregue o token da concessão só ao executor e desative o registro de parâmetros SQL.

## Limites

- A marca não é atômica com provedor, livro de reservas, arquivos ou diário. Uma revogação logo após a marca não interrompe a operação já iniciada. Ela aparece como `in_doubt`.
- Se o COMMIT da marca ficar sem resposta ou demorar mais de 5 segundos, a operação não começa, mas a marca pode ficar gravada como `in_doubt`.
- A margem adicional cobre o envio ao provedor. Nas demais etapas, o prazo da marca não é descontado da validade conferida. Ainda há um intervalo entre a última verificação e a chamada externa. Isole o processo antigo antes de reconciliar.
- `settled` não prova consumo nem certificação. O livro de reservas e o head continuam sendo a fonte.
- O diário local não passa pela cerca. Um escritor revogado ainda pode gravar nele, sem iniciar operação externa.
- As permissões não impedem o executor de inserir direto em `live_certification_head`.
- Uma cópia restaurada não conhece marcas posteriores a ela. `not_started` só vale para o banco mais recente.

## Testes

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -rs -W error tests/readiness_ops/test_transition_custody.py
```

Os casos `shim` usam SQLite e não comprovam bloqueios, gatilhos nem permissões. Os casos `postgresql` exigem `SMART_ADS_TEST_POSTGRES_DSN` com superusuário e aplicam o SQL acima a papéis descartáveis.
