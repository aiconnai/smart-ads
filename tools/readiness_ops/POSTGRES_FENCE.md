# Exclusividade persistente do escritor

NON-PRODUCTION. `postgres_fence.py` leva a [custódia simulada](CUSTODY.md) para o PostgreSQL. Cada cerimônia tem uma inscrição permanente, uma geração, uma cabeça de checkpoint e um único token de concessão válido. Nenhum resultado autoriza efeito operacional.

## Uso

```python
fence = PostgresFence(connect)                    # supervisor
fence.install_schema()                            # cria ou verifica
fence.protect_destination("minha_tabela")         # exige ceremony_digest TEXT NOT NULL
lease = fence.enroll(inspection, trusted_digest)  # uma única vez por cerimônia

writer = FencedWriter(connect, lease)             # escritor
writer.write(head_digest, "effect:1", payload_digest,
             lambda cur: cur.execute("INSERT INTO minha_tabela (ceremony_digest, valor) VALUES (%s, %s)", dados))
writer.advance(successor, successor_digest)
```

`connect` abre conexões em autocommit, com linhas em tupla e `search_path` fixo no esquema da cerca. `inspection` vem de [inspect_checkpoint](CEREMONY_IDENTITY.md), e o digest aprovado chega por canal separado.

| Situação | Interface |
| --- | --- |
| O módulo escreve em tabela própria | `FencedWriter.write` |
| O módulo já controla a transação | `fence_effect(cur, lease, ...)` após `BEGIN` e antes das escritas, na mesma conexão |
| O armazenamento abre a própria transação, como `LiveCertHeadStore` | `fenced_connection_factory(connect, lease, ...)` no lugar da fábrica de conexões |
| Recuperação e supervisão | `status`, `revoke`, `replace`, `reconcile_effect` |

## Garantias

- O registro do efeito e a escrita no destino são confirmados juntos ou desfeitos juntos. O identificador do efeito é único por cerimônia, inclusive entre gerações.
- A linha da cerimônia fica bloqueada até o fim da transação. `replace` e `revoke` esperam o escritor em andamento. Quando retornam, a geração anterior não confirma mais nada.
- `replace` só avança se geração e cabeça forem as esperadas. Em disputa, há um vencedor.
- Uma tabela com `protect_destination` recusa qualquer linha fora de uma transação com efeito registrado para a mesma cerimônia, mesmo em SQL direto.
- A revogação persiste. Reinício do servidor, promoção de réplica ou restauração em outro servidor também invalidam a concessão, até um novo `replace`.

## Erros e retomada

1. `FenceLostError`: encerre o escritor. Não repita com a mesma concessão.
2. `FenceUnavailableError`: nada foi confirmado por essa chamada. Restabeleça o serviço e consulte `status`.
3. `FenceOutcomeUnknownError`: o resultado do COMMIT é desconhecido. Em `write`, use `reconcile_effect`. Em `enroll` ou `replace`, consulte `status` e faça `replace` a partir da geração lida, pois o token perdido não é recuperável. Em `advance` ou `revoke`, consulte `status`.
4. Com `LiveCertHeadStore`, a perda da resposta aparece como `LiveCertHeadError`. Use `reconcile_effect` antes de qualquer nova tentativa.
5. Ao substituir um processo, isole o anterior e chame `replace`. Não reaproveite a concessão.

## Limites

- Supervisor e escritor são classes separadas, mas este módulo não cria papéis de banco. Sem permissões distintas, um escritor malicioso pode chamar `replace`. O dono das tabelas ou um superusuário pode desligar os gatilhos.
- Quem possui o token é o escritor. Guarde-o em local privado e desative o registro de parâmetros SQL. Dois processos com o mesmo token não são distinguidos, embora o efeito continue único.
- `live_certification_head` não recebe o gatilho de destino, porque sua verificação exige o conjunto exato de gatilhos. Ali a exclusividade vale para quem usa `fenced_connection_factory`. A integração deve retirar o acesso direto.
- Só há proteção para escritas nesse mesmo banco. Chamadas a provedores, arquivos e o journal ficam fora da transação.
- `payload_digest` é declarado pelo chamador e não é comparado ao conteúdo gravado.
- Não há expiração por tempo. O supervisor decide a substituição. Um escritor parado dentro de `write` é desconectado após 30 s, e `replace` desiste após 5 s de espera.
- Uma restauração antiga perde os efeitos posteriores à cópia. Confira a [cópia integral](JOINT_RECOVERY.md) antes de `replace`. Se a cópia voltar ao mesmo servidor sem reiniciá-lo, uma concessão já revogada pode reaparecer como ativa. Nesse caso, faça `replace` antes de liberar qualquer escritor. Dois servidores ativos com cópias da mesma cerca não são detectados.

## Testes

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -rs -W error tests/readiness_ops/test_postgres_fence.py
```

Sem `SMART_ADS_TEST_POSTGRES_DSN`, só os contratos puros rodam. O job PostgreSQL existente já inclui este diretório e executa os demais no servidor descartável. O reinício do servidor é simulado alterando o instante gravado.
