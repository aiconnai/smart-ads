# Piso de tempo durável (`NON-PRODUCTION`)

O `OperationalExecutor` grava no PostgreSQL a maior amostra de relógio que aceitou. O piso sobrevive à queda e à troca de escritor no mesmo banco.
A restauração preserva apenas o piso da cópia. Exija uma referência independente recente na admissão e mantenha a quarentena se ela faltar.
Mesmo `status`, `verify` e `preflight` podem avançar o piso ao aceitar uma amostra dentro da janela da admissão, inclusive se uma etapa posterior falhar. Nenhum resultado autoriza efeito operacional.

## Como funciona

O piso fica na linha da cerimônia em `ceremony_writer_fence`, junto da concessão. Ele guarda o instante, o limite
inferior, a geração que o gravou, a atestação assinada e o hash da concessão usada.

1. `enroll` cria o piso com o instante do primeiro checkpoint.
2. A cada amostra, o executor confere a custódia, lê o relógio e verifica a assinatura.
3. `record_time_floor` bloqueia a linha, confere concessão, geração e head, recusa regressão e grava, tudo na mesma
   transação. A amostra só é usada depois do COMMIT.
4. `replace`, `revoke` e `advance` não alteram o piso. A nova geração o herda.

O piso efetivo é o maior valor entre a admissão assinada, o head e o banco. Um instante igual ao piso é aceito. Um
piso gravado por outro processo tem a assinatura verificada de novo, com o registro fixado, antes da próxima leitura
do relógio.

## API

```python
floor = FencedWriter(connect, lease).record_time_floor(head_digest, attestation)  # TimeFloor
floor = PostgresFence(connect).status(ceremony_digest).time_floor                 # só leitura
```

`TimeFloor` traz `ceremony_digest`, `generation`, `instant_us`, `lower_us` e `attestation`. Esta última é `None`
enquanto o piso ainda é o do `enroll`. As chamadas existentes mantêm a mesma assinatura.

| Erro | Ação |
| --- | --- |
| `FenceTimeFloorError` | A amostra está abaixo do piso. Verifique o relógio e obtenha outra. |
| `FenceLostError` | A concessão não vale mais. Encerre o escritor. |
| `FenceOutcomeUnknownError` | O COMMIT ficou sem resposta. Obtenha uma nova amostra. O piso pode já ter subido. |
| `FenceTamperError` | Piso ou esquema inconsistente. Não prossiga. |

## Backup e restauração

O dump completo já inclui o piso, e a comparação das linhas o confere na restauração. O manifesto também passa a
mostrar `ceremony.time_floor`. Depois de restaurar, faça `replace` e assine a nova admissão com o maior `time_floor`
conhecido.

## Limites

- Uma cópia antiga não conhece amostras posteriores a ela. Só a admissão assinada ou o head podem cobrir essa diferença.
- A cerca não tem chaves: confere formato, instantes e concessão. Quem verifica a assinatura é o executor. Outro
  chamador de `record_time_floor` precisa autenticar a amostra antes.
- O dono das tabelas ou um superusuário pode desligar os gatilhos e reduzir o piso.
- Uma amostra assinada com data futura errada eleva o piso de forma permanente. Não há operação para reduzi-lo.
- O esquema da versão 1 é recusado e não tem migração. Recrie o banco descartável e matricule a cerimônia de novo.
  Conjuntos de backup feitos com a versão 1 também são recusados.
- Cada amostra custa mais uma transação, entre a leitura do relógio e o uso.
- `advance` não compara o novo head com o piso. O piso gravado continua valendo.

## Testes

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -rs -W error tests/readiness_ops/test_time_floor.py
```

Os casos `shim` usam SQLite e não comprovam gatilhos nem bloqueios. Os casos `postgresql` exigem
`SMART_ADS_TEST_POSTGRES_DSN`. A passagem por `pg_dump` e `pg_restore` é conferida em `test_round6_integration.py`.
