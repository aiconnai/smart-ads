# Cópia e restauração conjunta

**NON-PRODUCTION** · **`effect_authorized: false`**

`joint_backup.py` grava num único conjunto o banco inteiro (ledgers, cabeça certificada e [cerca do escritor](../readiness_ops/POSTGRES_FENCE.md)), o journal e os objetos. `joint_backup_pg.py` é o adaptador PostgreSQL 18.

## Uso

```python
layout = Layout(ledger_schemas=("ledger_a", "ledger_b"), head_schema="head", fence_schema="fence")
database = Postgres18Database(dsn=dsn, layout=layout, connect=psycopg.connect,
                              pg_dump="/caminho/pg_dump", pg_restore="/caminho/pg_restore")

receipt = backup(volume, conjunto, database, ceremony_digest=cerimonia, run_digest=run)
# Guarde receipt.manifest_digest fora do conjunto e do volume, sob custódia separada.

report = restore(conjunto, volume_novo, banco_vazio, trusted_manifest_digest=digest_aprovado)
```

`volume` contém `journal/` e os objetos. Todos os caminhos são absolutos e sem links. `banco_vazio` é outro `Postgres18Database`, com o mesmo `Layout`, apontando para outro cluster.

## Captura

1. Pare o executor, o supervisor da cerca e qualquer outro escritor do banco e do volume.
2. `backup` toma a trava do journal. Um executor ativo causa recusa.
3. O estado do banco, da cerca e dos arquivos é lido antes e depois da cópia. Qualquer diferença recusa o conjunto.
4. O journal precisa conter tudo o que a cabeça da cerca já registrou.

## Restauração

A restauração recusa um conjunto cujo manifesto difira do digest informado, um membro alterado, ausente ou excedente, um destino ocupado ou o mesmo cluster da origem. Depois de importar o banco, compara os esquemas e a cerca, **revoga a concessão restaurada** e só então cria `volume_novo`. A origem não é consultada. Nenhuma coleta ou publicação é executada.

Para retomar, confirme o isolamento do escritor anterior e chame `PostgresFence.replace` com a geração e a cabeça do `report`. Depois, o executor deve apenas reconciliar as intenções do journal.

Após uma recusa a partir de `database_restore`, descarte o banco de destino.

## Tempos

`timings_ms` separa as etapas. Na captura, `quiescence_ms` cobre todo o período com o journal travado e inclui `observe_ms`, `copy_ms`, `dump_ms` e `confirm_ms`. Na restauração há `verify_set_ms`, `copy_ms`, `database_restore_ms`, `validation_ms`, `quarantine_ms` e `publish_ms`. São medições locais, não provam RPO nem RTO.

## Limites

- O digest externo é a única prova de atualidade. Quem apresentar um conjunto antigo junto com o digest antigo será aceito.
- A trava POSIX vale para uma máquina e só para quem a respeita. As leituras antes e depois não impedem um escritor externo, apenas detectam mudanças visíveis.
- A cópia não é cifrada nem assinada e pode conter dados privados. Proteja o diretório e o transporte, preservando os modos dos arquivos.
- Papéis, donos e permissões do banco não são restaurados. Reprovisione-os antes de liberar escritores. Configurações de banco e de cluster também ficam de fora.
- A comparação cobre tabelas, colunas, índices, restrições, gatilhos, funções, sequências e linhas por nome. Não compara o texto de restrições, índices, visões ou tipos, nem objetos grandes.
- As linhas de cada tabela são lidas em memória pelo driver. Não há medição para volumes grandes.
- Com senha, as ferramentas a recebem por `PGPASSWORD`. Um intermediário como `docker exec` pode não repassar o ambiente.
- Provedores externos, chaves, o arquivo de referências fora do volume e a custódia do digest não fazem parte do conjunto.

## Testes

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -rs -W error tests/runtime_host/test_joint_backup.py tests/runtime_host/test_joint_backup_postgres.py
```

O primeiro usa um banco simulado. O segundo exige os dois clusters PostgreSQL 18 descartáveis do CI e é ignorado sem eles. O [ensaio anterior](../readiness_ops/JOINT_RECOVERY.md) e seu auxiliar de cópia continuam independentes.

## Resultado incerto após renomeação

Se a sincronização do diretório pai falhar após a renomeação, PublicationUncertain indica um destino visível sem durabilidade confirmada. Não sobrescreva nem libere o destino. Para a cópia, confira a referência por canal independente e use reconcile_set com o digest aprovado para verificar todos os membros e sincronizar novamente. Para a restauração, mantenha a quarentena do banco e do volume, confira a âncora e repita somente em outro destino vazio após a reconciliação. O digest da exceção identifica o incidente e não substitui a aprovação.
