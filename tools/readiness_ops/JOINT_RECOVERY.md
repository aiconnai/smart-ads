# Troca de executor em ensaio isolado

O [teste de recuperação conjunta](../../tests/readiness_ops/test_joint_recovery.py) usa apenas a cerimônia sintética. Execute na raiz do checkout.

```sh
PYTHONPATH=.:src python -B -m pytest -q -rs -W error tests/readiness_ops/test_joint_recovery.py
```

O processo filho grava a publicação e pausa antes de receber a confirmação. Um segundo escritor tenta adquirir a trava de supervisão mantida fora do volume. O teste exige recusa e encerra o primeiro processo com SIGKILL. A trava POSIX representa a exclusão em uma máquina. O operador ainda precisa comprovar isolamento entre máquinas e impedir que o executor anterior volte a escrever.

O supervisor guarda o checkpoint do journal quiescente e faz uma cópia independente antes de retirar o volume original. O substituto restaura o journal, o repositório de objetos e os dados de execução. A inspeção exige o sucessor do checkpoint inicialmente aprovado e rejeita uma cópia anterior. A retomada deve reler o resultado original, sem repetir coleta ou publicação. O servidor local recebe uma única requisição.

- SQLite copia os bancos fechados e arquivos auxiliares junto do volume. O teste também ensaia cópias sem objetos, sem cada um dos ledgers ou sem head.db.
- PostgreSQL usa os dois clusters descartáveis existentes no CI. Transfere separadamente os schemas dos dois ledgers e da publicação para outro cluster com pg_dump e pg_restore depois de interromper o escritor. O teste aponta cada conexão separadamente para um schema ausente e exige recusa na abertura, sem novo compare-and-set. O banco de origem precisa permanecer acessível para essa transferência. A ausência do ambiente PostgreSQL local aparece como caso ignorado.

O resultado sintético de `run_drill` mede `detection_ms` entre a ordem de parada e a confirmação de morte, `restore_ms` durante restauração e inspeção, e `resume_ms` durante a retomada e conferência do resultado. O exercício pressupõe cópia recuperável e checkpoint independente. Não mede a perda antes da última cópia, PITR, a latência de um monitor real ou as metas operacionais de RPO e RTO. O alvo operacional permanece em `NOT_EVALUATED`.
