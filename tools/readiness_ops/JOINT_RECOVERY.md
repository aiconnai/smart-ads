# Troca de executor em ensaio isolado

O [teste de recuperação conjunta](../../tests/readiness_ops/test_joint_recovery.py) usa apenas a cerimônia sintética. Execute na raiz do checkout.

```sh
PYTHONPATH=.:src python -B -m pytest -q -rs -W error tests/readiness_ops/test_joint_recovery.py
```

O processo filho grava a publicação e pausa antes de receber a confirmação. Um segundo escritor tenta adquirir a trava de supervisão mantida fora do volume. O teste exige recusa e encerra o primeiro processo com SIGKILL. A trava POSIX representa a exclusão em uma máquina. O operador ainda precisa comprovar isolamento entre máquinas e impedir que o executor anterior volte a escrever.

## Cópias sem dependência da origem

O supervisor pausa o escritor na barreira anterior à publicação e captura uma primeira cópia. Depois do CAS confirmado pelo banco, encerra o processo antes da entrega da resposta e captura uma segunda cópia quiescente. Guarde separadamente a referência aprovada do conjunto inteiro, incluindo os hashes dos membros e o checkpoint. No ensaio, o processo supervisor mantém essa referência em memória. Uma implantação exigirá custódia externa independente e persistente.

1. Retire o volume original do caminho. No PostgreSQL, o ensaio também elimina os três schemas descartáveis da origem antes de iniciar qualquer restauração.
2. Confira a referência apresentada contra a última referência aprovada. **As duas cópias têm o mesmo checkpoint do journal** porque o CAS ainda não foi confirmado ao cliente. A cópia anterior implica perda potencial de publicação e exige parada para reconciliação. Não promova o conteúdo antigo nem repita a operação.
3. Verifique os arquivos em área isolada antes de importar o banco ou disponibilizar o volume. Um journal novo com dados antigos de publicação deve provocar parada mesmo com a referência mais recente. Se faltar prova independente da atualidade da cópia, mantenha a parada.
4. Para a cópia íntegra, confirme a sucessão da cerimônia, reabra os registros e confira a publicação. O servidor local deve ter recebido apenas uma requisição. A retomada não pode repetir coleta, publicação ou CAS.

SQLite inclui bancos e arquivos auxiliares no volume. PostgreSQL usa um único pg_dump com os três schemas na mesma visão consistente e pg_restore em transação única no segundo cluster descartável do CI. O teste também remove cada componente individualmente ou aponta para schema ausente e exige recusa. Sem PostgreSQL descartável, o caso local é ignorado.

Este ensaio mantém seu próprio auxiliar de cópia. A implementação reutilizável, fora dos testes, está em [cópia e restauração conjunta](../runtime_host/joint_backup.md).

## Medição sintética

O resultado de `run_drill` separa `detection_ms` (ordem de parada até confirmação da morte), `restore_ms` (cópia, conferência de membros e importação), `validation_ms` (sucessão e reabertura) e `resume_ms` (chamada de retomada). `earlier_copy=POTENTIAL_LOSS` indica risco na cópia anterior e `mixed_copy=BLOCKED` indica rejeição da divergência entre banco e journal.

A medição de `detection_ms` começa imediatamente antes do SIGKILL e termina após o join do filho. Exclui a descoberta da falha, as barreiras de publicação e o tempo para decidir o isolamento.

A janela entre a última cópia e uma perda efetiva não é mensurada. O ensaio não demonstra PITR, RPO, RTO, exclusão distribuída ou latência de monitor real. A origem precisa existir na captura, sem dependência dela na restauração. Os resultados não autorizam operação real.
