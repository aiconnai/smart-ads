# H2.D · Reconciliação de recuperação em quarentena

Esta etapa confere evidências sintéticas em memória. Não desliga o servidor
de origem, não restaura um cluster e nunca concede acesso à cópia.

1. Congele os escritores. O responsável independente registra o checkpoint e
   a geração revogada. Confirme por outro canal a origem e o destino.
2. Na captura, forneça a `inventory` bytes exatos de banco, volume e ledger.
   Forneça para cada chave opaca a versão requerida pelo head e o conteúdo
   daquela versão. Mantenha o manifesto da captura fora do backup. Na cópia,
   reconstrua os mesmos arquivos e identifique cada versão de origem.
3. O supervisor atesta o isolamento em `recovery_plan`. O custodiante confere
   esse plano e inclui o digest da prova do supervisor na aprovação. Exija
   dois desafios distintos e a referência externa vigente.
4. Execute `reconcile`. Qualquer divergência mantém a quarentena. Os dois
   recibos são consumidos em sequência. Se apenas um consumo for confirmado,
   reconcilie antes de pedir novo par. Não faça nova tentativa automática.
5. Mesmo em `RECONCILED`, a cópia permanece isolada. Verifique a origem
   externamente e obtenha nova concessão antes de qualquer retomada futura.
   A prova física entre clusters, a cobertura PITR, o RPO e o RTO continuam
   pendentes. O hash de arquivos sintéticos não mede essas propriedades.

Teste com `python -m pytest tests/readiness_ops/test_private_recovery.py`.
