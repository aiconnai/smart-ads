# H2.2.D · Decisão após perda de confirmação

Antes de admitir, consulte a última âncora do supervisor fora da cópia.
O adaptador independente entrega o recibo assinado e seu digest por contrato.
Exija sequência e digest do registro atual. A assinatura sozinha não prova
atualidade. No ensaio o adaptador é em memória. Em operação ainda faltam
retenção independente, monotonicidade e controle de acesso externos.

Interrompa o executor e revogue a geração. Preserve a instalação, o candidato,
os dois recibos e a referência. Revogue os privilégios com private_managed.quarantine e use
`private_reconciliation.reconcile` com relógio válido em cópia quiescente.
As leituras separadas exigem ausência de outros escritores. Compare a marca,
a ponta e o histórico. Sem âncora, com prazo vencido ou leitura incerta,
mantenha QUARANTINED. CRITICAL exige investigar divergência. REVIEW indica
consumo sem confirmação. NO_COMMIT indica ausência de publicação observada.
CONFIRMED confirma só o efeito sintético. Nenhum resultado autoriza repetir,
liberar ou emitir nova aprovação. Mantenha os papéis em quarentena.

Regressões em `tests/readiness_ops/test_h22_reconciliation.py`.
