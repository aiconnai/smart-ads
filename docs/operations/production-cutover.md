# Condições para a entrada em operação

Este roteiro é uma lista de verificação. Não executa a mudança. Qualquer condição ausente ou fora de validade mantém o ambiente bloqueado.

1. O responsável pela infraestrutura demonstra recuperação no ambiente alvo, monitoramento, alertas, exportação a cada minuto e backup em conta independente. Conferir PITR de pelo menos sete dias, RPO de até cinco minutos e RTO de até 30 minutos. Registrar o ensaio mensal e a revisão formal de privacidade do [ADR-0002](../adr/ADR-0002-runtime-infrastructure.md).
2. A governança verifica o par 7A e GOV1 sobre a release, as autorizações e o certificado [7B](certification-7b.md) vigente no escopo exato. As leituras operacionais exigem permissões próprias.
3. Em operação paralela autorizada, comprovar cinco dias úteis consecutivos e quatro semanas consecutivas de segunda a domingo. Verificar as duas cadeias, decisões, provas transitivas e a mesma execução, perfil, calendário, head e fingerprint. Falha, rejeição ou troca de head, certificado ou fingerprint reinicia as duas séries. A renovação operacional com fingerprint igual e mesmo head preserva a série.
4. Selar o manifesto e verificar atestação, plano e exercício de reversão. O verificador independente do Gate 4 emite evidência de prontidão. Somente uma autorização humana posterior, vigente e vinculada ao efeito permite a transição. Conferir novamente a validade imediatamente antes da execução.
5. Durante a estabilização, acompanhar disponibilidade, frescor, reconciliação e reservas incertas. Em caso de falha, [interromper e reconciliar](incident-response.md). Aplicar o plano de reversão autorizado e guardar as provas antes de encerrar a operação paralela.

O piloto privado de Outcomes exige decisão separada, permissões e reconciliação por negócio na origem. A aprovação de mídia não valida o CRM, o caixa ou qualquer alteração de orçamento.

## Evidências de continuidade

Consulte o [BPMN](../bpmn/continuidade.bpmn), o [PDF](../bpmn/continuidade.pdf) e o [manual dos processos](../../tools/runtime_host/README.md). Confira o processo de exportação a cada minuto e o de backup em agenda separada. Um monitor independente deve consultar `status` e alertar também quando o próprio monitor parar de responder.

Em caso de atraso ou erro, preserve os recibos, confira a última âncora externa e investigue a sequência do ledger. Um ciclo sem eventos novos pode manter a âncora anterior. Antes de liberar a operação, confronte o arquivo com a origem, restaure em ambiente isolado e registre a perda e a duração medidas. Uma sondagem local bem-sucedida não substitui esse ensaio.
