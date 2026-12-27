# H2.3.F · Decisão para a homologação privada

Somente ensaio sintético. Nenhuma evidência aqui autoriza provisionamento,
credenciais, acesso a anúncios, despesas, publicação comercial ou 7B real.

## Sequência

1. Engenharia fixa o SHA e a matriz de aceitação. Confira [imagens e relógio](../../deploy/homologation/README.md).
   Use os dois alvos locais sem publicar imagens ou portas. Interrompa por
   falha de relógio, prova inválida, prazo vencido ou divergência do perfil.
2. O supervisor confere a [âncora independente](h23-witness.md) e reserva o
   registro fora do executor antes da admissão. Preserve o digest da cadeia
   fora do volume. O teste usa chaves públicas de laboratório.
3. Execute o [processo local](h23-executor.md) em pacote descartável.
   Para a cadeia PostgreSQL use somente test_closed_ceremony no serviço
   descartável do CI, em pacote próprio. A verificação assinada em loopback
   comprova disponibilidade do relógio. Os instantes da decisão v3 continuam
   sintéticos. Não conecte este executor a um ambiente real.
4. Verifique o [intermediário](../../tools/readiness_ops/PRIVATE_MANAGED.md).
   O supervisor sempre tenta isolar os papéis e revogar a geração. Confronte
   a aprovação consumida, a marca, a ponta e o histórico. CLOSED_SYNTHETIC
   requer isolamento confirmado e reconciliação. Em incerteza, retenha a
   reserva, bloqueie repetição e encaminhe a investigação ao supervisor.
5. Faça o [exercício de recuperação](h23-recovery.md) em caso independente.
   Comprove recusa de escrita antiga e ausência de nova coleta. O CI usa
   duas bases descartáveis e versões locais por digest.

## Evidência e decisão

Exija os três fluxos completos, recibo de push da main, SHA, tentativa,
digest da matriz e zero casos omitidos. A matriz inclui perda de sessão do
ledger antes do despacho e após a resposta. Não exporte chaves, dados brutos,
localizadores privados ou configuração da conexão.

Para solicitar H3, anexe a evidência de engenharia e obtenha as decisões do
[plano de ambiente](h1-plan.md). Fixe responsáveis, orçamento, limite de
duas horas, desligamento independente e critérios de aborto. Permanecem
pendentes as identidades reais, transporte privado autenticado, isolamento
de rede efetivo, proteção externa da custódia, permissões gerenciadas,
PITR e tempos com intervenção humana. Sem essas provas o estado operacional
continua BLOCKED. A certificação real exige decisão posterior distinta.

## Perda do processo e encerramento

O supervisor usa um desafio por registro e fase. A distância entre os
instantes somada à incerteza não pode exceder um segundo. Antes de iniciar
o publicador separado, grava a intenção no diretório privado de reservas
com sincronização em disco. Ela contém as aprovações, os dados para
reconstruir o candidato sintético e a referência externa, sem token de
escrita. Não envie esse diretório como artefato.

Se o supervisor morrer, o responsável externo deve chamar
`rehearsal_closure.recover(claim, isolate=..., reconcile=...)` com a reserva
original, sem refazer admissão ou criar escritor. Confira a cadeia com o pin
externo e reabra a custódia. O teste `test_process_loss[commit]` mostra os
adaptadores sintéticos. Se o isolamento falhar, contenha externamente e
mantenha o acesso bloqueado. Registre reconciliation_state e
reconciliation_digest no relatório. NO_COMMIT indica ausência de marca
e de consumo, REVIEW exige investigação do consumo, CRITICAL indica
divergência e CONFIRMED comprova o efeito. QUARANTINED ou UNAVAILABLE exigem
investigação. Mesmo com efeito confirmado, uma resposta perdida mantém
a quarentena. Nenhuma classificação permite repetição ou liberação.

Confira também reservation e intent_digest. O digest da reconciliação
vincula a reserva e a intenção à classificação. Sem intenção legível, não
atribua um efeito à execução. A regressão test_process_loss[supervisor]
encerra o supervisor antes da primeira contenção. O processo sobrevivente
reabre os registros, isola o escritor e reconcilia sem repetir o efeito.
