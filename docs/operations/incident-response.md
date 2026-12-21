# Incidente · Interromper e reconciliar

O operador interrompe o agendamento e confirma que o executor anterior parou. Em área restrita, guarda horário, identidade do ambiente, run, corte, estado do diário, localizadores e último head conhecido. O revisor compara essas referências com as fontes duráveis antes de liberar a retomada. Nunca registrar credenciais ou payloads.

| Sinal | Conferência | Decisão |
| --- | --- | --- |
| Reserva consumida ou incerta | Consultar o ledger de cada lado e conferir resultados e recibos | Não reenviar. Com par incompleto, manter em quarentena. |
| Seleção local ausente após coleta | Com o diário preservado, vincular os dois recibos ao mesmo run e reverificar as provas duráveis | Só retomar com um par único e válido. Se faltar prova ou houver ambiguidade, isolar sem nova coleta. |
| Par selado sem intenção de publicar | Conferir diário, admissão, provas, vínculo ao run e ausência de head | Só a retomada do host isolado pode iniciar a primeira publicação. |
| Intenção de publicação registrada, confirmação ausente | Conferir head, certificado, transição, identidade, registro e confirmação local quando houver | Com correspondência integral, registrar conclusão. Com ausência ou divergência, suspender. Nunca repetir o CAS. |
| Perda do diário ou da âncora | Preservar objetos e comparar estado transacional com a última sequência independente | Bloquear a continuidade. Não criar outro diário para o mesmo run. |
| Publicação de mídia incerta | [Reler o corte original](../../tools/catalog_runtime/SETUP-AND-RECOVERY.md) | Retomar pelo identificador do corte, sem nova coleta. |
| Conflito de safra | Identificar o primeiro conflito e as revisões afetadas | Suspender divulgação e contestar recibos conforme o [contrato](../outcomes/README.md). Manter o catálogo. |

Na perda do banco, aplicar o [roteiro de restauração](../../tools/runtime_ops/EXIT-AND-RESTORE-RUNBOOK.md). Uma reserva ausente no backup pode ter sido consumida depois do ponto restaurado. Quarentenar autorizações possivelmente usadas e verificar as âncoras externas antes da retomada. Registrar decisão, responsável e evidência de encerramento.
