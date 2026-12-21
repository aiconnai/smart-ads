# Rodada 4 · critérios de aceitação offline da 7B

Os ADRs continuam normativos. Esta matriz orienta a decisão de engenharia. O ensaio não autoriza leitura de conta, provisionamento, certificação real ou entrada em produção.

| Frente | Critério de saída | Evidência obrigatória | Responsável |
| --- | --- | --- | --- |
| A | Manter a identidade quando muda a observação e recusar regressão, troca do vínculo ou reescrita | [Sucessão](../../tools/readiness_ops/CEREMONY_IDENTITY.md) e test_ceremony_identity | Confiança |
| B | Recalcular a admissão e o inventário, verificar composição e exigir CI da mesma release | [Relatório v2](../../tools/readiness_ops/ACCEPTANCE.md) e test_acceptance_report | Release |
| C | Respeitar a janela de 900 s, incerteza máxima de 1 s e prazo de 60 s antes da reserva e do transporte | [Limites](../../tools/readiness_ops/GATE3_WINDOW.md) e test_gate3_window | Operador |
| D | Após perda da confirmação, restaurar os dois registros, a cabeça e o journal, sem nova publicação | [Troca de executor](../../tools/readiness_ops/JOINT_RECOVERY.md) e test_joint_recovery em SQLite e PostgreSQL | Operador |
| E | Comparar projeções sintéticas, interromper na primeira divergência e reabrir o resultado sem repetir efeitos | test_provider_equivalence e test_integrated_rehearsal em ambos os bancos para o fluxo integrado | Engenharia |

## Conferência da execução

O [workflow](../../.github/workflows/runtime-postgres.yml) exige todos os [casos da matriz](../../tools/ci/acceptance_cases.txt) exatamente uma vez e com sucesso. Ao renomear ou parametrizar um teste obrigatório, revisar o identificador com o critério correspondente. O único arquivo publicado por esse job é acceptance.json. O XML de testes fica no runner. O recibo identifica o código testado e a tentativa. Em PR, o SHA é o do merge de teste. Apenas um push na main com conclusão verificada por um revisor independente pode satisfazer B. Uma repetição exige nova conferência da tentativa e do artefato.

## Preparação privada e critérios de parada

1. Release deve preservar a origem da wheel, SHA, build, CI, 7A e GOV1, registrar validade e conferir o relatório no instante da decisão. Se faltar qualquer recibo ou houver divergência, parar e solicitar a evidência ao responsável.
2. Confiança deve controlar separadamente chaves, referências de relógio, inscrição única e atualização condicional da cabeça externa. Guardar os artefatos privados fora do Git e do CI. Impedir dois escritores inclusive se a máquina anterior reiniciar.
3. Operações deve comprovar isolamento do destino, cópia independente, restauração e metas de perda e recuperação. Medição deve validar conta, consulta, API e equivalência dos provedores no escopo autorizado. Exigir decisão humana específica antes de qualquer operação real.
4. Com coleta incerta, congelar o journal e reconciliar os registros sem repetir a leitura. Se faltar registro, cabeça ou checkpoint confiável, manter a parada. Com publicação incerta, verificar o recibo e a cabeça antes de qualquer retomada. Fora da janela, limitar-se a confirmar o efeito já ocorrido. Nunca renovar a janela alterando o pacote antigo.

Consulte [preparação](../bpmn/preparacao-7b.pdf), [certificação](../bpmn/certificacao-7b.pdf) e [continuidade](../bpmn/continuidade.pdf).
