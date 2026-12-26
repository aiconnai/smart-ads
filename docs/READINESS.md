# Prontidão operacional

Consulte a [matriz da Rodada 5](operations/acceptance-7b.md) para o ensaio offline, as pendências privadas e os critérios de parada. A 7B real continua bloqueada.

**7B real e produção bloqueadas.** O diagnóstico desta revisão usa dados sintéticos. Uma aprovação no CI não concede autorização. Registre resultados de cada release separadamente, vinculados ao SHA final.

## Rodada 3 · evidências para a decisão

Consulte o [mapa de preparação](bpmn/preparacao-7b.bpmn) e o [PDF](bpmn/preparacao-7b.pdf). Cada resultado vale somente para o escopo e o instante verificados.

| Etapa | Evidência a conferir | Responsável pela pendência |
| --- | --- | --- |
| Release | [Origem do CI e admissão final](../tools/readiness_ops/RELEASE_ADMISSION.md) com registros independentes e vigentes | Responsáveis pela release e pela confiança |
| Provedores | [Equivalência das amostras](../tools/readiness_ops/PROVIDER_EQUIVALENCE.md) para a mesma consulta e perfis | Responsável pela medição |
| Executor | [Composição e substituição](../tools/readiness_ops/operational_composition.md) com inventário e checkpoint | Operador da célula |
| Diagnóstico | [Relatório local](../tools/readiness_ops/diagnose.md) em JSON ou Markdown, com escopo por comando | Operador da cerimônia |
| Ensaio | [Teste integrado](../tests/readiness_ops/test_integrated_rehearsal.py) e exercício R-07 no CI PostgreSQL | Responsável pela recuperação |

Um PASS de composição cobre apenas a inspeção local. O operador ainda precisa comprovar custódia, persistência, supervisão, exclusividade entre máquinas e disponibilidade dos provedores. A autorização humana permanece separada da avaliação técnica.

## Controles da Rodada 2

| Verificação | Evidência reproduzível | Limite |
| --- | --- | --- |
| Origem da release | [Manifesto](../tools/readiness_ops/RELEASE.md) e confronto do ZIP, wheel, schemas e resumo OCI com 7A e GOV1 | Exige referências aprovadas por canal independente. |
| Queda do executor | [Seis interrupções](../tools/readiness_ops/EXECUTOR_RECOVERY.md), reabertura e disputa de coleta | Conferir a execução efetiva dos dois bancos no CI. |
| Hospedagem | [Contrato de escritor único](../tools/readiness_ops/operational_host.md) e checkpoint do journal | Persistência, supervisão e exclusividade externa exigem prova no alvo. |
| Continuidade | [Restauração sintética](../tools/runtime_host/continuity_rehearsal.md) e medição de reinício | SQLite local não comprova RPO, RTO ou PITR no ambiente definitivo. |
| Ensaio geral | [Roteiro e diagnóstico](operations/certification-7b.md) | O teste de execução usa apenas candidato simulado e referência local. |
| Outcomes | [Motor sintético](../tools/outcomes/README.md) | Piloto privado depende de autorização, privacidade e reconciliação. |

Os D4 versionados expiraram em 09/12/2026 conforme o [ADR-0002 §2.2](adr/ADR-0002-runtime-infrastructure.md). Conferir vigência, custódia e independência dos responsáveis em ambiente restrito.

## Conferência da próxima release

- **Continuidade.** O [ADR-0002 §9](adr/ADR-0002-runtime-infrastructure.md) registra os ensaios R-01 a R-07 e F-01 a F-03 em ambiente descartável. Validar os [processos de continuidade](../tools/runtime_host/README.md), o monitor independente e as [condições de recuperação](operations/production-cutover.md) no alvo autorizado. A agenda configurada, sozinha, não comprova o RPO.
- **7B real bloqueada.** Fixar a release, comprovar a convergência 7A e GOV1, reverificar as assinaturas, os poderes independentes e o escopo. Exigir autorização específica e [evidência completa](operations/certification-7b.md).
- **Produção bloqueada.** Exigir revisão de privacidade, operação paralela, Gate 4, exercício de reversão e autorização humana para a transição.

Para cada nova versão, registre SHA, run, escopo, responsável, data, validade e localizador verificável em ambiente restrito. Refaça a conferência na mudança de build ou de escopo. Não copie recibos privados para o repositório público. Um teste ignorado não conta como aprovação.

## Rodada 6

O [roteiro de aceitação](operations/acceptance-7b.md) separa a matriz v2 do CI, a decisão v3 e a admissão assinada. Permanecem pendentes a homologação privada, a comprovação de custódia e o aceite independente. O executor desta versão só admite ensaio sintético.

## Rodada 7 · Limite do ensaio

O [ensaio integrado](operations/certification-7b.md) simula perda de resposta e restauração. Os tempos medidos pertencem à carga e ao ambiente do teste. A [avaliação de homologação](operations/acceptance-7b.md) mantém a autorização bloqueada mesmo quando todas as declarações sintéticas conferem.

## H1.A · Preparação privada

O [contrato de preparação](../tools/readiness_ops/PRIVATE_CONTRACT.md) exige separação de papéis, escopo e referência independente. A terceira página do [roteiro de preparação](bpmn/preparacao-7b.pdf) termina sem despacho. Uma parada ou revogação válida deve ser retida mesmo se a preparação for bloqueada.
