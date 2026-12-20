# Prontidão operacional

**Base integrada [07e3f14](https://github.com/aiconnai/smart-ads/commit/07e3f14cb6e50f496f1b984a9f248cced37c349f) · PRs #74–#78**. Os resultados de CI abaixo valem apenas para essa revisão. Nenhum efeito externo autorizado por este documento.

| Entrega | Evidência na base | Limite |
| --- | --- | --- |
| CI da main | [pytest](https://github.com/aiconnai/smart-ads/actions/runs/50686477354), [PostgreSQL](https://github.com/aiconnai/smart-ads/actions/runs/50686477372) e [OCI](https://github.com/aiconnai/smart-ads/actions/runs/50686477410) aprovados | O job PostgreSQL executou 1.961 testes em clusters descartáveis. |
| #74 · Outcomes | [Motor sintético](../tools/outcomes/README.md) e [regressões](../tests/contract/test_outcomes_engine.py) | Piloto privado bloqueado até autorização, privacidade, mídia verificada e reconciliação na origem. |
| #75 e #76 · Execução e retomada | [Orquestrador](../tools/readiness_ops/certification_runner.md) e [ensaio integrado](../tests/readiness_ops/test_7b_integration_rehearsal.py) | A base cobre perda de confirmação e reabertura no mesmo processo. Exigir também queda do processo, recibos inequívocos e ausência de reenvio. |
| #77 · Cerimônia | [Inventário offline](../tools/readiness_ops/CEREMONY.md) | O diagnóstico não autoriza. Os D4 versionados expiraram em 09/12/2026 segundo o ADR-0002 §2.2. Confirmar em ambiente restrito a vigência dos artefatos privados. |
| #78 · Mapas | [Arquitetura](ARCHITECTURE.md) e [testes de contrato](../tests/contract/test_certification_map.py) | Os BPMNs descrevem procedimentos. Não executam transições. |

## Conferência da próxima release

- **Continuidade.** O [ADR-0002 §9](adr/ADR-0002-runtime-infrastructure.md) registra os ensaios R-01 a R-07 e F-01 a F-03 em ambiente descartável. Validar os [processos de continuidade](../tools/runtime_host/README.md), o monitor independente e as [condições de recuperação](operations/production-cutover.md) no alvo autorizado. A agenda configurada, sozinha, não comprova o RPO.
- **7B real bloqueada.** Fixar a release, comprovar a convergência 7A e GOV1, reverificar as assinaturas, os poderes independentes e o escopo. Exigir autorização específica e [evidência completa](operations/certification-7b.md).
- **Produção bloqueada.** Exigir revisão de privacidade, operação paralela, Gate 4, exercício de reversão e autorização humana para a transição.

Para cada nova versão, registre SHA, run, escopo, responsável, data, validade e localizador verificável em ambiente restrito. Refaça a conferência na mudança de build ou de escopo. Não copie recibos privados para o repositório público. Um teste ignorado não conta como aprovação.
