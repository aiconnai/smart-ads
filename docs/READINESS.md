# Prontidão operacional

**Base avaliada em 20/12/2026** — [26f62ad](https://github.com/aiconnai/smart-ads/commit/26f62adbef857d6dfb5e5da25a32e83591d99546). Nenhum efeito externo autorizado por este documento. As frentes P0 são propostas de integração até que cada uma esteja na versão avaliada.

| Verificação | Estado na base | Evidência ou condição para mudar |
| --- | --- | --- |
| CI da base | Aprovado | [pytest](https://github.com/aiconnai/smart-ads/actions/runs/50654580049), [PostgreSQL](https://github.com/aiconnai/smart-ads/actions/runs/50654580064), [OCI](https://github.com/aiconnai/smart-ads/actions/runs/50654579953) |
| Recuperação de infraestrutura | Ensaio descartável | [ADR-0002 §9](adr/ADR-0002-runtime-infrastructure.md). Repetir no ambiente alvo e guardar recibos independentes. |
| P0.1 e P0.2 | Ensaio parcial | [Teste de referência](../tests/readiness_ops/test_dual_7b_end_to_end.py). Exigir também reinício e ausência de segundo envio após perda da confirmação no ensaio integrado. |
| P0.3 | Cerimônia pendente | Os D4 versionados expiraram em 09/12/2026 segundo o ADR-0002 §2.2. Verificar os artefatos privados vigentes, o par convergente e os poderes independentes de cada lado. |
| 7B real | Bloqueada | Exige autorização específica e [evidência completa](operations/certification-7b.md) do escopo real. |
| P0.4 | Contrato sintético | [Oráculo](../tests/contract/test_outcomes.py). Conferir a reprodução pelo [motor independente](https://github.com/aiconnai/smart-ads/pull/74). Para dados reais, exigir revisão de privacidade, autorização e controles na origem. |
| P0.5 | Mapas descritivos | Validar XML, caminhos de parada e correspondência visual. Diagramas não executam transições. |
| Produção | Bloqueada | Verificar infraestrutura persistente, revisão formal de privacidade, operação paralela, Gate 4 e autorização humana [antes da transição](operations/production-cutover.md). |

Para cada nova versão, registre SHA, run, escopo, responsável, data, validade e localizador verificável em ambiente restrito. Refaça a conferência na mudança de build ou de escopo. Não copie recibos privados para o repositório público. Um teste ignorado não conta como aprovação.
