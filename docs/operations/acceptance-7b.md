# Rodada 5 · critérios de aceitação offline da 7B

Os ADRs continuam normativos. Esta matriz orienta a decisão de engenharia. O ensaio não autoriza leitura de conta, provisionamento, certificação real ou entrada em produção.

## Decisão integrada

O [roteiro v3](../../tools/readiness_ops/DECISION.md) reúne a identidade da release, os dois artefatos de CI e a inscrição ou sucessão da cerimônia. A decisão operacional continua bloqueada mesmo com engenharia aprovada. A saída 1 é intencional. Os comandos antigos conservam os contratos anteriores.

| Frente | Entrada e critério de saída | Interromper quando |
| --- | --- | --- |
| A | Confrontar o [pacote OCI e PostgreSQL](../../tools/readiness_ops/CI_BUNDLE.md) com os pins da release e verificar as duas execuções do mesmo SHA | Faltar prova, divergir a tentativa ou expirar um artefato |
| B | Conferir engenharia, elegibilidade, autorização, margens e responsáveis em JSON ou Markdown | Verificação incompleta, predecessor ausente na sucessão ou divergência da cabeça |
| C | Disputar a mesma [custódia simulada](../../tools/readiness_ops/CUSTODY.md) e recusar escrita da geração revogada | Perda da custódia ou retorno do escritor anterior |
| D | Restaurar a [cópia integral](../../tools/readiness_ops/JOINT_RECOVERY.md) sem a origem e conferir banco e journal | Cópia antiga, conjunto misturado ou perda potencial |
| E | Revalidar a mesma cerimônia após troca do escritor em SQLite e PostgreSQL, conferir decisão v3 e confirmar o efeito sintético anterior | Qualquer repetição da coleta ou publicação, ou diagnóstico que autorize efeito |

## Ensaio reproduzível

Na raiz do checkout, use as dependências de desenvolvimento. Os dados são sintéticos. Os dois clusters descartáveis já pertencem ao job PostgreSQL. A ausência deles localmente produz um caso ignorado e impede comprovar a matriz completa.

```sh
PYTHONPATH=.:src python3 -B -m pytest -q -rs -W error \
  tests/readiness_ops/test_joint_recovery.py tests/readiness_ops/test_decision.py \
  tests/readiness_ops/test_ci_bundle.py tests/readiness_ops/test_custody.py \
  tests/readiness_ops/test_backup_errors.py tests/readiness_ops/test_ci_receipt.py
```

O teste monta o pacote temporário de uma única cerimônia, interrompe o escritor após a publicação, restaura em outro destino e verifica o checkpoint e a decisão sobre essa cópia. O predecessor é retirado em um cenário negativo isolado. A retomada do ensaio sintético é comandada pelo teste. O diagnóstico nunca libera o executor.

A matriz inclui os 131 casos anteriores e os novos testes do recibo. Confira o SHA da release, a contagem e o digest da matriz no recibo v2. O job postgres-governance exige sucesso e confirmação de upload. Torná-lo obrigatório na proteção da main requer a etapa administrativa independente descrita em CI_BUNDLE.md.

## Controles herdados da Rodada 4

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

## Rodada 6 · Critérios para encaminhar à homologação

1. Engenharia confere o SHA testado, a tentativa do workflow e o digest independente do [manifesto](../../tools/ci/acceptance_cases.txt). Exija cada caso uma vez, sem falhas nem saltos, e confira as versões de Python e pytest. O recibo v1 serve ao histórico. A decisão v3 exige v2. O SHA de merge simulado de um PR vale só para o ensaio.
2. Operações separa o resultado da simulação local do teste com PostgreSQL descartável. Com escritores suspensos, preserve banco, journal e objetos no [mesmo conjunto](../../tools/runtime_host/joint_backup.md). Guarde o digest separadamente. Restaure sem origem em destino vazio e compare a geração e a cabeça com a última referência independente. Recuse uma cópia defasada mesmo se o journal não mudou.
3. O supervisor exercita [retomada e encerramento](certification-7b.md) com perda de resposta antes e depois da intenção. Registre a fase observada, o responsável e o motivo de cada bloqueio.

### Pendências privadas antes de qualquer operação

- [ ] Responsável pela release confirma proveniência no SHA integrado e revisa a proteção vigente da branch.
- [ ] Custodiante valida isolamento do alvo, privilégios de escrita, revogação, retenção e restauração independente.
- [ ] Operador demonstra relógio autenticado, persistência do piso temporal entre processos e observabilidade de incidentes.
- [ ] Revisores independentes homologam provedores, escopos, limites de tempo e a autorização específica em uma release própria.

O parecer favorável permite submeter as evidências à revisão humana. O [executor](../../tools/readiness_ops/OPERATIONAL_EXECUTOR.md) permanece bloqueado por padrão. Nenhuma tarefa desta lista habilita uma 7B real.

## Rodada 7 · Entrega para revisão humana

| Responsável | Evidência sintética | Quando interromper |
| --- | --- | --- |
| Engenharia | Recibo v2 do push, tentativa e SHA exatos, digest do manifesto, nenhum salto obrigatório | Recibo de PR, divergência de origem ou caso ausente |
| Supervisor | [Piso temporal](../../tools/readiness_ops/TIME_FLOOR.md) e [custódia das transições](../../tools/readiness_ops/TRANSITION_CUSTODY.md) | Geração revogada, relógio regressivo ou referência externa desatualizada |
| Operações | [Conjunto recuperável](../../tools/runtime_host/joint_backup.md) e [medições por geração](../../tools/runtime_host/joint_capacity.md) | Cópia antiga, restauração parcial ou evidência insuficiente |
| Revisor | [Registro de incidentes](../../tools/readiness_ops/PUBLICATION_CLOSURE.md) e [pacote de homologação](../../tools/readiness_ops/HOMOLOGATION.md) | Divergência entre fontes, revogação ou escopo incompatível |

Para conferir a proteção em modo de leitura, consulte o repositório autorizado e compare com a declaração independente do pacote.

```sh
gh api repos/aiconnai/smart-ads/branches/main/protection/required_status_checks --jq '{strict,contexts}'
gh api repos/aiconnai/smart-ads/rules/branches/main
```

A política proposta exige atualização estrita, `pytest`, `oci-governance` e `postgres-governance`. Registre todos os controles adicionais. Se houver divergência, encaminhe ao responsável. A mudança da política exige decisão separada.

O resultado `rehearsal=PASS` valida a coerência de declarações sintéticas. Mantenha `operational=BLOCKED` e `authorization=NOT_GRANTED`. Registre separadamente as pendências de custódia entre máquinas, restauração no alvo, equivalência dos provedores e aprovação humana. A homologação privada requer autorização própria.

## H1.D · Planejamento

O [plano privado](h1-plan.md) detalha os controles propostos para a branch, estimativas, isolamento, restauração e desligamento. A aprovação deste documento não autoriza mudanças de configuração, criação de recursos nem gastos.

## H2.E · Cobertura privada

A matriz inclui os 164 casos da H1 sobre contrato, composição e papéis, além dos
411 casos anteriores. O recibo exige cada identificador uma única vez e sem
saltos no PostgreSQL descartável. A coleta local sem banco não substitui o
recibo do CI. Para revisar uma atualização, compare os identificadores de
`python -m pytest --collect-only -q tests/readiness_ops/test_private_*.py`
com o manifesto. Revise também o digest fixado no produtor de evidência e a
referência independente da release. Não derive a referência do recibo candidato.
