# Origem da release e admissão final

Use `tools.readiness_ops.release_admission.assess_admission` antes de solicitar a janela Gate 3. Forneça os argumentos de [assess_release](RELEASE.md) por nome e acrescente os objetos JSON `run` e `artifact`. A função opera offline e nunca emite autorização ou certificado.

1. Um responsável independente entrega o manifesto aprovado, os localizadores, a âncora, a admissão integral e os identificadores numéricos aprovados em `pins.github.repository_id` e `pins.github.workflow_id`. Preserve em `pins.release.ci` a projeção aprovada do run, da tentativa e do artefato. Não derive esses valores dos documentos apresentados.
2. Por canal autenticado, obtenha separadamente os recibos REST do GitHub em `repos/aiconnai/smart-ads/actions/runs/{run_id}/attempts/{run_attempt}` e `repos/aiconnai/smart-ads/actions/artifacts/{artifact_id}`. Confira o vínculo da tentativa com o upload e guarde os originais em ambiente restrito. O objeto de artefato identifica o run e não declara a tentativa. O intervalo temporal é uma condição necessária e não substitui a confirmação independente do upload.
3. Apresente o ZIP original, a wheel e os recibos com a projeção observada `ci`. O verificador confere identidade, origem, SHA, tentativa, tamanho, validade e conteúdo. Ele não autentica a coleta REST. O resumo OCI do CI continua candidato, sem autoridade e sem permissão para assinatura direta.
4. Apresente separadamente 7A e GOV1 finais assinados e a saída verificada de admissão GOV1 junto da cadeia D4 vigente, seguindo o [inventário](CEREMONY.md). A conferência confronta a admissão com a referência independente, o material e o piso protegido. Não grava estado nem substitui a admissão original. A emissão final permanece uma operação privada separada.

O relatório contém `release`, `provenance` e `d4` em `checks`. Pare na primeira divergência, ausência ou expiração. Um PASS comprova consistência no instante informado e não demonstra disponibilidade dos provedores, vigência futura, habilitação operacional ou autorização de coleta.

Reproduza a cadeia sintética sem consultar serviços externos com `python -B -m pytest -q tests/readiness_ops/test_release_admission.py`.
