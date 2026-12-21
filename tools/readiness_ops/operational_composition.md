# Composição de diagnóstico 7B

A função `operational_composition.assess(contract, evidence, pins, dependencies, replacement=False)`
compõe uma inspeção offline. Aceita o [contrato de host](operational_host.md) e o
[inventário](CEREMONY.md). Não cria transportes capazes de despachar, não consulta
o relógio pela rede e não resolve segredos. A disponibilidade real dos provedores
fica em `NOT_EVALUATED`.

O responsável pela confiança fornece separadamente o digest de composição gerado
por `composition_digest` sobre configurações Pipeboard e Meta aprovadas, dois
identificadores opacos de slots distintos (`slot:one`, `slot:two`), estado de
relógio e parâmetros nomeados `run_digest`, `candidate_target` e `reference_target`.
Nunca calcule o digest esperado a partir dos dados apresentados no diagnóstico.
Os slots identificam as posições para resolução futura. Não informe tokens.

Use o estado previamente autenticado por `SignedHttpClockAdapter.get_authenticated_clock`
no ambiente confiável. O digest vincula o localizador da amostra e o teto de
incerteza. A inspeção valida a consistência temporal no instante atestado. A
verificação da assinatura, a proteção contra repetição e a atualidade da amostra
dependem da fonte confiável. Nunca use a amostra histórica para autorizar despacho.

Na troca do executor, suspenda o anterior e comprove o isolamento do volume.
Restaure o journal em diretório 0700 com arquivos privados 0600. Confira o
checkpoint previamente registrado em custódia independente. Use `replacement=True`
para inspecionar um journal selado, com publicação incerta ou conclusão registrada.
O inventário restaurado deve coincidir com os digests das evidências e das referências da cerimônia, mesmo com checkpoint válido. Um journal vazio ou coleta incerta bloqueia essa inspeção. A retomada permanece
responsabilidade do CertificationRunner e exige verificação integral dos recibos.
Um PASS indica apenas consistência local e nunca concede exclusividade futura.
