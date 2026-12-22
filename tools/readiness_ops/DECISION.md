# Decisão de preparação 7B · v3

A execução é local, com os [insumos v2](ACCEPTANCE.md), o [pacote conjunto](CI_BUNDLE.md) e uma referência da [custódia](CUSTODY.md) fornecida separadamente. Mantenha os arquivos em diretório privado e imutável durante a conferência. A origem dos pins exige revisão independente. Não copie os materiais para o repositório.

```sh
PYTHONPATH=src python3 -B -m tools.readiness_ops.diagnose decision \
  --inputs "$INPUTS" --pins "$PINS" --acceptance-pin "$CI_PIN" --head-pin "$HEAD_PIN"
```

Use --format markdown para a mesma decisão em tabela. O comando decision retorna 1 mesmo quando engineering vale PASS. A decisão global e operacional permanece BLOCKED e a autorização NOT_GRANTED. Os comandos v1 e v2 preservam seus códigos de saída.

- Para a inscrição inicial, HEAD_PIN é um objeto JSON com mode igual a initial e digest igual ao checkpoint_digest registrado em canal independente. Inscreva com as referências completas de release, inclusive a identidade do workflow OCI.
- Para conferir um avanço já registrado, use mode igual a successor, digest da cabeça atual, previous_digest da cabeça anterior e snapshot do journal atual aprovado. Coloque o objeto de checkpoint anterior em previous.json nos insumos. O host deve apontar para o mesmo snapshot. Ausência, troca ou regressão impedem a aprovação de engenharia. Não recadastre uma execução antiga.
- Para reobservar a mesma fase, use mode igual a reobserve, digest da cabeça atual e snapshot do journal. Coloque o checkpoint da cabeça em checkpoint.json. composition.json deve trazer um relógio posterior, assinado pelo papel clock do registro, com packet.json e composition_digest correspondentes. Para encadear, informe previous_observation com o digest da última observação e coloque o objeto observation em observation.json. A saída acrescenta observation e observation_digest e mantém checkpoint_digest. Veja a [custódia](CUSTODY.md). Publicação incerta é tratada na [reconciliação](PUBLICATION_CLOSURE.md).
- A verificação local somente confronta a observação com as referências fornecidas. Ela não atualiza a cabeça e não confirma disponibilidade ou exclusão entre máquinas. Confira a atualidade dessas referências fora do pacote.
- remaining_ms mostra a margem em milissegundos após descontar incerteza e prazo máximo de despacho do instante informado. Para head e state, prevalece o menor limite entre validade e idade máxima assinada. Vale apenas para os limites verificados e exibidos. Não representa uma contagem regressiva em tempo real.
- checks e next_actions identificam evidências ausentes ou recusadas e as próximas ações. A falta de pré-requisitos pode deixar controles dependentes em NOT_EVALUATED. Pendências de custódia, alvo, provedores e autorização exigem revisão privada.
