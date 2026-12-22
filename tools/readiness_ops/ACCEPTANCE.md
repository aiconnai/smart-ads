# Aceitação offline 7B

Use uma pasta privada com os insumos de [admissão](RELEASE_ADMISSION.md), packet.json, composition.json e acceptance.json. Para uma cerimônia nova, mantenha as [referências independentes](CEREMONY_IDENTITY.md) fora da pasta de entrada. Os comandos anteriores mantêm o contrato v1.

```sh
PYTHONPATH=src python3 -B -m tools.readiness_ops.diagnose acceptance \
  --inputs "$INPUTS" --pins "$PINS" --acceptance-pin "$CI_PIN" --format markdown
```

O formato padrão JSON usa smart_ads/readiness/v2. O código zero indica que as verificações offline passaram no instante informado. O relatório verifica a inscrição inicial. Para sucessão, siga o procedimento de custódia da identidade. Os campos custody, target, providers e authorization permanecem pendentes inclusive em PASS. Nenhum comando inicia leitura, despacho ou publicação.

## Referência de CI sob custódia independente

Um revisor de release deve verificar na origem autenticada o repositório aiconnai/smart-ads, workflow .github/workflows/runtime-postgres.yml, push em refs/heads/main, SHA exato da release, conclusão e tentativa da execução e vínculo do artefato não expirado. Confira criação e expiração no serviço e registre em arquivo JSON separado, protegido contra alterações pelo produtor dos insumos.

- run_id, run_attempt e artifact_id são inteiros positivos. head_sha tem 40 caracteres hexadecimais minúsculos e conclusion deve ser success.
- created_at e expires_at são instantes UTC do artefato. digest é sha256: seguido do SHA-256 hexadecimal dos bytes de acceptance.json extraídos da execução conferida.
- O recibo smart_ads/acceptance_ci/v1 contém repository, workflow, event, ref, tested_sha, run_id, run_attempt, schema, synthetic verdadeiro, effect_authorized falso e groups na ordem identity, gate3_window, provider_equivalence, recovery, integration.

O verificador compara os bytes e o conteúdo com essa referência. Não consulta o GitHub e não autentica por conta própria o arquivo de referências. Nunca gere o pin a partir de uma cópia enviada pelo proponente. Um recibo de PR serve ao ensaio e deve ser recusado na aceitação. Ausência, expiração ou divergência impedem PASS. A cobertura sintética de provedores e recuperação não mede o destino operacional.

## Identidade da matriz na Rodada 6

O recibo smart_ads/acceptance_ci/v2 conserva os campos anteriores e identifica os bytes de tools/ci/acceptance_cases.txt por matrix_digest (sha256: e 64 dígitos hexadecimais). A referência independente deve conter esse digest obtido do manifesto aprovado para o SHA da release. Não o extraia do recibo proposto. Registre as versões observadas de Python e pytest em python_version e pytest_version. required_cases e passed_cases devem corresponder à quantidade de casos do manifesto e skipped_cases deve ser zero. Os contadores abrangem apenas os casos obrigatórios.

O comando acceptance mantém a leitura histórica de v1. O pacote conjunto e decision exigem v2. Ao alterar a matriz, revise o diff completo dos identificadores, recalcule o SHA-256 do arquivo UTF-8 com LF final e atualize a constante única em tools/ci/acceptance_evidence.py. Confira o novo valor de forma independente antes de atualizar o pin. O recibo sintético não concede permissão.
