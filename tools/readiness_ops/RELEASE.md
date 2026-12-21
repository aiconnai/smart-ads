# Identidade da release candidata

Antes da reserva, use `release_manifest.assess_release(evidence, pins, at=at, uncertainty_ms=ms, ci=ci, archive=zip_bytes, wheel=wheel_bytes)` no checkout do build. Use o mesmo pacote e instante do [inventário](CEREMONY.md). Exija PASS nos dois relatórios. Um resultado positivo comprova consistência offline e nunca autoriza efeitos. Refaça a conferência ao mudar build, run, referências ou instante.

O responsável pela release fornece, por canal independente, `pins.release` com `version` igual a `smart_ads/release/v1`, os valores aprovados de `source_commit_sha`, `build_run_id`, `build_backend_digest`, `schema_bundle_digest`, `wheel_digest`, `oci_image_digest` e a projeção `ci` aprovada. Não derive referências do pacote apresentado. O identificador do build vem do resumo OCI e difere do número do run GitHub.

Obtenha separadamente, por consulta autenticada ao GitHub, a projeção observada `ci` e os bytes originais do ZIP. Confira a associação do artefato ao run e à tentativa. Preserve em ambiente restrito os recibos originais. Use os campos abaixo.

- Repositório e execução — `repository` (nome completo), `workflow` (caminho), `run_id`, `run_attempt`, `head_sha`, `head_branch`, `event`, `conclusion`.
- Artefato — `artifact_id`, `name`, `digest`, `created_at`, `expires_at`, `expired`. IDs são inteiros, datas em UTC e digest no formato sha256 com prefixo.

O verificador compara o ZIP com o digest aprovado, o wheel com os bytes do ZIP e o registro 7A, os schemas com o código local e a identidade OCI do resumo com as observações assinadas de 7A. Confere assinaturas e convergência de 7A e GOV1 pelo inventário. O resumo candidato não tem autoridade. A função não autentica o GitHub, não reconstrói a imagem e não substitui a admissão GOV1 ou a validação D4.

Ausência, expiração ou inconsistência impedem avanço. Em caso de falha, obtenha o material aprovado ou prepare outra release. Nunca ajuste os pins para contornar uma divergência.
