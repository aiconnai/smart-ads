# Aceitação conjunta da release

Use `ci_bundle.assess(directory, pins_path, pin_path)` com caminhos privados do tipo Path. O contrato preserva as [entradas de aceitação v2](ACCEPTANCE.md) e exige três arquivos adicionais no diretório.

- `postgres-run.json` contém a observação REST da tentativa concluída do workflow Runtime PostgreSQL.
- `postgres-artifact.json` contém o metadado REST do artefato associado a essa tentativa.
- `acceptance.zip` contém somente acceptance.json e deve corresponder ao arquivo original transferido do GitHub.

O revisor deve obter e autenticar as observações por canal independente. No arquivo de referências do recibo, incluir workflow_id positivo do Runtime PostgreSQL e archive_digest no formato sha256:hex do ZIP original. O campo digest continua identificando o JSON extraído. Nunca derive as referências da pasta do proponente. O revisor confere separadamente que as tentativas ainda são atuais e que os artefatos não foram revogados. Nenhum verificador local consulta serviços ou autentica sozinho a origem desses registros.

O resultado exige admissão final OCI e D4, os dois workflows distintos no mesmo SHA de push na main e vínculos válidos de repositório, execução, tentativa, artefato, conteúdo e vigência. Recuse qualquer estado diferente de PASS. Mesmo em PASS a comprovação vale apenas para o instante observado, sem autorização operacional.

## Proteção de branch pendente de aprovação administrativa

1. Verificar no PR e na main a conclusão de postgres e postgres-governance. Este último depende de sucesso e do identificador publicado pelo upload. A matriz preserva as 92 linhas originais como base. Acrescentar casos no fim e revisar explicitamente qualquer mudança do resumo da base.
2. Após autorização específica, registrar em ambiente privado a configuração anterior e acrescentar postgres-governance do GitHub Actions aos checks obrigatórios da main. Preservar pytest, oci-governance, atualização estrita e as demais proteções.
3. Relê-la após a alteração e confirmar em PR descartável que falha ou ausência do check impede integração. Se o contexto estiver incorreto, manter os merges suspensos e restaurar a configuração anterior sob aprovação.
4. Até a confirmação administrativa, conferir manualmente os três controles antes de integrar. Publicar o workflow sozinho não torna o contexto obrigatório na branch.
