# Inventário offline para a cerimônia 7B

**NON-PRODUCTION · effect_authorized: false**

O relatório responde se os documentos apresentados correspondem às referências aprovadas e se as janelas ainda comportam o prazo de despacho. Um PASS vale apenas para o instante informado e para os dois digests do relatório. Jamais usar este relatório como autorização de leitura, prova de não consumo ou substituto da admissão D4.

## Preparação

1. O responsável pela release separa os envelopes finais de 7A e GOV1 do mesmo build e SHA. Usa o verificador de governança existente para confirmar o material, a linhagem e o estado protegido. Mantém a saída integral de admissão do artefato GOV1 por `Gov1AdmissionVerifier`, inclusive `floor_after` e `material.payload`.
2. O responsável pela confiança entrega, por canal independente, o manifesto de referências de uma revisão já verificada. A revisão cobre os artefatos, a configuração da célula, o checkpoint, a cadeia completa de registros, a validade das chaves, os componentes de 7A e os vínculos de admissão da consulta. **Nunca gerar as referências a partir do pacote recebido para fazê-lo passar.** Se faltarem referências de confiança, registrar a pendência.
3. Obter o instante UTC e a incerteza de uma leitura autenticada. O utilitário não acessa relógio, cofre, provedor, banco ou armazenamento remoto. Horários simulados só permitem ensaio.
4. Manter os arquivos em diretório privado, fora do Git. Não incluir chaves privadas, tokens ou credenciais. Usar objetos JSON de até 4 MiB por arquivo, em caminhos regulares sem links simbólicos.

### Entradas

| Chave em `evidence.json` | Documento |
|---|---|
| `cert7a`, `gov1` | Envelopes assinados de certificação 7A e convergência GOV1 |
| `registry` | Registro vigente de chaves, época mínima 6 |
| `cert7a_registry`, `gov1_registry` | Registros históricos quando diferem do vigente, um por envelope |
| `head`, `state` | Cabeça e estado D4 assinados da mesma célula, época mínima 2 |
| `admission` | Saída da admissão GOV1 previamente verificada |
| `gate3` | Seleção assinada com papel `certification` |
| `candidate`, `reference` | Dois envelopes de autorização 7B, cada um com seu alvo, ação, identificador e nonce |

O objeto `pins.json` possui os seguintes campos.

- `source_commit_sha` identifica o commit final da release.
- `fingerprint_digest` é o digest da impressão completa de certificação esperada.
- `trust_anchor_public_key` contém `public_key_base64` e `public_key_sha256` da chave pública aprovada.
- `locators` mapeia cada nome de envelope acima ao seu ArtifactLocator integral sobre os bytes canônicos, inclusive a assinatura.
- `admission` contém a cópia independente da admissão GOV1 aprovada. Esta saída não é um envelope e não entra em `locators`.

## Execução local

Na raiz do projeto, com o pacote disponível no ambiente Python, execute o comando a seguir substituindo os caminhos e a leitura de exemplo.

```sh
python -m tools.readiness_ops.ceremony \
  --evidence /private/evidence.json --pins /private/pins.json \
  --at 2026-11-11T04:12:00Z --uncertainty-ms 100
```

O JSON de saída identifica os dois insumos por digest e omite os documentos e nonces. Códigos de saída: `0` para inventário consistente, `1` para inventário bloqueado, `2` para entrada inválida. Um pacote vazio `{}` em ambos os arquivos permite ensaiar as pendências sem material assinado.

| Estado | Resposta operacional |
|---|---|
| PASS | Conferir os demais itens. Mesmo com todos aprovados, manter a execução real desabilitada. |
| MISSING | Solicitar o documento ou referência faltante ao responsável. |
| EXPIRED | Solicitar renovação ou nova seleção e conferir novamente o prazo de despacho de 60 segundos. |
| BLOCKED | Interromper e investigar a divergência, o relógio, a assinatura ou o escopo. |
| NOT_APPLICABLE | Reservado à execução ao vivo, sempre excluída deste inventário. |

O relatório verifica assinaturas, vínculos locais e continuidade das chaves e permissões entre os registros referenciados de 7A, GOV1 e a época vigente. Documento presente com estrutura incompleta resulta em BLOCKED. A confiança no manifesto externo continua indispensável. O utilitário não reconstrói toda a cadeia histórica, não reexecuta o build, não lê o estado protegido nem verifica o consumo atual dos nonces. Antes de qualquer efeito futuro, o fluxo autorizado deve repetir a admissão e as verificações de frescor no ambiente alvo. A certificação exige o par de resultados reais, as provas de efeito e a verificação externa completa descrita no [guia de readiness](README.md).

## Regressões

```sh
python -m pytest -q tests/readiness_ops/test_ceremony.py tests/readiness_ops/test_readiness_ops_hygiene.py
```

Os testes sintetizam uma coleta de documentos com identidades descartáveis, exercitam divergências inclusive com documentos reassinados e simulam as janelas de tempo. O exemplo de inventário não é uma certificação.
