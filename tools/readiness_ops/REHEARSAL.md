# Ensaio integrado 7B

**NON-PRODUCTION** · `effect_authorized: false`

Este ensaio reproduz uma certificação com dados sintéticos. Não usa contas de
anúncios, credenciais reais, buckets em nuvem ou autorizações operacionais.

## Executar

Com o ambiente de testes do repositório e o OpenSSL disponíveis, execute na raiz

```sh
python -B -m pytest -q -W error -rs -p no:cacheprovider \
  tests/readiness_ops/test_7b_integration_rehearsal.py \
  tests/readiness_ops/test_certification_crash.py \
  tests/readiness_ops/test_dual_7b_end_to_end.py
```

Sem banco configurado, os dois primeiros arquivos executam nove casos em SQLite e
pulam as nove variantes PostgreSQL. O último mantém o teste original de resultado
sem assinatura. O [CI de PostgreSQL](../../.github/workflows/runtime-postgres.yml)
seleciona a suíte de readiness e fornece PostgreSQL 18 descartável. Cada variante
usa três esquemas temporários distintos para candidato, referência e publicação
do certificado. O teste cria e exclui esses esquemas. Nunca aponte
`SMART_ADS_TEST_POSTGRES_DSN` para um ambiente persistente ou compartilhado.
A aprovação local com casos pulados não demonstra o resultado em PostgreSQL.

## Evidência esperada

1. Cada caso gera novas chaves de teste e parte de uma admissão já assinada
   da fixture S15. O preflight confere o esquema de publicação, a existência
   do contexto e a correspondência de consulta e contrato do driver com Gate 3.
   A cerimônia D4 e os artefatos do ambiente alvo ficam fora deste ensaio.
2. O relógio em loopback assina seis leituras sintéticas com desafios distintos.
   O candidato usa transporte simulado e a referência usa Graph em loopback.
   Os dois executores mantêm reservas e consumos separados. O cliente Tigris
   acessa um servidor S3 simulado em loopback, com verificação das requisições
   assinadas e gravação condicional. Isso não comprova durabilidade na nuvem.
3. A recuperação reabre os ledgers, confere os recibos consumidos e identifica
   um único registro 7B assinado compatível no armazenamento externo. Se
   `selection.json` existir, os três localizadores devem coincidir. Um arquivo
   parcial ou divergente bloqueia a retomada.
4. A cadeia assinada passa pela transição, emissão e publicação atômica.
   Uma segunda publicação contra o mesmo predecessor perde a disputa. A
   releitura por novos clientes confirma a cadeia completa e uma única época.
5. Provas misturadas impedem a publicação. Se uma prova externa desaparece
   após o commit, a linha do banco sozinha não basta para validar a cadeia.
   Restaurar o mesmo objeto permite reler o certificado sem repetir a coleta.

O ensaio de interrupção encerra o processo executor com SIGKILL. O banco e o
servidor S3 simulado permanecem disponíveis. Não há queda do host nem
recuperação física do banco. Nenhum resultado concede 7B
real, renovação de autorização ou permissão de entrada em produção.

## Composição com o orquestrador

O terceiro caso perde a resposta após a publicação bem-sucedida, reabre o diário com outra instância do [orquestrador](certification_runner.md) e confirma o head. Verifica uma única coleta e uma única publicação mesmo após nova consulta.

Os dois casos adicionais usam os adaptadores `OfflinePair` e `Publication`. Uma divergência de gasto bloqueia a execução mesmo após reinício. Se o processo perde a resposta depois de salvar a seleção, o novo executor compara as provas com os recibos dos dois ledgers e pode concluir sem coletar de novo. A verificação somente leitura não publica o certificado.

## Interrupção e retomada

Em `test_certification_crash.py`, um processo filho executa a coleta. Um novo
executor consulta o diário persistido e os dois ledgers sem herdar os clientes
do filho. O escopo da recuperação exige que o escritor anterior tenha parado.

| Ponto da interrupção | Resultado exigido |
| --- | --- |
| Registro assinado persistido antes de gravar `selection.json` | `verify` comprova o par sem publicar. `resume` pode publicar pela primeira vez e confirma uma única época. |
| Intenção de publicar persistida, sem CAS confirmado | Sem head verificável, manter `publication_in_doubt`. Nunca repetir a tentativa. |
| CAS confirmado antes da resposta ao executor | A releitura confirma o head e o histórico sem publicar de novo. |
| Falha da gravação local com dois registros válidos para os mesmos recibos | Bloquear e manter a quarentena. Não escolher um vencedor pela ordem da listagem. |

Uma coleta incompleta ou sem registro 7B assinado e verificável não pode ser
reconstruída apenas com os dois consumos. Preserve o diário e as evidências
para investigação. Não repita as chamadas.
