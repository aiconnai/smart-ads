# Ensaio integrado 7B

**NON-PRODUCTION** · `effect_authorized: false`

Este ensaio reproduz uma certificação com dados sintéticos. Não usa contas de
anúncios, credenciais reais, buckets em nuvem ou autorizações operacionais.

## Executar

Com o ambiente de testes do repositório e o OpenSSL disponíveis, execute na raiz

```sh
python -B -m pytest -q -W error -rs -p no:cacheprovider \
  tests/readiness_ops/test_7b_integration_rehearsal.py \
  tests/readiness_ops/test_dual_7b_end_to_end.py
```

Sem banco configurado, o primeiro arquivo executa cinco casos em SQLite e pula
as cinco variantes PostgreSQL. O segundo mantém o teste original de resultado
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
3. A recuperação reabre os ledgers e lê os três localizadores gravados em
   `selection.json`. Um conjunto incompleto falha. A recuperação não despacha
   outra coleta. O verificador usa os valores de referência da fixture original.
4. A cadeia assinada passa pela transição, emissão e publicação atômica.
   Uma segunda publicação contra o mesmo predecessor perde a disputa. A
   releitura por novos clientes confirma a cadeia completa e uma única época.
5. Provas misturadas impedem a publicação. Se uma prova externa desaparece
   após o commit, a linha do banco sozinha não basta para validar a cadeia.
   Restaurar o mesmo objeto permite reler o certificado sem repetir a coleta.

O ensaio reabre clientes e conexões dentro do processo de teste. Não simula
queda do host nem recuperação física do banco. Nenhum resultado concede 7B
real, renovação de autorização ou permissão de entrada em produção.

## Composição com o orquestrador

O terceiro caso perde a resposta após a publicação bem-sucedida, reabre o diário com outra instância do [orquestrador](certification_runner.md) e confirma o head. Verifica uma única coleta e uma única publicação mesmo após nova consulta.

Os dois casos adicionais usam os adaptadores `OfflinePair` e `Publication`. Uma divergência de gasto bloqueia a execução mesmo após reinício. Se o processo perde a resposta depois de salvar a seleção, o novo executor compara as provas com os recibos dos dois ledgers e pode concluir sem coletar de novo. A verificação somente leitura não publica o certificado.
