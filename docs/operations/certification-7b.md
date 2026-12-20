# Certificação 7B · roteiro de ensaio

[BPMN](../bpmn/certificacao-7b.bpmn) · [PDF](../bpmn/certificacao-7b.pdf) · [Contratos de execução](../../tools/readiness_ops/README.md)

O diagrama descreve três entradas. Use apenas dados sintéticos e provedores simulados no ensaio. Uma execução real exige decisão e evidências próprias. O registro da pré-checagem nunca substitui uma assinatura ou concede permissão.

## 1. Preparar a cerimônia

1. Fixar SHA, run, build, wheel, sandbox e schemas. Resolver 7A e GOV1 e conferir a mesma origem. Rejeitar mistura de versões.
2. Conferir D4 vigente (época 2 ou superior), registro de chaves (época 6 ou superior), linhagem, funções e validade. Considerar incerteza do relógio e prazo de despacho.
3. Conferir seleção Gate 3 de certificação, fingerprint, escopo e autorizações independentes de candidato e referência. Identificar ausências e expirações antes de reservar. Um diagnóstico positivo ainda exige verificação independente dos artefatos e das assinaturas.

## 2. Comparar e publicar em isolamento

A partir da raiz com o ambiente de testes do projeto, reproduza a referência local.

```sh
python -B -m pytest -q tests/readiness_ops/test_dual_7b_end_to_end.py tests/readiness_ops/test_live_certification_service.py
```

Para conferir a retomada, a cerimônia e o [executor isolado](../../tools/readiness_ops/execution_host.py), use o mesmo checkout em todo o ensaio. O teste de perda de confirmação simula a perda da resposta após o CAS e verifica que outra instância recupera o head sem publicar de novo.

```sh
python -B -m pytest -W error -q -rs tests/readiness_ops/test_certification_runner.py tests/readiness_ops/test_7b_integration_rehearsal.py tests/readiness_ops/test_ceremony.py tests/readiness_ops/test_certification_crash.py tests/readiness_ops/test_execution_host.py
```

O teste do executor injeta um candidato em memória e uma referência HTTP de loopback. O inventário é avaliado para o mesmo contexto, a mesma seleção e as duas autorizações. O executor deve revalidar essas referências antes de coletar e de publicar. A verificação independente do registro continua obrigatória. A CLI sem configuração injetada mantém a execução bloqueada. Não use credenciais ou transportes de produção.

Registre os casos ignorados quando o PostgreSQL descartável estiver ausente. Confira a execução do [job PostgreSQL](../../.github/workflows/runtime-postgres.yml) para o mesmo SHA. Uma resposta HTTP do simulador não demonstra acesso à Meta ou ao Tigris real.

Cada lado precisa de autorização, nonce, reserva, execução, consumo, resultado e prova próprios. Reconciliar o mesmo universo de linhas, janela, moeda, fuso, granularidade e versão. Impressões, cliques e gasto devem ser `VERIFIED` por igualdade ou dentro da tolerância declarada. Rejeitar divergência, indisponibilidade e dados não comparáveis.

A CLI [cert7b_cli](../../tools/readiness_ops/cert7b_cli.py) separa `validate-7b-shape` (estrutura) de `verify-7b-full` (evidência resolvida, assinaturas e linhagem). Somente depois da verificação completa, conferir transição, certificado e atualização condicional do head pela época esperada. Reler o head após reabrir o armazenamento. Um certificado de ensaio continua restrito ao ensaio.

## 3. Recuperar

Consulte o [procedimento de incidente](incident-response.md). Preserve o identificador original e os recibos. Sem prova suficiente, suspenda. Se a resposta ao CAS se perdeu, compare a identidade do head persistido com a publicação esperada. Uma simples presença de head não basta. A renovação operacional exige uma seleção posterior, vinculada à certificação e com fingerprint idêntico. A troca de escopo ou fingerprint exige nova avaliação e reinicia a aceitação paralela.

## Como distinguir as implementações P0

- [Orquestrador](https://github.com/aiconnai/smart-ads/pull/75) — a CLI independente consulta o diário e valida objetos offline. O host Python injeta os adaptadores isolados para executar e retomar. O diário local não substitui o ledger.
- [Ensaio integrado](https://github.com/aiconnai/smart-ads/pull/76) — parte da admissão S15 assinada de teste. O relógio e o armazenamento compatível com S3 usam servidores locais. A cerimônia D4 do ambiente alvo fica fora do teste.
- [Inventário da cerimônia](https://github.com/aiconnai/smart-ads/pull/77) — avalia os artefatos e as referências esperadas no intervalo informado. Não consulta o relógio do ambiente nem concede poderes.

A terceira página do PDF começa **após** a intenção de publicar. Antes dela, com o par selado e sem head, a retomada pode iniciar a primeira publicação após revalidar a admissão. Depois da intenção, limitar a recuperação à releitura das provas e do head e ao registro local do resultado.
