# Certificação 7B · roteiro de ensaio

Consulte a [matriz da Rodada 5](acceptance-7b.md) para o ensaio offline, as pendências privadas e os critérios de parada. A 7B real continua bloqueada.

[BPMN](../bpmn/certificacao-7b.bpmn) · [PDF](../bpmn/certificacao-7b.pdf) · [Contratos de execução](../../tools/readiness_ops/README.md)

O diagrama descreve as entradas independentes da preparação, da recuperação e da comparação. Use apenas dados sintéticos e provedores simulados no ensaio. Uma execução real exige decisão e evidências próprias. O registro da pré-checagem nunca substitui uma assinatura ou concede permissão.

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

## Ensaio integrado da Rodada 2

Em um checkout isolado, com as dependências de desenvolvimento instaladas, execute o ensaio geral e a prova de interrupção.

```sh
python -B -m pytest -q -rs -W error tests/readiness_ops/test_readiness.py tests/readiness_ops/test_execution_host_crash.py tests/runtime_host/test_continuity_rehearsal.py
```

O [diagnóstico](../../tools/readiness_ops/readiness.py) recebe dependências locais confiáveis por injeção. O teste fornece a função sintética `tools.runtime_host.continuity_rehearsal.run_rehearsal` como argumento `rehearsal`. Use um processo dedicado, um journal de contrato previamente cadastrado e diretórios descartáveis distintos para simulação e restauração. O diagnóstico confere a release, o inventário assinado, o contrato do executor e a simulação antes de iniciar o exercício de continuidade. Ele não faz coleta. O teste positivo executa depois o par sintético, retoma e verifica uma única leitura no servidor local.

Uma etapa pode retornar `PASS`, `MISSING`, `EXPIRED` ou `BLOCKED`. Após a primeira falha, as etapas seguintes ficam em `NOT_EVALUATED`. O resultado global bloqueia qualquer conjunto incompleto. Examine também os detalhes do inventário. Registre os digests do pacote e das referências quando disponíveis e separe os tempos locais de reinício e restauração das metas operacionais. Mesmo com sucesso, `effect_authorized=false` e a execução real permanece sem avaliação.

### Conferência privada antes de pedir autorização

1. O responsável pela release fixa o SHA final, run, tentativa, artefato, wheel e imagem. Confere 7A e GOV1 assinados para a mesma origem e verifica a admissão protegida.
2. O responsável pela confiança entrega referências independentes, confere D4, épocas, validade das chaves e separação dos signatários. Nunca derive as referências do pacote apresentado.
3. O operador comprova persistência, supervisão externa, restauração e disponibilidade das duas fontes. Confere período, moeda, fuso, granularidade, escopo e métricas antes de solicitar a janela.
4. Registre responsáveis, validade, localizadores privados e impedimentos. Exija decisão humana específica e nova admissão Gate 3 antes de qualquer leitura. Não emita autorizações antecipadas nem reutilize as do ensaio.

## Rodada 3 · da release à decisão

[Visão geral BPMN](../bpmn/preparacao-7b.bpmn) · [PDF](../bpmn/preparacao-7b.pdf) · [Diagnóstico offline](../../tools/readiness_ops/diagnose.md)

1. Compare os recibos autenticados de run e artefato com as referências independentes, o ZIP original e as evidências admitidas. O material candidato do GitHub não pode ser usado como envelope final.
2. Execute o diagnóstico local com o relógio previamente autenticado. Mantenha o relatório privado. A troca do executor exige impedir o acesso da máquina anterior, validar o checkpoint e comparar o inventário salvo. Arquivos do journal devem nascer com modo 0600. Se um volume antigo divergir, interrompa e reconcilie antes de prosseguir.
3. Confira escopo, fuso, métricas, tolerâncias e integralidade da página nas duas projeções. O ensaio limitado a uma página diária em BRL rejeita continuação. Uma nova versão do contrato precisa de nova validação.
4. Registre separadamente as evidências do ambiente alvo. Encaminhe para decisão humana somente depois de resolver as pendências. O ensaio não concede acesso às fontes nem autoriza a janela.

### Reprodução sintética

```sh
python -B -m pytest -q -rs -W error tests/readiness_ops/test_integrated_rehearsal.py tests/readiness_ops/test_execution_host_crash.py tests/readiness_ops/test_round6_integration.py
```

O ensaio da Rodada 6 amplia o R-07 com a restauração conjunta do banco, journal e objetos após perda da resposta. A simulação SQLite roda localmente. O caso PostgreSQL exige os dois clusters descartáveis do CI. Um salto local não comprova recuperação no banco.

O diagnóstico integrado usa o contrato da consulta do executor e as amostras nativas. Só o teste positivo executa o par local com candidato simulado e referência em loopback. Ele reabre o journal, verifica o recibo e exige uma única chamada local. Os testes de queda exercitam a morte do processo separadamente.

O job PostgreSQL repete a execução com ledgers PostgreSQL e chama o exercício R-07 em dois clusters descartáveis do CI. O R-07 restaura uma base sintética separada de D4, catálogo e provedores. Essa prova não restaura o journal POSIX do executor nem mede PITR, RPO ou RTO do ambiente definitivo. Sem esses clusters o caso fica ignorado e deve ser conferido no CI.

## Retomada e encerramento na Rodada 6

A quarta página cobre o par selado sem intenção. Antes de considerar o primeiro CAS, o supervisor revoga o escritor anterior, confere a geração e reobserva a mesma fase. Revalide os recibos, o relógio, a margem de 60 segundos e a ausência de head. Qualquer dúvida sobre a intenção interrompe o processo. A terceira página vale quando há intenção registrada.

| Situação | Quem intervém e quando | Condição para prosseguir |
| --- | --- | --- |
| Relógio ou recibo fora da janela | Operador antes da próxima chamada | Obter nova evidência e admissão assinada para a mesma cabeça. |
| Resposta de publicação perdida | Supervisor imediatamente após o timeout | Isolar o escritor e ler a loja e a auditoria de forma independente. Nunca repetir o CAS. |
| Evidência insuficiente | Revisor independente antes de encerrar o incidente | Registrar `insufficient` e preservar o bloqueio até nova prova ou encerramento inconclusivo. |
| Cópia antiga ou destino incerto | Custodiante antes de restaurar | Reconciliar o destino visível, comparar com a referência externa e rejeitar qualquer retrocesso. |

O registro administrativo de [publicação](../../tools/readiness_ops/publication_closure.py) fica separado do journal. Confirmação requer prova da mesma execução. Ausência comprovada e encerramento inconclusivo não conferem sucesso nem autorização para nova tentativa. Preserve o digest da última entrada fora do registro.

## Fluxo 05 · Incidente durante a coleta ou publicação

1. O supervisor isola o escritor e confere a geração, o checkpoint e o maior piso temporal conhecido. Em restauração, use uma referência recente fora da cópia. Se não puder confirmá-la, mantenha a quarentena.
2. O revisor identifica a cerimônia e a execução. Confira o histórico completo do [livro administrativo](../../tools/readiness_ops/PUBLICATION_CLOSURE.md). Uma entrada posterior vazia não resolve evidências conflitantes.
3. Vincule a admissão v2 à ponta independente do livro. A ausência do livro de registros precisa ser distinguida de uma consulta indisponível. Em dúvida, suspenda. Nunca reenvie uma coleta incerta.
4. Respeite a disposição registrada. Preserve os recibos após o encerramento. Na publicação confirmada, use apenas releitura para concluir o diário. Uma decisão inconclusiva só pode ser revista com prova conclusiva. A ausência comprovada permite iniciar outra cerimônia com nova autorização.

Para repetir o ensaio sintético, use os testes de integração da Rodada 7. O caso PostgreSQL depende dos dois clusters descartáveis do CI.

```sh
PYTHONPATH=.:src python -B -m pytest -q -rs -W error tests/readiness_ops/test_round7*.py
```

## Fluxo 06 · Inspeção da composição privada

A [inspeção offline](../../tools/readiness_ops/PRIVATE_COMPOSITION.md) exige o contrato H1.A e uma referência de matrícula independente. Compare os dois descritores e os slots sintéticos. Em caso de divergência, encerre a inspeção sem resolver credenciais. Mesmo com resultado favorável, a execução privada permanece indisponível.

## H3.1 · Ensaio privado com dados sintéticos

Siga o [roteiro supervisionado](h31-rehearsal.md). A revisão exerce três
caminhos independentes no mesmo candidato de CI.

| Caminho | Evidência a conferir | Interromper quando |
| --- | --- | --- |
| [Comparação](h31-pair.md), [identidades](h31-identity.md) e [perfil](h31-profile.md) | Imagens da mesma revisão, assinaturas distintas, reserva exclusiva e repetição recusada | A autoridade mudar, expirar ou divergir dos dados |
| [Permissão de publicação](h31-permit.md) | PostgreSQL 18 descartável, transação do broker, aprovação consumida e ponta observada | Sessão inválida, resposta ausente ou commit incerto |
| [Recuperação](h31-continuity.md) | Inventário e testemunha externos ao destino, isolamento e tempos do incidente | Referência antiga, conjunto parcial ou meta excedida |

Exija o recibo de aceitação com a matriz do commit testado, os testes OCI
e o artefato de continuidade da mesma revisão. Um recibo de PR comprova a
combinação temporária testada pelo GitHub. A revisão integrada na main
precisa de evidência própria. Mantenha a 7B real bloqueada.
