# Smart Ads · Da mídia à decisão

Este mapa parte de `07e3f14` (#78). Os ADRs registram decisões no tempo. Para avaliar uma versão, use as evidências do [quadro de prontidão](READINESS.md) e o SHA daquela versão. A declaração histórica de implementação do [ADR-0001](adr/ADR-0001-smart-ads-read-gateway.md) antecede os módulos atuais.

## Onde começa e termina cada responsabilidade

| Pergunta | Quem responde | Evidência e limite |
| --- | --- | --- |
| Qual versão passou nos ensaios offline? | Governança, 7A e GOV1 | Mesma execução, build, wheel e SHA. A admissão D4 não concede efeito. |
| A mídia confere com a fonte independente? | [Reconciliação 7B](operations/certification-7b.md) | Provas dos dois lados, métricas verificadas e certificado vigente para o escopo. A simulação não certifica uma conta. |
| Qual corte o leitor pode consultar? | [Catálogo](../tools/catalog_runtime/SETUP-AND-RECOVERY.md) e [MCP](../tools/mcp_runtime/README.md) | A publicação transacional conserva o corte. O leitor verifica o índice e a autorização da consulta. |
| O caixa sustenta a preferência comercial? | [Outcomes](outcomes/README.md) | Lote agregado por safra e revisão, cobertura D30 e D180, cenários, limites de divulgação. A decisão cabe ao gestor. |

## Persistência e recuperação

O pacote em `src/smart_ads` define os contratos. Os adaptadores de execução ficam em `tools`, fora do wheel. O [ADR-0002](adr/ADR-0002-runtime-infrastructure.md) atribui o estado transacional ao PostgreSQL 18, os objetos e âncoras ao armazenamento externo e os processos sem estado ao host. O relógio conserva seu piso em volume próprio. Os [manifests Fly](../deploy/fly/README.md) descrevem MCP e relógio de ensaio. Eles não comprovam uma instalação persistente.

Os [processos de continuidade](../tools/runtime_host/README.md) executam a exportação do ledger e o backup lógico em agendas independentes. A consulta local de estado não comprova a recuperabilidade da cópia.

Uma falha após o envio exige releitura do ledger. Uma confirmação de publicação perdida exige releitura do head. Divergências de caixa bloqueiam D180 e preservam o D30 completo. Nenhum desses casos justifica coletar novamente. Consulte a [resposta a incidentes](operations/incident-response.md).

## Contrato entre mídia e Outcomes

Para um futuro piloto privado, o produtor deve vincular o gasto ao snapshot, à conta, ao período e à conversão do fuso para o mês de São Paulo. Identidades, parcelas, deduplicação e rateio por negócio ficam na origem. Só entram agregados e controles independentes. Uma revisão financeira não altera o catálogo de mídia. Até validar permissões, pequenas células e inferência por diferenças, a saída não financeira fica suprimida. O [ADR-0003](adr/ADR-0003-smart-ads-outcomes.md) mantém o ensaio fora dos cinco métodos MCP.

## Mapas de processo

| Mapa | Escopo |
| --- | --- |
| [Núcleo](bpmn/smart-ads.bpmn) · [PDF](bpmn/smart-ads.pdf) | Admissão, coleta, publicação, leitura, recuperação e CI |
| [Campanhas](bpmn/campanhas.bpmn) · [PDF](bpmn/campanhas.pdf) | Dois cenários simulados, retomada do corte e consulta local |
| [Preparação 7B](bpmn/preparacao-7b.bpmn) · [PDF](bpmn/preparacao-7b.pdf) | Origem da release, capacidade do alvo e decisão humana separada |
| [Certificação 7B](bpmn/certificacao-7b.bpmn) · [PDF](bpmn/certificacao-7b.pdf) | Preparação, comparação e retomada. Cada participante descreve uma entrada independente. |
| [Continuidade](bpmn/continuidade.bpmn) · [PDF](bpmn/continuidade.pdf) | Exportação, backup independente e monitoramento dos dois processos |
| [Outcomes](bpmn/outcomes.bpmn) · [PDF](bpmn/outcomes.pdf) | Revisões, comparação de campanhas dentro da mesma safra e decisão humana em ensaio sintético |

## Rodada 6

O [executor isolado](../tools/readiness_ops/OPERATIONAL_EXECUTOR.md) reutiliza o runner de certificação. A admissão assinada vincula execução, cabeça e geração. O PostgreSQL verifica a posse na transação da publicação. Essa transação não inclui chamadas externas, arquivos do journal ou o ledger. A recuperação cruza os recibos e a cabeça antes de decidir.

## Rodada 7 · Responsabilidades da cerimônia

A decisão v3 consolida a engenharia. O [diagnóstico de homologação](../tools/readiness_ops/HOMOLOGATION.md) examina as declarações sintéticas. O executor exige admissão assinada separada, consulta o livro de encerramentos e persiste o piso temporal sob custódia. O supervisor reconcilia o estado durável antes de retomar. A transação do PostgreSQL não inclui o transporte externo. Consulte o [roteiro de aceite](operations/acceptance-7b.md) para as evidências de cada responsável.

## H1.C · Papéis e restauração

O [ensaio de permissões](../tools/readiness_ops/PRIVATE_ROLES.md) usa PostgreSQL descartável. A quinta página de [continuidade](bpmn/continuidade.pdf) separa negação de escrita, quarentena e reversão. A validação no alvo e a autorização de publicação continuam pendentes.

## H2 · Homologação offline

O [roteiro integrado](operations/h2-rehearsal.md) reúne custódia, admissão,
publicação descartável e reconciliação sob quarentena. A última página de
cada mapa detalha a respectiva decisão de [preparação](bpmn/preparacao-7b.pdf),
[admissão](bpmn/certificacao-7b.pdf) ou [continuidade](bpmn/continuidade.pdf).
O publicador efêmero existe apenas na transação do ensaio H2.C. As restrições
de publicação dos papéis permanentes de H1.C continuam vigentes.

### H3.1 · Fronteiras da homologação sintética

O [supervisor offline](operations/h31-rehearsal.md) verifica as três
assinaturas e o perfil, reserva a execução e compara as fontes simuladas
em processos separados. O [emissor de permissão](operations/h31-permit.md)
e a [recuperação conjunta](operations/h31-continuity.md) são exercitados
em casos independentes no PostgreSQL descartável do CI. A CLI de comparação
não recebe uma conexão de proprietário e não publica nenhuma ponta.
O [roteiro](operations/certification-7b.md) distingue recibo de aceitação,
medidas de recuperação e autorização operacional.
