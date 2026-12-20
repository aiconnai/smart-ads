# ADR-0003 · Smart Ads Outcomes — contribuição por safra

**Proposto em 20/12/2026** sobre `main@7e3bd52` (#72). Decisão de desenho para ensaio sintético. Sem implantação, autorização de efeito ou ampliação do escopo de 7B. Prevalecem [ADR-0001](ADR-0001-smart-ads-read-gateway.md) e [ADR-0002](ADR-0002-runtime-infrastructure.md).

[Processo BPMN](../bpmn/outcomes.bpmn) · [PDF](../bpmn/outcomes.pdf) · [Contrato e testes de aceitação](../outcomes/README.md) · [Exemplo reproduzível](../outcomes/piloto.json)

## Pergunta de produto

Com verba igual, uma campanha pode produzir metade dos leads e o dobro das primeiras visitas. A comissão recebida até o dia 180 sustenta a preferência sugerida pelas visitas do dia 30? Ela sobrevive à retirada do maior negócio e à mudança de atribuição?

A MBRAS é o cliente de referência conceitual. Todos os valores são fictícios. O piloto cobre duas campanhas comparáveis de compra e uma de captação. Compra mede a primeira visita compatível realizada por oportunidade. Captação mede a primeira autorização válida por imóvel e oportunidade. Os dois lados podem participar da mesma venda. Locação, outras verticais e previsão de negócios abertos ficam fora do piloto.

## Decisão proposta

1. Manter a certificação de mídia no caminho atual. 7B compara impressões, cliques e gasto entre Pipeboard e referência Meta. A ratificação do contrato não atesta uma execução real nem valida eventos do CRM ou caixa. A descoberta offline pode avançar com dados sintéticos sem depender de credenciais.
2. Definir uma extensão analítica separada, somente leitura, fora do wheel e dos fluxos de assinatura. A origem privada resolve identidades, duplicidades, vínculos, autorizações e parcelas. Outcomes recebe um lote agregado por safra, com data de corte, revisão e totais de controle independentes. Cada nova extração preserva a versão anterior.
3. Produzir uma única visão por frente, segmento comparável e safra. Mostrar cobertura e erros antes dos indicadores, depois D30, D180 e sensibilidade. Apresentar custo, contribuição, divergências e motivo para aguardar. Não ordenar campanhas de frentes diferentes. A decisão e a verba são humanas.
4. Usar cálculos determinísticos. Um resultado futuro deve identificar lote, hash dos bytes de entrada, versão de contrato, política de atribuição e revisão do cálculo. A mesma entrada e política produzem a mesma saída. Uma IA pode explicar uma métrica já apurada. Não pode inventar origem, estimar caixa ausente ou movimentar verba.

## Fronteira de confiança

| Responsável | Evidência exigida | Limite |
| --- | --- | --- |
| Marketing | Total de mídia independente por conta e mês, inclusive gasto sem leads | Sem vínculo com corte certificado de mídia, rotular como declarado |
| Comercial | Oportunidades únicas, marco compatível e janela datada | Totais agregados não provam unicidade, atendimento ou qualidade |
| Financeiro | Caixa e deduções conciliados por parcela na origem, rateios e retirada do maior negócio | Conferir somas detecta divergência, mas não prova cada contrato |
| Outcomes | Regras de maturidade, reconciliação, razões e sensibilidade | Atribuição não demonstra efeito causal |

Para uma etapa privada, exigir autorização, segregação por cliente e perfil financeiro, política de retenção e revisão de risco de reidentificação. Até uma soma sem nomes pode revelar uma comissão em grupo pequeno. Suprimir também totais que permitam reconstruir células restritas por diferença. Não exportar cenários sensíveis a leitores sem permissão. Sem política aprovada, bloquear a divulgação.

## Alternativas e consequências

- **Ampliar o gateway agora.** Os cinco métodos MCP e os tipos de achado têm listas fechadas. Novos métodos exigem rever delegação, contratos e paridade. Adiar até comprovar uso recorrente.
- **Centralizar CRM e financeiro.** Facilitaria auditoria detalhada, mas anteciparia retenção de dados pessoais e integração com sistemas heterogêneos. Manter o detalhe na origem limita a investigação de causas. Exibir essa limitação.
- **Aceitar apenas totais da planilha.** Suficientes para descrever o funil básico. Não permitem reconstruir rateios, contratos compartilhados ou concentração. O contrato permite omitir sensibilidades e exige sinalizar essa lacuna.

## Critérios para avançar

| Etapa | Evidência para avançar | Condição de parada |
| --- | --- | --- |
| Desenho → protótipo | Reproduzir o exemplo e os casos negativos do contrato em isolamento | Diferença em centavos, contagem ambígua ou mistura de janelas |
| Protótipo → piloto privado | GO específico, permissões e controles de privacidade, referência de mídia verificada no escopo, reconciliação por negócio na origem | Não conseguir explicar o caminho entre gasto, oportunidade e caixa |
| Piloto → integração | Avaliar até 12 safras mensais, identificando as maduras. Registrar decisão por CPL, por marco e por caixa, responsável e data de revisão. Demonstrar utilidade repetida com o gestor | Uma venda ou regra de crédito muda a decisão sem evidência adicional |
| Integração → generalização | Segundo contexto de cliente com mapeamento comprovado e contrato reutilizável | Necessidade de alterar o núcleo para cada cliente |

Uma falha de Outcomes deve permitir suspender o relatório, conservar como histórico apenas revisões aceitas anteriores ao primeiro conflito da série, suspender a série inteira se houver lotes concorrentes e reproduzir o lote corrigido em nova revisão. Não reverter o catálogo de mídia nem repetir coleta. Experimentos de reativação, automação de orçamento e integrações ao vivo exigem decisões separadas.

## Revisão v0.1 para o protótipo sintético

O contrato [v0.1](../outcomes/README.md) substitui o rascunho v0, sem migração implícita. Uma série única e cortes não regressivos preservam a comparação temporal. Marketing controla mídia por conta e campanha. Financeiro controla também outros custos por campanha e reconcilia a ponte de caixa em base bruta. Atribuição pela oportunidade mais antiga e rateio entre frentes são regras experimentais fixadas por versão, sem evidência de causalidade.

O lote completo é restrito ao financeiro. Mesmo com muitas vendas, a diferença entre principal e cenário de concentração pode revelar os valores de uma transação. A apresentação precisa aplicar supressão complementar entre linhas, totais e revisões. Para perfis sem acesso financeiro, omitir os valores e os cenários derivados. No protótipo, toda saída parcial ou final fora do financeiro fica suprimida. Sem autorização explícita, não divulgar. O cálculo reprodutível e o registro humano são artefatos separados.

Exemplo de limite do produto: captação em outubro, comprador em janeiro e recebimento em maio. O caixa pode estar fora de D180 da primeira oportunidade e ser externo ao lote de janeiro. Registrar como tardio na primeira ponte e externo na segunda, sem somá-las. Nenhuma frente recebe crédito dentro da janela. Mostrar a limitação antes de interpretar retorno ou ordenar campanhas.

**Em aberto para ratificação** — política de pequenas células, evidências independentes de alocação e titularidade dos controles, validação da regra entre frentes e eventual visão complementar após D180.
