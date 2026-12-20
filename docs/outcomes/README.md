# Outcomes v0.1 · Contrato mínimo de contribuição por safra

[ADR-0003](../adr/ADR-0003-smart-ads-outcomes.md) · [BPMN](../bpmn/outcomes.bpmn) · [PDF](../bpmn/outcomes.pdf) · [JSON Schema 2020-12](outcomes.schema.json) · [Exemplo sintético](piloto.json)

**Proposta de intercâmbio offline.** Uma safra por lote. O ensaio em [test_outcomes.py](../../tests/contract/test_outcomes.py) especifica resultados esperados para dados sintéticos. Não há importador operacional, método MCP ou autorização de efeito.

## 1. Unidade e reconhecimento

Uma safra reúne oportunidades criadas no mesmo mês civil de São Paulo. O produtor calcula os eventos desde a criação de cada oportunidade (D0) até o fim do dia local D30 ou D180, inclusive. Para abrir cada janela no relatório, esperar o último dia do mês de entrada mais 30 ou 180 dias corridos. O corte inclui o dia informado. Exemplo para janeiro de 2025, D30 abre em 02/03 e D180 em 30/07.

- **Compra** (`purchase`). Uma intenção de busca é uma oportunidade. Formulário e WhatsApp sobre a mesma busca são interações. Contar uma vez a primeira visita compatível realizada após qualificação. Excluir faltas e reagendamentos.
- **Captação** (`listing`). Uma oportunidade por proprietário e imóvel nessa intenção. Contar a primeira autorização válida após qualificação com condições e vigência na origem. Renovação do mesmo mandato não cria novo marco. Dois imóveis podem gerar dois marcos. Não inferir clientes únicos desses totais.
- **Origem.** Fixar o primeiro canal comprovado da intenção, mantendo assistências fora do crédito principal. Usar `UNKNOWN` para origem sem evidência. Conservar a linha de mídia sem oportunidades e não transferir o gasto para uma origem presumida. Separar marca, prospecção e remarketing no segmento.
- **Caixa.** Na origem, deduplicar cada parcela por negócio e recebimento. Reconhecer apenas valores recebidos na janela. Excluir projeções, valor do imóvel e comissão somente contratada. Reconhecer estornos como deduções positivas. Uma correção de evento dentro da janela gera nova revisão. Eventos posteriores ficam fora do saldo D180.

## 2. Dicionário

JSON UTF-8, sem chaves repetidas, sem campos extras ou texto livre. Todo número deve ser escrito como inteiro, sem parte decimal nem expoente. Validar essa regra no JSON bruto antes do schema. Valores monetários são inteiros não negativos em **centavos de BRL**. Saldos derivados podem ser negativos. Referências são códigos opacos locais, sem nome, telefone, documento, endereço, token, ID de pessoa ou ID de contrato. O schema restringe a forma. A origem deve verificar o conteúdo.

| Campo | Obrigação |
| --- | --- |
| `version`, `tenant`, `batch`, `revision` | `outcomes/v0.1`, cliente autorizado externamente, série única e revisão inteira de 1 a 9007199254740991. |
| `cohort`, `cutoff`, `timezone`, `currency` | Mês YYYY-MM, data ISO válida ≥ último dia do mês, America/Sao_Paulo, BRL. Sem conversão cambial. |
| `source` | `synthetic` para ensaio ou `declared` para totais declarados. Nenhum valor concede certificação. Nunca misturar origens. |
| `media_controls[]` | Uma linha por canal e conta com `channel`, `account`, `total` no perímetro, inclusive zero explícito. Extrair separadamente da soma das linhas. |
| `cash_control` | Totais financeiros independentes atribuídos ao perímetro em D180, com `received` e `deductions`. Nulo antes da maturidade ou quando indisponível. |
| `rows[]` | Uma linha por `channel, account, campaign, front, segment` dentro do lote. Mesmo ID em contas diferentes é permitido. |
| `media`, `other` | Mídia e demais custos de aquisição alocados uma única vez. Incluem produção, agência e esforço de aquisição, sem custo de execução. |
| `leads` | Entradas únicas deduplicadas por oportunidade. Fixar esta unidade para o CPL. Não somar como pessoas únicas entre frentes. |
| `d30` | Nulo ou objeto com `qualified` e `milestones`, contagens inteiras. Incluir os zeros efetivamente observados. |
| `d180.primary` | `received` é comissão bruta recebida. `deductions` inclui repasses, tributos variáveis, estornos e execução uma vez. Reconstruir bruto e repasse com comprovantes se a origem registra líquido. Se inviável, não fornecer D180. |
| `d180.split`, `d180.without_largest` | Mesmos campos financeiros, em cenários alternativos. Cada cenário pode ser nulo. `d180` inteiro é nulo enquanto ausente ou imaturo. |
| `policy`, `basis` | Fixas em `oldest-equal-v1` e `gross-v1`. Uma nova regra requer nova versão e série isolada. |
| `campaign_controls[]` | Uma chave por canal, conta e campanha. `media` vem da plataforma e `other` do controle de aquisição do financeiro, ambos antes de distribuir por frente e segmento. Nunca gerar controles somando as próprias linhas do relatório. |
| `bridge` | Controle privado das exclusões do D180, detalhado abaixo. Nulo se indisponível ou imaturo. |
| `stress_status` | `pending` sem D180 completo, `removed` com exclusão, `no_positive` sem contribuição positiva, `unavailable` sem granularidade. |

**Privacidade.** O lote integral é exclusivo do financeiro autorizado. Sem política aprovada, nenhuma divulgação. Somente em uma futura fase autorizada, o marketing poderá receber uma projeção restrita a campos permitidos de D30, após controle de pequenas células e diferenças entre revisões. Não divulgar caixa, ponte, deltas, totais complementares nem cenários. Na saída usar estado `suppressed` para dado retido, distinto de nulo na entrada. O formato de código não garante anonimato. Não publicar identificadores derivados de dados pessoais.

Antes de comparar revisões, excluir os arquivos reprovados na admissão e registrar seus hashes em diagnóstico financeiro restrito. A rejeição sozinha não contesta recibos aceitos. Exigir `pending` se e somente se faltar ponte, controle de caixa ou algum D180. Nesse caso, rejeitar cenários opcionais preenchidos.

Uma única série `batch` por `tenant + source + cohort + version + policy + basis`. Avaliar o conjunto inteiro, sem preferência pela ordem de chegada. Preservar bytes UTF-8 e SHA-256 originais. Descartar repetições byte a byte. Uma série concorrente bloqueia todo o conjunto e contesta todos os seus recibos. Dentro da série, duas variantes da mesma revisão ou um corte menor que o máximo das revisões inferiores tornam a revisão conflitante. Bloquear toda publicação até resolução explícita. Marcar recibos da revisão conflitante e posteriores como contestados, mesmo se já emitidos. O histórico utilizável termina na maior revisão aceita abaixo do primeiro conflito. Nunca escolher a variante que chegou primeiro.

Sem conflito, selecionar a maior revisão que passou pelo schema e controles de admissão (datas, nulidade pré-janela, funil, unicidade e custos). Não publicar em resposta a um arquivo rejeitado. Revisão válida tardia inferior à selecionada fica só no histórico. Mesma seleção e hash não geram outro relatório. Dados financeiros incompletos ou divergentes na revisão selecionada mantêm o D30 disponível sem herdar números financeiros de outra revisão. Guardar na origem os comprovantes, mapeamentos, versão de cálculo, política, corte, hash e janela de extração. Não misturar fusos ou moedas. Vincular externamente o gasto ao snapshot de mídia e à conversão documentada do fuso da conta para o mês local antes de declarar verificação.

## 3. Reconciliação e decisões do BPMN

1. **Estrutura.** Rejeitar chaves repetidas inclusive no JSON bruto, datas inválidas, campos extras, controles ou linhas duplicados e referências sem controle. Para cada campanha conferir mídia e outros separadamente contra os controles. Conferir também mídia por conta e canal. Toda linha, mesmo zerada, exige ambos os controles. O lote exige ao menos uma linha. Controle adicional sem linha só é permitido com todos os valores zero. Toda campanha controlada requer conta controlada. Um centavo de diferença rejeita o lote. Preservar campanhas com gasto e zero entradas. Para origem sem evidência usar `UNKNOWN` nos três códigos de canal, conta e campanha juntos, com controles explícitos e mídia zero. Incluir no caixa e excluir do ranking de mídia. Em cada controle, se um código da chave for UNKNOWN, todos os códigos da chave devem ser UNKNOWN e os valores devem ser zero. Com zero entradas, rejeitar na admissão qualquer componente financeiro D180 não nulo de valor diferente de zero, mesmo em lote parcial. Deduções isoladas por estorno exigem entradas e justificativa guardada na origem. Em UNKNOWN exigir também outros custos zero e separar seu caixa no consolidado, sem creditá-lo à mídia.
2. **Maturidade.** Antes do limite, exigir bloco nulo e informar “Aguardar”. Após o limite, nulo significa “Faltam dados”. Não imputar zero. Rejeitar contagens fora de `0 ≤ milestones ≤ qualified ≤ leads`. Se faltar D30 em alguma linha madura, suspender a comparação e indicar as linhas afetadas. Não excluir silenciosamente linhas incompletas.
3. **Resultado D30.** Registrar gasto e cobertura em toda saída válida. Antes de D30 completo não divulgar CPL ou comparação. Com D30 completo calcular a leitura interna antes de testar D180, sem publicar nem pedir decisão intermediária. Antes da maturidade financeira exigir `cash_control`, `bridge` e todos os `d180` nulos. Se faltar controle financeiro, ponte ou qualquer bloco D180, exigir `pending` e cenários opcionais nulos inclusive nas linhas preenchidas. Manter apenas D30, indicando espera ou dados faltantes. Com todos os blocos D180, controle e ponte presentes, exigir estado diferente de `pending`. Controle financeiro ou ponte ausente impede conclusão financeira. Divergência entre valores financeiros bloqueia apenas D180.
4. **Atribuição.** Na origem, atribuir integralmente cada negócio à oportunidade vinculada mais antiga, com desempate pelo menor ID estável em ordem lexicográfica de bytes UTF-8. Usar a mais antiga de cada frente para o rateio. Em cada negócio agregar primeiro os recebimentos e as deduções elegíveis, depois dividir cada um dos dois totais igualmente entre frentes, centavo residual para a primária. Se houver uma só frente, manter 100%. Não ratear cada parcela isoladamente. Preservar marcos e custos de aquisição nas linhas originais.
5. **Concentração.** Remover do principal um único negócio com maior contribuição estritamente positiva antes da aquisição, com desempate pelo menor ID estável do negócio em ordem de bytes UTF-8. Manter a aquisição. Em `removed`, exatamente uma linha muda, nenhum componente aumenta e a redução de recebimentos excede a de deduções. Na origem conferir identificação privada, delta e máximo global. A linha isolada não prova que só um negócio saiu. Em `no_positive`, inclusive sem vendas ou apenas estornos, repetir o principal e exigir contribuição pré-aquisição não positiva em cada linha. Em `unavailable`, exigir cenário nulo em todas as linhas. Não extrapolar concentração do principal para o rateio.
6. **Ponte privada.** A janela pertence à oportunidade primária, inclusive no rateio. A origem fixa universo de negócios ligados à safra até o corte e concilia recebimentos e deduções separadamente. Para cada componente, total do universo privado = controle principal + fora do perímetro (`outside_received`, `outside_deductions`, primária externa) + tardio (`late_received`, `late_deductions`, primária interna após D180). Classificar primeiro perímetro, depois tempo. Nunca adicionar excluídos ao saldo ou somar pontes entre safras. `cross_scope_deals` conta negócios distintos com vínculo que atravessa o perímetro ou a safra, mesmo com primária interna. O subconjunto `outgoing_deals` conta negócios do controle principal com secundária externa. Deve ser menor ou igual a `cross_scope_deals`. Se positivo, exigir rateio nulo no lote inteiro e marcar inconclusivo. Uma primária externa sozinha não invalida o rateio interno. Valores externos positivos exigem `cross_scope_deals > outgoing_deals`. Sem entradas em toda a safra, rejeitar na admissão qualquer valor ou contagem diferente de zero na ponte, mesmo em lote parcial. Sem ponte, não demonstrar completude. Não se pode auditar o universo só com agregados.
7. **Controles D180.** Os dois campos de `primary` devem somar separadamente os de `cash_control`. O mesmo vale para `split` se disponível. Em cada linha, para recebimentos e deduções separadamente, o rateio retém no mínimo metade do principal arredondada para cima em centavos. Com entradas em uma única frente, exigir igualdade por linha. Uma transferência de 100% à secundária gera `divergent180` mesmo com totais corretos. Cada cenário opcional é completo ou nulo no lote. Validar na origem a atribuição por negócio. Igualdade agregada não detecta troca de campanhas. Qualquer centavo tardio ou externo suspende a ordenação financeira. Mostrar a cobertura sem mudar o resultado por julgamento humano.
8. **Leitura.** Exibir cenários financeiros lado a lado somente no perfil autorizado. Cenário ausente implica sensibilidade inconclusiva. Dentro da mesma frente, segmento e maturidade, comparar campanhas com mesmo custo de aquisição positivo em centavos pelo custo total por marco crescente em D30 e pelo saldo primário decrescente em D180. Fora desses grupos mostrar valores sem ordenação. Excluir UNKNOWN e razões indefinidas da comparação. Exibir a margem como descritiva. Preservar empates. Uma inversão de ordem ou sinal exige revisão. Sem retirada na própria frente e segmento comparado, a concentração local é inconclusiva. O rateio não tem teste de concentração. Não interpretar crédito como causalidade. Registrar à parte do cálculo a decisão humana, responsável, data e vínculo ao recibo, inclusive quando a ação for aguardar. Confrontar a leitura D30 com D180 assim que disponível. Sem leitura anterior, indicar ausência de histórico. Nenhuma execução orçamentária.

### Recibo e divulgação

Por nova seleção aceita, emitir um único recibo interno, inclusive parcial. Campos mínimos: `tenant, source, cohort, version, policy, basis, batch, revision, cutoff, sha256, calc_revision, coverage, status, reason, scope, missing_rows, ranking_suspended, unknown_cash`. Usar SHA-256 hexadecimal minúsculo, `calc_revision=1`, `scope=finance`, cobertura em número de linhas totais e preenchidas de cada janela e primeiro estado aplicável: `wait30`, `missing30`, `wait180`, `missing180`, `divergent180` ou `restricted` (completo). O campo `coverage` reúne as contagens `total`, `d30` e `d180`. Em `missing_rows`, listar os índices a partir de zero com D30 ou D180 ausente. Registrar divergências detalhadas no diagnóstico interno.

Em `reason`, listar somente o estado aplicável. Para `restricted`, usar lista vazia ou `["excluded_cash"]` se houver qualquer valor externo ou tardio. A ordenação financeira fica suspensa (`ranking_suspended=true`) sempre que a lista tiver motivo. Apenas em `restricted`, informar em `unknown_cash` as somas primárias de `received` e `deductions` de UNKNOWN, zero se ausente. Nos demais estados usar nulo. Uma divergência financeira jamais libera D180. Uma razão indefinida usa `undefined` na saída financeira. Suprimir razões e totais derivados de qualquer célula suprimida. Rejeições e conflitos só geram registro de diagnóstico restrito. Em todas as saídas do protótipo, a projeção não financeira é exclusivamente `{"status":"suppressed"}`, sem IDs, valores ou contagens. A decisão humana opcional referencia o recibo e não altera seu resultado.

A [revisão 2](revisao-externa.json) mantém o principal do piloto e registra R$ 9.000,00 recebidos e R$ 1.000,00 de deduções de negócio com primária em outra safra. O universo privado tem R$ 57.000,00 recebidos e R$ 14.000,00 de deduções. O saldo D180 continua R$ 16.500,00. A ordenação fica suspensa. Como a única exclusão é de primária externa, o rateio interno continua disponível. As margens primária e rateada do piloto são 34,38%. Sem o maior negócio, a margem cai para −65,38%.

## 4. Métricas e resultado esperado

Usar inteiros de precisão arbitrária nas somas e razões exatas antes de exibir. Denominador zero é indefinido. Exibir reais e porcentagens com duas casas, empate para longe de zero (−0,025% vira −0,03%). Exibir zero sem sinal. Usar razão das somas, nunca média das margens.

- CPL = mídia / entradas únicas. Custo de mídia por marco = mídia / marcos. Custo completo por marco = (mídia + outros custos de aquisição) / marcos.
- Contribuição antes da aquisição = recebimentos − deduções. Saldo = contribuição − mídia − outros custos de aquisição. Margem = saldo / recebimentos.
- Sem eventos individuais, não calcular SLA, retenção, CAC de pessoas, LTV, payback mensal ou causalidade. Na planilha de referência, usar mês, frente, canal, campanha, mídia, outros, leads, qualificados e marcos. Conta, segmento, controles independentes e sensibilidades exigem complemento na origem. Não copiar a planilha privada para o repositório.

No [piloto](piloto.json), A e B reproduzem o exemplo de mídia e visitas. A captação C e os resultados financeiros foram inventados para testar a mudança de decisão. Valores abaixo em reais.

| Campanha | CPL | Marcos | Mídia/marco | Total/marco | Saldo primário | Com rateio | Sem maior negócio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A · compra | 50,00 | 6 | 1.000,00 | 1.250,00 | 2.500,00 | 2.500,00 | 2.500,00 |
| B · compra | 100,00 | 12 | 500,00 | 625,00 | 17.500,00 | 5.000,00 | −7.500,00 |
| C · captação | 75,00 | 4 | 750,00 | 875,00 | −3.500,00 | 9.000,00 | −3.500,00 |

O controle soma R$ 15.000 de mídia, R$ 3.500 de outros custos, R$ 48.000 recebidos e R$ 13.000 de deduções. O saldo de R$ 16.500 se conserva no rateio. Sem a venda compartilhada por B e C, cai para **−R$ 8.500**. B vence em custo por visita, mas perde para A sem a maior venda. C muda de sinal com o rateio. No próximo fechamento mensal, recomenda-se ao gestor revisar a dependência dessa venda antes de mudar a verba. Não comparar autorização com visita.

O JSON Schema valida a estrutura com verificação de formato de data habilitada. As relações entre campos, a unicidade por chave, o histórico de revisões e as reconciliações da seção 3 precisam de validação semântica separada.

## 5. Casos de aceitação do futuro importador

| Variação sobre o piloto | Resultado |
| --- | --- |
| Mesmo arquivo repetido ou ordem de processamento diferente | Mesmo resultado, sem acumular |
| Mesma chave de revisão com bytes alterados | Conflito |
| Linha duplicada, campo pessoal extra, marco acima de qualificados ou mídia divergente | Rejeitar lote |
| Nova linha com mídia positiva, leads e funil zerados e controle atualizado | Conservar gasto, razões indefinidas |
| Corte em 01/03, 02/03 e 29/07 de 2025 com blocos futuros nulos | Aguardar D30, depois D30 disponível e D180 pendente nos dois últimos cortes |
| D180 completo, mas apenas parte das linhas traz rateio | Bloquear leitura financeira |
| Duplicar parcela sem alterar o controle ou atribuir 100% da mesma venda às duas frentes | Divergência de caixa, sem conclusão financeira |
| Sem detalhe para identificar a venda | `unavailable`, cenário nulo e sensibilidade inconclusiva |
| Recebimento zero com deduções por estorno | Preservar saldo negativo, margem indefinida |
