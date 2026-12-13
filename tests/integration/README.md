# Leitura de campanhas Meta na Fase 1

O [diagrama em PDF](../../docs/bpmn/campanhas.pdf) e o [BPMN editável](../../docs/bpmn/campanhas.bpmn)
acompanham o ensaio desde uma coleta admitida e uma reserva sintéticas até a consulta MCP.

Para executar na raiz do repositório com CPython 3.12, use

```shell
uv run --locked --python 3.12 python -m pytest -q -W error tests/integration/test_campaign_phase1.py
```

Os dois cenários usam o mesmo executor de coleta, um provedor em memória que conta
chamadas, arquivos Parquet, um catálogo SQLite em disco e o gateway JSON-RPC.
Pinna tem duas campanhas e filtra o gasto zero de uma delas. O segundo cenário
tem três campanhas e filtra os cliques de uma delas. Cada cenário usa referências
de campanha, conta, vínculo, escopo, perfil e inventário próprios.

Para adicionar outro cenário, defina um `Scenario` com o `CampaignScope` e as
campanhas sintéticas em [test_campaign_phase1.py](test_campaign_phase1.py).
Inclua o filtro e o valor esperado na parametrização da leitura e compare
o novo cenário com outro na parametrização de isolamento.

| Cenário | Verificação |
| --- | --- |
| Coleta completa | Cliques, impressões e gasto em centavos de BRL do dia local anterior em São Paulo. Cada linha pertence à conta e ao inventário esperados. |
| Reabertura do catálogo | O serviço publica o snapshot já assinado. A retomada por `cut_id` preserva o objeto, o digest e a resposta MCP com um só corte e uma só coleta. |
| Perda de confirmação após gravar o snapshot | Uma nova instância retoma a publicação por `cut_id`. Repetir a publicação devolve o mesmo localizador e os mesmos bytes JSON-RPC. |
| Consulta com índice verificado | O leitor responde sem consultar o armazenamento ou o provedor. Um filtro sem correspondência devolve uma lista vazia no mesmo snapshot. |
| Delegação vencida ou incompatível com o vínculo ou escopo | O gateway recusa a consulta antes de chamar o handler. |
| Outro perfil ou escopo, mistura de campanhas ou inventário insuficiente | O handler recusa a consulta após a admissão, sem expor métricas ou chamar o provedor. |
| Campanha ausente, gasto desconhecido ou HTTP 503 | A coleta parcial ou falha não gera Parquet nem avança o catálogo. O snapshot anterior continua legível. |
| Atualização concorrente | O leitor anterior mantém o snapshot original. Um novo índice verificado lê a atualização completa. |

As assinaturas de teste usam um MAC determinístico. O contexto de delegação
de `/ibvi-ads` é simulado. O ensaio não ativa o Hermes, acessa contas reais
ou certifica 7B. A troca atômica do índice servido fica fora deste ensaio.
