# Equivalência offline da coleta 7B

Execute `python -B -m pytest -q tests/readiness_ops/test_provider_equivalence.py` com as dependências de desenvolvimento. O ensaio não faz chamadas externas.

`provider_equivalence.assess_pair` recebe a consulta canônica, os perfis de tolerância vinculados à seleção Gate 3, execução e escopo, a versão aprovada, a conta nativa e o mapa de IDs para referências de campanhas. Forneça esses parâmetros por fonte confiável independente. O diagnóstico pressupõe a validação prévia das assinaturas dos perfis.

Cada lado apresenta a projeção nativa, o digest da consulta, a conta e o fuso de relatório. O candidato inclui o resultado MCP de get_insights e a referência inclui o corpo JSON do Graph. O contrato simulado é diário, em BRL, por campanha, sem detalhamentos. Só aceita uma página completa e as três métricas selecionadas. A ordem das linhas pode variar. O conjunto deve corresponder exatamente ao mapa esperado de campanhas. A conta nativa é conferida nas linhas quando presente.

O ensaio usa o parser MCP, o conversor de linhas Pipeboard, os conversores Meta e o comparador de tolerância da 7B. A resposta informa a etapa, o estado e, em caso de sucesso, o digest da consulta. Nenhum ID nativo ou valor de campanha é retornado. Um PASS descreve os dados apresentados. Não comprova a origem das respostas, as configurações reais de fuso e conta, a disponibilidade dos provedores ou a conclusão da certificação. Nenhum efeito é autorizado.
