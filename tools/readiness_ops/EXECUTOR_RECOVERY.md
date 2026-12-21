# Recuperação do executor sintético 7B

Na raiz do repositório, execute o ensaio com o ambiente de testes do projeto.

```sh
python -B -m pytest -q -W error -rs tests/readiness_ops/test_execution_host_crash.py tests/readiness_ops/test_certification_crash.py
```

O primeiro módulo inicia um processo com `spawn`, encerra o `OfflineHost` com
`SIGKILL` e reconstrói o executor no processo supervisor. O inventário e as chaves
sintéticas são os mesmos de antes da queda. O journal, os objetos em disco, os
dois ledgers e a cabeça persistida fornecem o estado de recuperação. O supervisor
mantém a referência HTTP em loopback para contar requisições entre processos.

| Momento da queda | Resultado esperado na retomada |
| --- | --- |
| Antes ou logo depois da primeira reserva | Coleta incerta, nenhuma chamada à referência |
| Depois das chamadas, antes de selar a prova | Coleta incerta, sem repetição |
| Após selar a prova, antes da intenção de publicação | Verificação completa e uma publicação |
| Imediatamente antes do CAS | Publicação incerta, sem repetir o CAS |
| Imediatamente depois do CAS | Confirmação por leitura mesmo após vencer a janela de despacho |

Outro teste disputa o journal durante a coleta. O segundo executor deve observar
a coleta em andamento sem chamar o provedor. O segundo módulo cobre também a
recusa de duas provas válidas para os mesmos recibos. Um estado incerto exige
investigação. Nunca apagar a intenção para forçar uma nova tentativa.

O CI PostgreSQL executa a matriz com schemas descartáveis separados. Sem
`SMART_ADS_TEST_POSTGRES_DSN`, os casos PostgreSQL são ignorados e a aprovação
local cobre apenas SQLite. O ensaio não comprova recuperação após perda do
volume, disponibilidade de provedores reais ou permissão para a certificação.
