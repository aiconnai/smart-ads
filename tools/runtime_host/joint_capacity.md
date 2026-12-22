# Capacidade da cópia conjunta · Rodada 7

**NON-PRODUCTION** · Ensaio sintético com `effect_authorized=false`. O comando usa apenas arquivos temporários do pytest e a simulação local. Não forneça dados, credenciais ou endereços de produção.

## Reproduzir

Na raiz do repositório, com as dependências de teste instaladas, execute em série para evitar disputa por disco e memória.

```sh
PYTHONPATH=.:src python -B -m pytest -q -s -rs -W error tests/runtime_host/test_joint_capacity.py -k synthetic_capacity
```

Para conferir regressões e a variante PostgreSQL, o CI executa o arquivo inteiro junto com `tests/runtime_host/test_joint_backup*.py`. O caso `test_postgres18_capacity` depende dos dois clusters descartáveis e clientes PostgreSQL 18 já configurados no workflow [Runtime PostgreSQL](../../.github/workflows/runtime-postgres.yml). Sem eles, o caso fica ignorado. Para ver as medições nesse ambiente, execute o comando acima sem o filtro `-k synthetic_capacity`.

O teste emite uma linha JSON `smart_ads/joint_capacity/v1` por cenário com `-s`. Compare somente o mesmo backend, versão, volume e máquina. Registre SHA, ambiente e pelo menos cinco repetições em processos novos para avaliar uma tendência. Conserve a saída com os tempos e o resultado final do pytest. Uma linha isolada não atesta a conclusão do teste.

No CI, baixe `joint-capacity-<run_id>-<run_attempt>` da execução correspondente ao SHA. O pacote contém exclusivamente os quatro JSONs de medições, três de `memory-double` e um de `postgresql18`. A ausência de qualquer amostra interrompe o job. O pacote `acceptance-7b-<run_id>-<run_attempt>` continua contendo somente `acceptance.json`. Nenhum caminho, segredo, dump, objeto ou linha do banco é incluído nas medições. Para salvar os JSONs locais, aponte `SMART_ADS_CAPACITY_DIR` para um diretório novo, vazio e privado antes de iniciar o pytest. Escritas repetidas no mesmo nome são recusadas.

## O que é verificado

1. Capture um primeiro ponto, acrescente objetos de 256 KiB com semente fixa e linhas sintéticas e capture o segundo ponto. No PostgreSQL também substitua o escritor, avançando da geração 1 para a 2.
2. Interrompa o terceiro dump depois de escrever um prefixo. Confira a ausência de publicação parcial. Retire a origem do caminho de recuperação. No CI o banco de origem é removido antes da restauração.
3. Apresente o primeiro ponto com o digest aprovado do segundo. A operação deve recusar antes de importar qualquer dado. A aprovação é simulada em memória. Um digest antigo apresentado junto com a cópia antiga exige detecção por custódia independente.
4. No simulador, interrompa ainda a quarentena após a importação. Confira que o volume continua invisível e descarte o banco parcialmente restaurado.
5. Restaure o segundo ponto em banco vazio. Compare inventário, conteúdo, geração e quantidade de linhas. A concessão restaurada precisa estar revogada. Para incidentes siga o [runbook da cópia conjunta](joint_backup.md).

## Leitura das métricas

- `set_bytes` soma os tamanhos lógicos de todos os arquivos do conjunto, incluindo dump e manifesto. `added_rows` e `added_object_bytes` contam apenas a carga acrescentada.
- `capture` e `restore` medem tempo monotônico em milissegundos, arredondado para cima. A preparação das massas, a injeção de falhas e a retomada do serviço ficam de fora. Em `stages_ms`, a janela de quiescência contém as etapas da cópia e não deve ser somada novamente.
- `python_peak_bytes` mede a alocação máxima rastreada pelo Python durante cada chamada. Se já houver rastreador ativo, o campo fica nulo. `process_high_water_bytes` indica o pico residente acumulado do processo de teste. Ambos excluem o servidor, os clientes externos e demais processos. O rastreamento interfere no tempo medido.

Os intervalos abaixo usam o mesmo relógio monotônico e têm `simulated=true`. A falha simulada ocorre logo após a interrupção da terceira captura, sem aguardar o intervalo de uma agenda real.

- `simulated_rpo_ms` vai do início conservador da última captura recuperável até a indisponibilidade simulada da origem. Inclui o tempo da tentativa interrompida.
- `simulated_rto_ms` vai dessa indisponibilidade até a validação do destino, incluindo o isolamento da origem, a recusa do ponto antigo, a recuperação, a conferência da geração, a revogação e a contagem de linhas. No simulador inclui a tentativa de restauração interrompida. O ponto final ainda não inclui a retomada operacional.

Em uma execução local com banco simulado, os intervalos RPO/RTO simulados foram 43/44 ms em 1 MiB, 188/171 ms em 8 MiB e 943/969 ms em 32 MiB. São medições de uma execução distinta da tabela a seguir.

### Amostra local com banco simulado

Uma execução por cenário no Mac, com o mesmo gerador antes e depois da mudança na leitura do manifesto. Valores de tempo e RSS referem-se à rodada posterior. Os picos de alocação da restauração são medidos em bytes.

| Linhas adicionais | Objetos | Conjunto (bytes) | Captura (ms) | Restauração (ms) | Pico Python anterior | Pico Python atual | Pico residente acumulado (bytes) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 128 | 1 MiB | 1.059.848 | 14 | 11 | 16.783.052 | 1.331.314 | 82.903.040 |
| 4.096 | 8 MiB | 8.675.026 | 84 | 54 | 16.783.052 | 1.535.289 | 84.049.920 |
| 16.384 | 32 MiB | 34.694.675 | 280 | 182 | 16.783.052 | 6.151.321 | 93.175.808 |

O leitor anterior solicitava 16 MiB mais um byte mesmo para manifestos pequenos. O leitor atual verifica o tamanho no descritor e solicita esse tamanho mais um byte. Mudanças de comprimento invalidam a leitura. O teto de 16 MiB, o digest externo, a canonicalização e a validação dos membros continuam obrigatórios. Os dados indicam menor pico de alocação Python nesta amostra. Não extrapole os tempos para o PostgreSQL ou para armazenamento remoto.

## Critérios para homologação privada

Mantenha as [metas de entrada em operação](../../docs/operations/production-cutover.md) em cada faixa acima e na carga de pico estimada pelo responsável pelo alvo. O CI mede uma faixa PostgreSQL com 4.096 linhas adicionais e 8 MiB em objetos. O adaptador PostgreSQL ainda pode materializar resultados completos no cliente.

- **RPO de até 300 segundos.** Compare o instante da falha com o último ponto efetivamente recuperável e validado em custódia independente, incluindo falhas consecutivas na captura. Meça as lacunas entre conjuntos válidos. Se a cópia completa não sustentar a meta, valide a recuperação pontual do banco e a correspondência temporal com journal e objetos.
- **RTO de até 1.800 segundos.** Cronometre da indisponibilidade à retomada autorizada, incluindo detecção, contenção, transferência, importação, reconciliação e verificação pelo operador. Uma restauração rápida em disco local cobre uma fração desse intervalo.

O custodiante mantém a homologação pendente enquanto faltar evidência no alvo ou alguma faixa exceder a meta. Os campos `rpo_proven` e `rto_proven` ficam sempre falsos neste ensaio.
