# ADR-0002: Infraestrutura de runtime — topologia transacional PostgreSQL

- **Status:** Proposto. Nenhuma decisão tomada e nenhuma aprovação concedida.
- **Data da proposta:** 2026-12-11
- **Escopo:** persistência linearizável e hospedagem do runtime do Read Plane
- **Relação com o ADR-0001:** complementa o [ADR-0001](ADR-0001-smart-ads-read-gateway.md). Não o altera e não relaxa nenhuma regra dele. Em caso de conflito, o ADR-0001 prevalece.
- **Candidatos de hospedagem:** Fly.io (máquinas de aplicação sem estado) e Neon (PostgreSQL). **Ambos pendentes de confirmação.** Esta proposta não escolhe fornecedor.
- **Ambiente de teste previsto:** PostgreSQL 18 descartável, provisionado externamente pelo integrador. Nenhum teste usa produção.

> Este documento não executa nem autoriza nenhuma operação ao vivo. Ele não cria contas, credenciais, bancos, máquinas, regiões nem backups. Não contém preços, endereços de conexão, credenciais ou dados de tenant.

---

## 1. Contexto

O ADR-0001 exige estado durável e linearizável em quatro pontos, mas o repositório só entrega implementações em memória ou em arquivo local, de caráter não produtivo (inventário na seção 2):

1. **CAS do catálogo global de datasets.** O head do catálogo, o conjunto de genesis consumidos e o corte pendente vivem na memória do processo.
2. **Reserva única de efeito.** O ADR-0001 §12.4 reserva `(authorization_receipt_digest, single_use_nonce)` por CAS. Os estados `consumed` e `in_doubt` são terminais, sem expiração, liberação, reset ou retry automático.
3. **Revalidação imediata antes do I/O.** O ADR-0001 §5.3 exige duas checagens independentes de frescor do Gate 3, a segunda depois da materialização da credencial e antes de qualquer socket.
4. **Registradores protegidos do D4.** A interface `ProtectedRuntime` exige CAS atômico que compara o floor e o head, mais um relógio autenticado. O docstring dela diz que nenhum adaptador de produção é entregue.

Este ADR propõe uma topologia de transações PostgreSQL que satisfaz essas regras e avalia Fly.io e Neon como candidatos para hospedá-la.

## 2. Inventário público (estado do snapshot)

Inventário limitado à árvore pública do commit `d6924f5`. A existência de instalações privadas requer confirmação separada.

### 2.1 O que existe

| Item | Local | Fato verificável |
| --- | --- | --- |
| Pacote Python sem dependências de runtime | `pyproject.toml` | `smart-ads` 0.1.0, `requires-python >=3.12`, `dependencies = []`. O wheel inclui apenas `src/smart_ads`. |
| Fronteira do wheel | `tests/contract/test_packaging_boundary.py` | Exige o conjunto exato de módulos, dependências vazias e ausência de `tools`/`tooling` no wheel. Um módulo novo em `src/smart_ads` quebra esse teste. |
| Portas de armazenamento | `src/smart_ads/ports/storage.py` | `CellObjectStorePort`, `EnumerableCellObjectStorePort`, `ParquetLandingCodecPort`, `DuckDbEnginePort`. |
| Armazenamentos de objetos | `src/smart_ads/adapters/storage/object_store.py` | `InMemoryCellObjectStore` e `FilesystemCellObjectStore`. |
| CAS do catálogo | `src/smart_ads/application/curation_pipeline.py` | `GlobalDatasetCatalogService` guarda head, ids usados e corte pendente apenas em memória. O docstring atribui serialização e recuperação entre reinícios ao runtime. O conjunto de genesis consumidos pode ser injetado. |
| Registros de efeito | `src/smart_ads/contracts/effects.py` | `AuthorizationReservationRecord` (estados `reserved`, `consumed`, `in_doubt`), `ExecutionReceipt`, `AuthorizationConsumptionRecord`. Razões de `in_doubt`: `pre_dispatch_freshness_failure`, `pre_mutation_conflict_or_drift`, `ambiguous_external_effect`. |
| Porta de provedor sem I/O | `src/smart_ads/ports/provider.py` | `ProviderPort` e `ExternalIOCounters` (credential_lookups, token_decryptions, socket_creations, provider_rpc_calls). |
| Interface do runtime protegido | `tools/governance/decomposition_runtime.py` | Protocol `ProtectedRuntime`, `Floor`, `ClockInterval`, `InstallationPins`. |
| Runtime local | `tools/governance/decomposition_local_runtime.py` | `LocalFileProtectedRuntime`. Modo `local_file_runtime_non_production`. Arquivo `state.json` sob `flock`, diretório com modo 0700, `fsync`. |
| Recibo de admissão publicado | `docs/governance/stage4-5/params/decomposition_admission.out` | Identifica o ambiente como `local_file_runtime_non_production`, com `effect_authorized: false` (conforme o README). |
| CI | `.github/workflows/` | `pytest.yml` (shards Ubuntu, Python 3.12, job de DuckDB fixado), `gov1-etapa11-oci.yml` (verificação OCI de governança), `local-pytest.yml` (worker self-hosted). |
| Imagem OCI de governança | `tools/governance/gov1_oci_image.py` | Layout OCI offline e determinístico para o sandbox 7A. Não é imagem de aplicação. |

### 2.2 O que não existe

- Nenhum código, teste, migração, esquema SQL ou driver de PostgreSQL. O CI não declara serviço PostgreSQL.
- Nenhum `Dockerfile`, `fly.toml`, configuração do Neon ou infraestrutura como código.
- Nenhum adaptador `ProtectedRuntime` de produção.
- Nenhum executor de provedor com ledger durável. O `ProviderPort` publicado é de zero I/O.
- Nenhuma medição de custo, disponibilidade, latência ou região.
- Nenhuma instalação protegida, relógio autenticado ou head de produção. O README já exige confirmar esses itens no ambiente alvo antes de registrar avanço operacional.

### 2.3 Observações de consistência

- O ADR-0001 §13.2 ainda declara `Implementation: NOT STARTED`, enquanto o snapshot contém `src/`. Este ADR não resolve a divergência e não a usa como premissa.
- Alterações em `docs/adr/` entram no escopo do job OCI (`tools/ci/oci_scope.py`). O merge deste ADR deve esperar esse resultado.
- Adicionar um driver PostgreSQL exige mudar `pyproject.toml` e `uv.lock`, o que o teste de fronteira do wheel e a regra de dependências vazias tornam uma decisão explícita (D7).

## 3. Decisão proposta

### 3.1 Princípios

1. **PostgreSQL é o único livro-razão linearizável.** Réplicas de leitura, caches e filas nunca decidem autoridade.
2. **Unicidade e CAS ficam no banco.** Usam chave primária, índices únicos (inclusive parciais) e `UPDATE ... WHERE` condicional com contagem exata de linhas. Nenhuma garantia depende de memória do processo.
3. **Sem I/O externo dentro de transação que segura lock de linha.** Escrita de objetos, leitura de volta e chamadas ao provedor ficam fora das transações de lock.
4. **Nunca repetir uma transação que cruza a fronteira de um efeito externo.** Só é permitido repetir (SQLSTATE 40001 ou 40P01) uma transação puramente de banco, sem efeito externo.
5. **Relógio de autoridade é o atestado assinado e injetado.** `now()` e `clock_timestamp()` do PostgreSQL nunca decidem frescor, validade ou monotonia. Só servem como metadado operacional marcado como não autoritativo.
6. **Falha fecha.** Qualquer dúvida sobre o estado gravado produz erro, nunca fallback para adaptador local.
7. **Sem credenciais de provedor no banco.** O ledger guarda digests, nonces, estados e locators opacos. Não guarda payload de provedor, credencial nem identificador privado de campanha.

### 3.2 Isolamento e travas

- Nível padrão: `READ COMMITTED`, com CAS por `UPDATE ... WHERE ... RETURNING` e travas explícitas `SELECT ... FOR UPDATE` onde mais de uma linha participa.
- Para observar o relógio junto ao head, manter a trava de leitura do head até terminar a amostragem autenticada. Uma leitura isolada por snapshot pode ficar obsoleta durante a amostragem.
- `SERIALIZABLE` fica como alternativa documentada, não como padrão. Ela traz retries 40001 em um caminho cuja regra é "sem retry automático" depois do efeito. A correção não pode depender dela, porque os índices únicos já impõem as invariantes.
- Ordem de travas dos registradores em todas as transações — head de chaves, checkpoint, head de decomposição e relógio. Ordenar por chave dentro de cada classe.
- `lock_timeout` e `statement_timeout` obrigatórios em toda sessão do ledger. Estouro é erro fechado.
- O papel de aplicação não tem DDL, `DELETE` nem `UPDATE` nas tabelas append-only. Os esquemas ficam sob um papel de migração separado.

### 3.3 Esboço de esquema

Ilustrativo, não é migração. Tipos e nomes finais saem da PR que implementar o adaptador. SQL padrão, sem extensões.

```sql
-- Catálogo
CREATE TABLE cell (
  cell_ref text PRIMARY KEY,
  head_digest text NOT NULL,
  catalog_epoch bigint NOT NULL CHECK (catalog_epoch >= 0),
  row_version bigint NOT NULL,
  genesis_digest text NOT NULL
);
CREATE TABLE cut (
  cut_id text PRIMARY KEY,
  cell_ref text NOT NULL REFERENCES cell,
  linearization_id text NOT NULL UNIQUE,
  receipt_digest text NOT NULL UNIQUE,
  genesis_digest text UNIQUE,
  state text NOT NULL CHECK (state IN ('intent','committed','abandoned'))
);
CREATE UNIQUE INDEX one_open_intent_per_cell ON cut (cell_ref) WHERE state = 'intent';
CREATE TABLE genesis_consumption (genesis_digest text PRIMARY KEY);

-- Reserva única de efeito
CREATE TABLE reservation (
  authorization_digest text NOT NULL,
  single_use_nonce text NOT NULL UNIQUE,
  state text NOT NULL CHECK (state IN ('reserved','consumed','in_doubt')),
  in_doubt_reason text,
  dispatch_started boolean NOT NULL DEFAULT false,
  PRIMARY KEY (authorization_digest, single_use_nonce),
  CHECK ((state = 'in_doubt') = (in_doubt_reason IS NOT NULL))
);
CREATE TABLE consumption (
  authorization_digest text NOT NULL,
  single_use_nonce text NOT NULL,
  execution_receipt_digest text NOT NULL,
  PRIMARY KEY (authorization_digest, single_use_nonce),
  FOREIGN KEY (authorization_digest, single_use_nonce) REFERENCES reservation
);

-- Registradores protegidos
CREATE TABLE protected_register (
  register_name text PRIMARY KEY,
  epoch bigint NOT NULL CHECK (epoch >= 0),
  head_digest text,
  version bigint NOT NULL CHECK (version > 0),
  head_locator jsonb
);
CREATE TABLE clock_state (singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  last_lower_utc text NOT NULL);
```

Reforços opcionais de defesa em profundidade, em PL/pgSQL padrão: gatilho que rejeita transições a partir de estados terminais e gatilho que rejeita regressão de `epoch` em `protected_register`.

### 3.4 Topologia 1 — corte do catálogo

Contrato preservado: mesma assinatura de `commit_partition_cut`, mesmos envelopes e mesmo recibo, byte a byte, que o serviço em memória produz.

| Passo | Onde | O que acontece |
| --- | --- | --- |
| 0 | app | Valida precondições e constrói envelopes e `receipt_digest` fixados. Sem banco. |
| 1 | **TX1** | Trava `cell` com `FOR UPDATE`. Insere com `ON CONFLICT (cut_id) DO NOTHING` e relê sob trava. Só retoma `intent` com todos os campos idênticos, inclusive a célula, o recibo e o genesis, e head e época ainda esperados. Um corte idêntico já confirmado devolve o recibo validado sem nova escrita. Qualquer divergência aborta a operação. |
| 2 | fora de TX | Grava objetos no object store (endereçados por conteúdo, repetição segura) e lê de volta para verificar digests. |
| 3 | **TX2** | Trava `cell`. Reconfere head e `intent`. Atualiza o head e o epoch (+1). Insere `genesis_consumption` quando for o corte do epoch 0. Marca `cut` como `committed`. Commit. |

- **Resultado ambíguo do commit da TX2** (conexão perdida, failover): reler em conexão nova. `committed` retorna sucesso. Qualquer outro estado levanta `AmbiguousCutPending`.
- **Reinício.** Verificar o recibo e os objetos contra os digests registrados. Um intent aberto com head antigo admite somente repetição idêntica. Divergência ou avanço inesperado exige quarentena. Proibir abandono automático, inclusive no genesis.
- **Invariante cruzada:** o head sempre resolve para objetos presentes no store cujos digests verificam. A leitura de volta ocorre antes da TX2, fora do lock, para respeitar o princípio 3. A TX2 só confirma a igualdade dos digests fixados na TX1.

### 3.5 Topologia 2 — reserva, revalidação e consumo

Alinhada ao ADR-0001 §5.3 e §12.4.

```text
absent --INSERT (PK + nonce único)--> reserved
reserved --UPDATE ... WHERE state='reserved' (1 linha)--> consumed (+ INSERT consumption, mesma TX)
reserved --UPDATE ... WHERE state='reserved' (1 linha)--> in_doubt (+ razão)
```

1. **Primeira checagem de frescor.** Antes da reserva e de qualquer consulta de credencial. Em caso de falha, os quatro contadores ficam zerados e nenhuma reserva é criada.
2. **Reservar.** Inserir com `ON CONFLICT DO NOTHING`. Exigir uma linha inserida. A proposta também recusa o mesmo nonce com outra autorização, regra mais restritiva que a unicidade do par.
3. **Materializar credencial** (fora do banco) e executar a **segunda checagem**: o intervalo `I = [now − incerteza, now + incerteza]` do relógio atestado precisa estar dentro da validade, e `now + incerteza + 60 s` não pode ultrapassar `valid_until_utc`. Falha grava `in_doubt / pre_dispatch_freshness_failure`, descarta a credencial e mantém os contadores de transporte, socket e RPC em zero.
4. **Marcar o início.** Na sessão que mantém a trava, executar `UPDATE reservation SET dispatch_started=true WHERE authorization_digest=$1 AND single_use_nonce=$2 AND state='reserved' AND NOT dispatch_started`. Exigir uma linha e commit confirmado. Perda da sessão, ambiguidade ou mudança de autoridade interrompe a execução. Revalidar a autorização após a espera e imediatamente antes de construir o transporte.
5. **Despachar uma única vez.** Qualquer erro depois da construção do transporte grava `in_doubt / ambiguous_external_effect`, sem retry.
6. **Finalizar.** Uma transação grava o recibo de execução, o registro de consumo e a transição `reserved → consumed`, com exatamente uma linha afetada. Zero linhas significa estado inesperado: o executor falha fechado e reporta ambiguidade.
7. **Recuperação.** `recover()` converte `reserved` órfão em `in_doubt` e exige que nenhum executor ainda esteja vivo. Mecanismo proposto: executores seguram um advisory lock compartilhado de sessão durante o ciclo da reserva, e `recover()` exige o lock exclusivo. Isso obriga o caminho do ledger a usar **conexões diretas**, sem pooler em modo transação. A perda da sessão do lock conta como perda do worker: o executor não finaliza, e quem converte o estado é `recover()`. Alternativa se a restrição de conexão direta não puder ser cumprida: tabela de leases com token de fencing (D5).

### 3.6 Topologia 3 — registradores protegidos do D4

A proposta cobre `configuration_bytes`, `installation_authority`, `authenticated_clock`, `read_head`, `observe_head_and_clock`, `read_checkpoint` e `compare_and_swap`. A extensão para a etapa 5 registra o head de decomposição em linha própria e exige CAS conjunto com o head de chaves e o floor esperados. Uma implementação limitada à admissão não pode declarar essa extensão disponível.

- **CAS.** Na mesma transação travar o head com `FOR SHARE` e o checkpoint com `FOR UPDATE`. Comparar o locator completo do head e o floor anterior (época, digest e versão). Divergência devolve `False` sem escrita. Validar a época e o digest novos contra o head. O banco incrementa a versão e o adaptador a expõe como texto opaco, ignorando `new.version`.
- **Floor monotônico.** O epoch nunca regride. Mesmo epoch com digest diferente é rejeitado. Reforçado por gatilho opcional.
- **Observação coerente.** Manter o head sob trava de leitura durante a consulta ao relógio autenticado. Validar os limites e a monotonia em UTC com precisão uniforme. Serializar o avanço do limite inferior, rejeitando recuo. Em caso de falha encerrar a operação sem produzir observação válida.
- **Pins.** O instalador confiável fornece os valores fixados fora de banda. Validar o digest da configuração a cada leitura. Uma divergência bloqueia a operação.
- **Instalação.** Ausência ou divergência das entradas de confiança deve causar erro explícito, sem fallback local.

### 3.7 Restauração não pode reabrir o anti-replay

Restaurar o banco para um instante anterior apaga reservas e consumos posteriores a esse instante. Um nonce já usado para um efeito externo voltaria a parecer livre. Isso contradiz o ADR-0001 §12.4 e é o risco mais sério deste desenho.

Regras propostas:

1. Toda restauração (PITR, `pg_restore` ou failover com perda de transações) abre uma **quarentena de restauração**. O ledger só volta a aceitar reservas depois de uma reconciliação assinada.
2. Quarentenar toda autorização cujo uso possa ter ocorrido no intervalo perdido, inclusive as emitidas antes do ponto restaurado e ainda válidas nele. A ausência em exportação periódica não comprova ausência de uso. Sem prova independente completa, manter o bloqueio. Uma nova autorização humana exige nonce novo e reconciliação assinada que referencie a reserva antiga, sem reabri-la.
3. Manter âncoras monotônicas independentes do banco para head e floor. Pins de configuração isolados não provam o último estado. Sem âncora atual e verificada, impedir a retomada.
4. Um export append-only e hash-encadeado das transições (`ledger_event`) é copiado periodicamente para fora do banco. A diferença entre export e banco restaurado dimensiona a quarentena.

## 4. Candidatos de hospedagem (pendentes de confirmação)

Esta seção lista critérios de verificação, não afirmações sobre os fornecedores. Nenhuma capacidade abaixo foi confirmada na revisão deste ADR. Cada item deve ser conferido na documentação oficial na data da decisão e registrado com URL e data de consulta.

| Papel | Candidato | Perguntas a confirmar antes de decidir |
| --- | --- | --- |
| Aplicação sem estado | Fly.io | Regiões disponíveis e residência de dados. Comportamento de parada e partida automáticas das máquinas. Rede privada até o banco. Gestão de segredos sem exposição em logs. |
| PostgreSQL | Neon | Versão major oferecida (o teste usa 18). Regiões. Escala a zero e o tempo de partida a frio. Janela e granularidade de PITR. Suporte a conexão direta e a advisory locks de sessão. Política de failover. Limites de conexão. |
| Alternativas | não avaliadas | Qualquer outro PostgreSQL gerenciado ou autogerenciado que cumpra a seção 3 satisfaz o desenho. A escolha continua aberta. |

Condição de aceitação do candidato de banco: cumprir todos os testes da seção 9 contra a oferta real, em ambiente descartável e autorizado. Isso não é feito por este ADR.

## 5. Registro de riscos

| ID | Risco | Impacto | Mitigação proposta | Estado |
| --- | --- | --- | --- | --- |
| R1 | Restauração reabre nonces ou regride o head (seção 3.7) | Efeito externo repetido. Quebra do §12.4. | Quarentena, âncoras externas, export encadeado, drill R-04/R-05 | Aberto |
| R2 | Partida a frio do banco | A margem de validade de 60 s pode se esgotar antes do despacho. | Medir latência e repetir a checagem imediatamente antes do transporte. | Aberto |
| R3 | Pooler em modo transação quebra advisory locks de sessão | Recuperação insegura | Conexão direta no ledger, ou tabela de leases com fencing (D5) | Aberto |
| R4 | Failover ou reinício derruba sessões durante um dispatch | Executores ficam sem lock. Estado ambíguo. | Perda de sessão equivale a perda de worker. Só `recover()` converte. Teste F-01. | Aberto |
| R5 | Commit ambíguo da TX2 do catálogo | Cliente sem resposta, estado incerto | Reler em conexão nova e `AmbiguousCutPending`. `reconcile`. | Mitigado no desenho, a validar |
| R6 | Retries por conflito de serialização ou deadlock | Repetição indevida atravessando um efeito | Retry só em transações sem efeito externo. Ordem de travas fixa. | Mitigado no desenho, a validar |
| R7 | Leitura de autoridade em réplica atrasada | Head obsoleto aceito | Autoridade só no primário. Nenhuma leitura de réplica no caminho. | Mitigado no desenho |
| R8 | Residência de dados e LGPD/GDPR (o ADR-0001 já reconhece que zero payload não elimina essas obrigações) | Não conformidade | O esquema guarda só digests, nonces e estados. Região escolhida e revisada pelo responsável de privacidade. | Aberto |
| R9 | Lock-in de fornecedor | Saída cara | Seção 7 | Aberto |
| R10 | Segredos de conexão em repositório, logs ou imagem | Vazamento | Injeção por porta no runtime. Redação de erros. Papéis de menor privilégio. Sem segredo no repositório. | Aberto |
| R11 | Relógio do banco usado por engano como autoridade | Decisão de frescor falsa | Proibido (princípio 5). Revisão de código e teste de busca por `now()` nas consultas de decisão. | Mitigado no desenho, a validar |
| R12 | Mudança de dependência quebra a fronteira do wheel | Falha do `test_packaging_boundary` | Adaptador fora do wheel. Driver só com aprovação de mudança de lock (D7). | Aberto |
| R13 | Divergência entre ledger e object store | Head aponta para objeto ausente | Verificação cruzada periódica e no teste de restauração | Aberto |

## 6. Observabilidade

Princípio: observar sem expor. Nada de credencial, payload de provedor, identificador privado de campanha ou dado de tenant em log, métrica ou traço. Erros chegam redigidos.

| Sinal | Tipo | Alerta proposto |
| --- | --- | --- |
| Reservas por estado (`reserved`, `consumed`, `in_doubt`) | contador | Qualquer `in_doubt` novo aciona revisão humana. |
| Idade da reserva `reserved` mais antiga | medidor | Acima do limite operacional definido para investigação. |
| Idade do `intent` de corte mais antigo | medidor | Intent preso exige `reconcile`. |
| Conflitos de CAS (head obsoleto, par repetido) | contador | Tendência anormal. |
| Esperas de lock e estouros de `lock_timeout` | histograma e contador | Estouro frequente. |
| Falhas 40001 e 40P01 | contador | Taxa acima do normal. |
| Perda de sessão durante a janela de dispatch | contador | Qualquer ocorrência. |
| Rejeição de recuo do relógio, expiração, incerteza excessiva | contador | Tendência. |
| Divergência de pins | contador | Qualquer ocorrência. |
| Latência de commit e de reativação do banco | histograma | Preservar a margem de validade (R2). |
| Atraso e sucesso de backup, idade do último export externo | medidor | Acima do alvo de RPO. |
| Idade do último drill de restauração | medidor | Acima do intervalo acordado. |
| Verificação cruzada ledger × object store | evento | Qualquer divergência. |

Auditoria: a tabela `ledger_event` é append-only e registra cada transição com digest do evento anterior. O digest mais recente é ancorado fora do banco em intervalos fixos. Retenção e destino de logs seguem a política de privacidade do responsável (D8).

## 7. Portabilidade e saída do fornecedor

1. **SQL puro e versionado.** Migrações em SQL padrão, sem extensões e sem recursos exclusivos de fornecedor (ramificação de banco, APIs proprietárias, funções gerenciadas). Digests são calculados na aplicação.
2. **Protocolo padrão.** Conexão pelo protocolo PostgreSQL, sem API específica de hospedagem no caminho de dados.
3. **Imagem OCI portátil** para a aplicação, sem dependência do orquestrador. O repositório ainda não tem imagem de aplicação (seção 2.2).
4. **Configuração injetada** por portas, sem variáveis de ambiente lidas pelo código do ledger.
5. **Runbook de saída** (a escrever e ensaiar): dump lógico e restauração em qualquer PostgreSQL compatível, conferência por contagem e digest de cada tabela, congelamento de escrita, troca de pins e quarentena de restauração (seção 3.7) antes de reabrir.
6. **Backup em conta separada.** Dump lógico recorrente para destino fora da conta do fornecedor primário, com credenciais independentes. Isso protege contra perda da conta e é o insumo do ensaio de saída.
7. **Compatibilidade de versão.** O piso de versão major compatível é a decisão D2. Só PostgreSQL 18 é alvo de teste neste ADR. Outras versões não foram validadas.

## 8. Modelo de custo (sem preços)

Este ADR não registra valores. Nenhum número entra em ADR sem URL oficial e data de consulta (D3). O modelo é simbólico.

```text
Custo_total = Σ_ambientes ( C_compute_db + C_storage_db + C_pitr + C_egress + C_app + C_obs )
              + C_backup_externo + C_drills + C_ci_descartavel + C_saida_ensaiada
```

| Parâmetro | Unidade | Como medir | Observação |
| --- | --- | --- | --- |
| N_ambientes | contagem | Plano de ambientes (produção, homologação, descartáveis) | Multiplica os termos por ambiente. |
| Compute do banco | horas de capacidade por ambiente | Perfil de carga do ledger e política de escala | Sem escala a zero no ledger (R2) pode aumentar este termo. |
| Armazenamento do banco | GB médios | Tamanho do ledger (linhas pequenas, só digests e estados) | Crescimento linear nas reservas e eventos. |
| PITR | GB de histórico × janela de retenção | Taxa de mudança × janela | A janela vem do RPO e do prazo de detecção. |
| Egress | GB transferidos | Tráfego app↔banco, export externo, backup | Inclui o dump para a conta separada. |
| Aplicação | horas-máquina × tamanho × regiões | Perfil de execução | Sem estado, escala horizontal. |
| Observabilidade | volume de métricas e logs × retenção | Seção 6 | Redação evita volume com dado sensível. |
| Backup externo | GB × retenção × frequência | Dump lógico recorrente | Conta separada. |
| Drills | execuções por período × duração × ambiente descartável | Seção 9 | Cada drill sobe e derruba um banco. |
| CI descartável | execuções por período × duração | Suíte da seção 9 | PostgreSQL 18 provido pelo integrador. |
| Saída ensaiada | horas de engenharia por ensaio | Runbook da seção 7 | Custo de manter a portabilidade viva. |

Regra de leitura: cada termo é `quantidade medida × preço unitário vigente`. O preço vem da tabela oficial do fornecedor na data da decisão e fica fora deste documento.

## 9. Testes de restauração e de transação

Todos executam apenas em PostgreSQL descartável, provisionado externamente. Nenhum toca produção. Nenhum foi executado até esta data.

| ID | Cenário | Critério de aprovação |
| --- | --- | --- |
| R-01 | `pg_dump` e `pg_restore` para um PostgreSQL 18 novo | Contagem e digest por tabela idênticos. Invariantes da seção 3 verdadeiras. |
| R-02 | Esquema reconstruído só pelas migrações SQL, em banco vazio | Esquema igual ao do banco migrado incrementalmente. |
| R-03 | PITR para um instante `T` em ambiente isolado | Estado igual ao observado em `T`. RPO medido e registrado. |
| R-04 | Restaurar em T após consumo de autorização emitida antes de T e usada depois | Bloquear o nonce e exigir reconciliação assinada, inclusive quando a exportação estiver incompleta. |
| R-05 | Restauração com head do catálogo anterior à âncora externa | Falha fechada. |
| R-06 | Verificação cruzada ledger × object store após restauração | Todo head resolve para objetos com digests verificados. |
| R-07 | Ensaio de saída entre dois PostgreSQL de origens diferentes | Runbook executável sem recurso proprietário. RTO medido. |
| F-01 | Queda de sessão ou failover durante dispatch (simulado) | Estado final `in_doubt`. Um único dispatch. Nenhum retry. |
| F-02 | Commit ambíguo da TX2 do catálogo | Releitura resolve para `committed` ou `AmbiguousCutPending`. Sem estado parcial. |
| F-03 | Corrupção intencional de linha do ledger | Falha fechada na leitura. |

RPO e RTO alvo são parâmetros a definir (D4). Restrição já fixada: para reservas e consumos, um commit confirmado perdido na restauração nunca pode ser tratado como inexistente (seção 3.7).

## 10. Matriz de aceitação

Estado de todas as linhas: **Pendente**. Nada abaixo foi executado nem aprovado.

| ID | Requisito | Referência | Evidência exigida | Ambiente |
| --- | --- | --- | --- | --- |
| A-01 | Exatamente um corte vence a corrida pelo mesmo head. O epoch sobe 1. | ADR-0001 §6.3 | Teste concorrente multiprocesso | PG 18 descartável |
| A-02 | Genesis usado uma única vez, entre processos e reinícios | `curation_pipeline.py` | Teste multiprocesso com reinício | PG 18 descartável |
| A-03 | Crash em cada ponto de falha não deixa estado parcial. Retry diferente é rejeitado. Retry idêntico completa. | Seção 3.4 | Teste com falha injetada | PG 18 descartável |
| A-04 | Recibo byte a byte igual ao do serviço em memória e verificável | `curation_pipeline.py` | Teste de paridade | PG 18 descartável |
| A-05 | Par `(autorização, nonce)` nunca reutilizado depois de `consumed` ou `in_doubt` | ADR-0001 §12.4 | Teste multiprocesso | PG 18 descartável |
| A-06 | Falha na primeira checagem: contadores zero e nenhuma reserva. Falha na segunda: `in_doubt`, transporte, socket e RPC zero. | ADR-0001 §5.3 | Teste de contadores | PG 18 descartável |
| A-07 | Limites de tempo ±1 µs e incerteza de 1001 ms rejeitados | ADR-0001 §5.3 | Teste de fronteira | PG 18 descartável |
| A-08 | Kill após dispatch termina em `in_doubt` com dispatch igual a 1 | ADR-0001 §12.4 | Teste com falha injetada | PG 18 descartável |
| A-09 | Credencial sempre zerada e ausente de mensagens de erro | R10 | Teste de redação | PG 18 descartável |
| A-10 | CAS do registrador: versão correta com head obsoleto devolve `False` e não grava | `ProtectedRuntime` | Suíte de conformidade contra o runtime local e o novo | PG 18 descartável |
| A-11 | Floor monotônico. Mesmo epoch com outro digest rejeitado. Sobrevive a reinício. | `ProtectedRuntime` | Suíte de conformidade | PG 18 descartável |
| A-12 | Recuo, expiração e incerteza excessiva do relógio rejeitados | `ProtectedRuntime` | Suíte de conformidade | PG 18 descartável |
| A-13 | CAS de N processos devolve `True` exatamente uma vez | `ProtectedRuntime` | Teste multiprocesso | PG 18 descartável |
| A-14 | Pins divergentes ou portas ausentes interrompem a instalação sem fallback local. | Seção 3.6 | Teste de instalação | PG 18 descartável |
| A-15 | `AdmissionVerifier` roda de ponta a ponta com as fixtures B2 existentes | `decomposition_runtime.py` | Teste de integração | PG 18 descartável |
| A-16 | Ledger adulterado falha fechado | Seção 3.1 | Teste de adulteração | PG 18 descartável |
| A-17 | Restauração: R-01 a R-07 aprovados | Seção 9 | Relatório com saída bruta | Ambiente isolado autorizado |
| A-18 | Falhas F-01 a F-03 aprovadas | Seção 9 | Relatório com saída bruta | PG 18 descartável |
| A-19 | Observabilidade da seção 6 emitida sem dado sensível | Seção 6 | Revisão e teste de redação | PG 18 descartável |
| A-20 | Fornecedores confirmados com URL e data de consulta, sem preço neste ADR | Seções 4 e 8 | Registro documental | Documental |
| A-21 | Adaptador fora do wheel. `test_packaging_boundary` e teste de completude do tooling inalterados e verdes. | R12 | Execução da suíte completa | CI |
| A-22 | `effect_authorized: false` e docstrings "non-production" preservados nos adaptadores locais | README | Revisão | CI |

Nenhuma linha desta matriz autoriza efeito, implantação ou uso em produção. Concluí-la não torna o runtime pronto para produção sem um ADR e uma aprovação posteriores.

## 11. Decisões em aberto

| ID | Pergunta | Responsável |
| --- | --- | --- |
| D1 | Confirmar ou trocar Fly.io e Neon, com as verificações da seção 4 | Decisores do ADR |
| D2 | Piso de versão major do PostgreSQL (hoje só a 18 é alvo de teste) | Decisores do ADR |
| D3 | Fonte e data de consulta de qualquer número de custo | Quem preencher o modelo |
| D4 | RPO e RTO alvo, janela de PITR e frequência de drills | Decisores do ADR |
| D5 | Advisory lock em conexão direta ou tabela de leases com fencing | Autor do adaptador |
| D6 | Razão de `in_doubt` para perda de worker antes de `dispatch_started`. O enum atual não tem razão dedicada. Proposta provisória: `ambiguous_external_effect`. | Dono do contrato de efeitos |
| D7 | Aprovação para mudar `pyproject.toml` e `uv.lock` com um driver PostgreSQL, ou driver fora do lock do pacote | Mantenedores |
| D8 | Região, retenção de logs e revisão de LGPD/GDPR | Responsável de privacidade |

## 12. Fora de escopo

Este ADR não implementa adaptador, não adiciona dependência, não altera o ADR-0001, não toca `src/`, `pyproject.toml`, `uv.lock`, `docs/governance/`, `tooling/` nem `.github/`. Também não cria infraestrutura, contas, credenciais ou backups, e não chama provedores. Não concede nenhum gate do ADR-0001.

## 13. Status

```text
ADR status:                    PROPOSTO
Hospedagem (Fly.io, Neon):     CANDIDATOS, PENDENTES DE CONFIRMAÇÃO
Implementação PostgreSQL:      NÃO INICIADA NESTE SNAPSHOT
Operações ao vivo:             NÃO AUTORIZADAS / NÃO EXECUTADAS
Testes da seção 9 e 10:        NÃO EXECUTADOS
Prontidão para produção:       NÃO DECLARADA
```
