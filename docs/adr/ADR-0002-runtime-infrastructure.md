# ADR-0002: Infraestrutura de runtime — topologia transacional PostgreSQL

- **Status:** Ratificado (decisões `D1`–`D8` e escolhas do contrato `7B` ratificadas em `2026-12-15`; ensaios da seção 9 validados em ambiente descartável Neon PG 18.7 + Tigris em `2026-12-16`; nenhuma operação ao vivo nem prontidão para produção autorizadas — `effect_authorized: false`).
- **Data da proposta:** 2026-12-11
- **Data da ratificação:** 2026-12-15
- **Snapshot de referência:** `main` @ `f16c01a` (PRs `#45`–`#71` implementados fora do wheel + validação em nuvem descartável de `2026-12-16`)
- **Escopo:** persistência linearizável e hospedagem do runtime do Read Plane
- **Relação com o ADR-0001:** complementa o [ADR-0001](ADR-0001-smart-ads-read-gateway.md). Não o altera e não relaxa nenhuma regra dele. Em caso de conflito, o ADR-0001 prevalece.
- **Hospedagem ratificada (D1):** Fly.io (aplicação sem estado em `gru` — São Paulo) e Neon (PostgreSQL 18 em `aws-sa-east-1` — São Paulo, conexão direta sem `-pooler`), validada na seção 9 em ambiente descartável da oferta real (`2026-12-16`).
- **Ambiente de teste verificado:** PostgreSQL `18.6` descartável em CI e ensaios completos em recursos descartáveis **Neon PostgreSQL `18.7`** (`aws-sa-east-1`, `history_retention_seconds=604800`, `suspend_timeout_seconds=-1`) + **Fly.io `gru`** + **Tigris Object Storage** (Object Lock `GOVERNANCE` e bucket de backup com credenciais independentes; recursos destruídos ao fim dos ensaios). Nenhum teste usa produção.

> Este documento não executa nem autoriza nenhuma operação ao vivo. Ele não cria contas, credenciais, bancos, máquinas, regiões nem backups. Não contém preços, endereços de conexão, credenciais ou dados de tenant. (`effect_authorized: false`.)

---

## 1. Contexto

O ADR-0001 exige estado durável e linearizável em quatro pontos. Na data da proposta inicial (`2026-12-11`), o repositório só entregava implementações em memória ou em arquivo local de caráter não produtivo — lacuna hoje coberta pelos adaptadores PostgreSQL 18 fora do wheel inventariados na seção 2:

1. **CAS do catálogo global de datasets.** O head do catálogo, o conjunto de genesis consumidos e o corte pendente vivem na memória do processo.
2. **Reserva única de efeito.** O ADR-0001 §12.4 reserva `(authorization_receipt_digest, single_use_nonce)` por CAS. Os estados `consumed` e `in_doubt` são terminais, sem expiração, liberação, reset ou retry automático.
3. **Revalidação imediata antes do I/O.** O ADR-0001 §5.3 exige duas checagens independentes de frescor do Gate 3, a segunda depois da materialização da credencial e antes de qualquer socket.
4. **Registradores protegidos do D4.** A interface `ProtectedRuntime` exige CAS atômico que compara o floor e o head, mais um relógio autenticado, sendo proibida a declaração de adaptador de produção sem pins e infraestrutura alvo verificados.

Este ADR define a topologia de transações PostgreSQL que satisfaz essas regras e ratifica Fly.io e Neon como hospedagem alvo nas condições da seção 4 e da seção 11.

## 2. Inventário público (snapshot `main` @ `f16c01a`)

Inventário atualizado até o commit `f16c01a` (PRs `#45`–`#71` mesclados em `main`). A existência de instalações privadas e cerimônias assinadas com chaves reais requer confirmação separada.

### 2.1 O que existe

| Item | Local | Fato verificável |
| --- | --- | --- |
| Pacote Python sem dependências de runtime | `pyproject.toml` | `smart-ads` 0.1.0, `requires-python >=3.12`, `dependencies = []`. O wheel inclui apenas `src/smart_ads`. |
| Fronteira do wheel | `tests/contract/test_packaging_boundary.py` | Exige o conjunto exato de módulos, dependências vazias e ausência de `tools`/`tooling` no wheel. |
| Portas de armazenamento | `src/smart_ads/ports/storage.py` | `CellObjectStorePort`, `EnumerableCellObjectStorePort`, `ParquetLandingCodecPort`, `DuckDbEnginePort`. |
| Armazenamentos de objetos | `src/smart_ads/adapters/storage/object_store.py` | `InMemoryCellObjectStore` e `FilesystemCellObjectStore`. |
| CAS do catálogo (núcleo puro + adaptador PG 18) | `src/smart_ads/application/curation_pipeline.py`, `tools/catalog_runtime/` | `GlobalDatasetCatalogService` em memória e adaptador PostgreSQL 18 fora do wheel introduzido no `#46` (readback no `#58`; migrações SQL versionadas e paridade `R-02` no `#59`; gravação transacional de `ledger_event` no `#66`). |
| Registros e ledger de efeito PG 18 | `src/smart_ads/contracts/effects.py`, `tools/provider_runtime/` | `AuthorizationReservationRecord`, executor/ledger introduzido em SQLite no `#47` e portado para PG 18 em conexão direta com `pg_advisory_lock_shared`/`pg_try_advisory_lock` (`D5`), `F-01` e `R-02` no `#60` e quarentena de restauração `R-04` (`tools/provider_runtime/sql/003_restoration_quarantine.sql`, `#62`). |
| Porta de provedor e transportes ao vivo (não produtivo) | `src/smart_ads/ports/provider.py`, `tools/readiness_ops/` | Transporte Pipeboard JSON-RPC/MCP (`pipeboard_transport.py`), harness Meta 7B (`meta_reference_harness.py`), CLI `cert7b_cli` (`#64`), e verificador de linhagem `cert-7b` com relógio autenticado estrito (`#69`), fora do wheel. |
| Linhagem multi-chave de registry e fronteiras P1 assinadas | `tools/governance/` | Linhagem multi-chave e fronteiras P1 assinadas adicionadas fora do wheel (`#68`). |
| Registradores protegidos do D4 e relógio assinado | `tools/governance/decomposition_runtime.py`, `tools/d4_runtime/`, `tools/readiness_ops/` | `PostgresProtectedRuntime` (`tools/d4_runtime/sql/000_roles.sql`, `001_schema.sql`, `002_decomposition_head.sql`), `A-13`/`A-16`/`F-03` (`#59`), `SignedHttpClockAdapter` e `Ed25519D4Verifier` (`#64`), e CAS do head de decomposição Etapa 5 com `tx_event_recorder` (`#67`). |
| Operação de saída, âncoras externas e observabilidade | `tools/runtime_ops/`, `tests/runtime_ops/` | Runbook `tools/runtime_ops/EXIT-AND-RESTORE-RUNBOOK.md`, drills `R-01`, `R-06`, `R-07` (`#61`), âncoras monotônicas `R-05`, `ledger_event` hash-encadeado (`tools/runtime_ops/sql/001_ledger_event.sql`, `#62`), e gravação na mesma transação / `upgrade_ledger_event_schema` / observador `40001`/`40P01` (`#66`). |
| Host de runtime (PG direto, Tigris, export, drills e servidor de relógio) | `tools/runtime_host/`, `tests/runtime_host/` | Conexões diretas PG 18 com rejeição de `-pooler` e `pg_is_in_recovery()=false` (`pg_direct.py`), object store/âncora Tigris S3 com Object Lock e verificação de destino independente (`tigris_store.py`), export incremental `LedgerExporter` e backup lógico (`ledger_exporter.py`), orquestrador `drill_runner.py`, servidor/entrypoints HTTP de relógio e MCP (`#70`). |
| Plano de serviço MCP, Hermes auth e manifestos Fly.io | `tools/mcp_runtime/`, `deploy/fly/`, `tests/mcp_runtime/` | Troca atômica do ponteiro servido (`served_pointer.py`), autenticação bearer Hermes (`hermes_auth.py`), `tools/mcp_runtime/Containerfile` multi-estágio não-root (`65532:65532`, alvos `mcp` e `clock` com `libpq5`, `ca-certificates` e `tools/d4_runtime/ci-postgres.txt`), e manifestos `deploy/fly/fly.toml` e `deploy/fly/clock.fly.toml` para `gru` (`#63`, `#71`), todos `effect_authorized: false`. |
| Recibo de admissão publicado | `docs/governance/stage4-5/params/decomposition_admission.out` | Identifica a cerimônia local publicada como `local_file_runtime_non_production`, com `effect_authorized: false`. |
| CI (unitário, DuckDB, OCI e PostgreSQL 18.6) | `.github/workflows/`, `tools/d4_runtime/ci-postgres.txt` | `pytest.yml` (4 shards), `gov1-etapa11-oci.yml` e `runtime-postgres.yml` (serviço PostgreSQL `18.6` com `psycopg==3.3.10` pinado em `tools/d4_runtime/ci-postgres.txt`, fora do wheel). |
| Imagem OCI de governança 7A | `tools/governance/gov1_oci_image.py` | Layout OCI offline e determinístico para o sandbox 7A. |

### 2.2 O que ainda não existe

- Ambiente persistente de homologação ou produção provisionado em Fly.io / Neon / Tigris (todos os ensaios em nuvem realizados até `2026-12-16` usaram recursos efêmeros e descartáveis, destruídos imediatamente após a verificação).
- Revisão formal de privacidade e conformidade LGPD antes de qualquer uso em produção (`D8`).
- Cerimônia assinada offline para ambiente alvo: par 7A+GOV1 no SHA final de release, artefatos D4 época 2+ vigentes (os versionados em `docs/governance/cell-objects/` expiraram em `2026-12-09`), `Registry` época 6+ cobrindo Gate 3/7B, seleção Gate 3 assinada e par 7B real (`effect_authorized: true`).

### 2.3 Observações de consistência

- O ADR-0001 §13.2 ainda declara `Implementation: NOT STARTED`, enquanto o repositório contém `src/` e `tools/`. Este ADR não resolve a divergência e não a usa como premissa.
- Alterações em `docs/adr/` entram no escopo do job OCI (`tools/ci/oci_scope.py`). O merge deste ADR deve esperar esse resultado.
- Conforme `D7` ratificado, os adaptadores PostgreSQL (`tools/*_runtime`, `tools/runtime_ops`, `tools/runtime_host`, `tools/readiness_ops`) vivem fora de `src/smart_ads/`, mantendo `pyproject.toml` (`dependencies = []`) e `uv.lock` inalterados. O driver `psycopg==3.3.10` é pinado externamente em `tools/d4_runtime/ci-postgres.txt` e instalado nos alvos `mcp` e `clock` do `tools/mcp_runtime/Containerfile` (`libpq5`, `ca-certificates`, sem inclusão no wheel `smart_ads`).

## 3. Decisão arquitetural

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

### 3.3 Esboço lógico de esquema

Esboço lógico ilustrativo do modelo transacional (SQL padrão, sem extensões); os esquemas SQL versionados estão implementados fora do wheel em `tools/*_runtime/sql/` e `tools/runtime_ops/sql/`.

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
2. **Reservar.** Inserir com `ON CONFLICT DO NOTHING`. Exigir uma linha inserida. O desenho também recusa o mesmo nonce com outra autorização, regra mais restritiva que a unicidade do par.
3. **Materializar credencial** (fora do banco) e executar a **segunda checagem**: o intervalo `I = [now − incerteza, now + incerteza]` do relógio atestado precisa estar dentro da validade, e `now + incerteza + 60 s` não pode ultrapassar `valid_until_utc`. Falha grava `in_doubt / pre_dispatch_freshness_failure`, descarta a credencial e mantém os contadores de transporte, socket e RPC em zero.
4. **Marcar o início.** Na sessão que mantém a trava, executar `UPDATE reservation SET dispatch_started=true WHERE authorization_digest=$1 AND single_use_nonce=$2 AND state='reserved' AND NOT dispatch_started`. Exigir uma linha e commit confirmado. Perda da sessão, ambiguidade ou mudança de autoridade interrompe a execução. Revalidar a autorização após a espera e imediatamente antes de construir o transporte.
5. **Despachar uma única vez.** Qualquer erro depois da construção do transporte grava `in_doubt / ambiguous_external_effect`, sem retry.
6. **Finalizar.** Uma transação grava o recibo de execução, o registro de consumo e a transição `reserved → consumed`, com exatamente uma linha afetada. Zero linhas significa estado inesperado: o executor falha fechado e reporta ambiguidade.
7. **Recuperação.** `recover()` converte `reserved` órfão em `in_doubt` e exige que nenhum executor ainda esteja vivo. Mecanismo ratificado (`D5`): executores seguram um advisory lock compartilhado de sessão (`pg_advisory_lock_shared` / `pg_try_advisory_lock`) durante o ciclo da reserva, e `recover()` exige o lock exclusivo. Isso obriga o caminho do ledger a usar **conexões diretas** (endpoint sem `-pooler`), proibido pooler em modo transação. A perda da sessão do lock conta como perda do worker (`ambiguous_external_effect` com `failure_code='worker_loss_recovered'`, `D6`): o executor não finaliza, e quem converte o estado é `recover()`. Tabela de leases com token de fencing permanece apenas como contingência futura caso a restrição de conexão direta venha a ser revertida em novo ADR.

### 3.6 Topologia 3 — registradores protegidos do D4

Cobre `configuration_bytes`, `installation_authority`, `authenticated_clock`, `read_head`, `observe_head_and_clock`, `read_checkpoint` e `compare_and_swap`. A extensão para a etapa 5 registra o head de decomposição em linha própria e exige CAS conjunto com o head de chaves e o floor esperados. Uma implementação limitada à admissão não pode declarar essa extensão disponível.

- **CAS.** Na mesma transação travar o head com `FOR SHARE` e o checkpoint com `FOR UPDATE`. Comparar o locator completo do head e o floor anterior (época, digest e versão). Divergência devolve `False` sem escrita. Validar a época e o digest novos contra o head. O banco incrementa a versão e o adaptador a expõe como texto opaco, ignorando `new.version`.
- **Floor monotônico.** O epoch nunca regride. Mesmo epoch com digest diferente é rejeitado. Reforçado por gatilho opcional.
- **Observação coerente.** Manter o head sob trava de leitura durante a consulta ao relógio autenticado. Validar os limites e a monotonia em UTC com precisão uniforme. Serializar o avanço do limite inferior, rejeitando recuo. Em caso de falha encerrar a operação sem produzir observação válida.
- **Pins.** O instalador confiável fornece os valores fixados fora de banda. Validar o digest da configuração a cada leitura. Uma divergência bloqueia a operação.
- **Instalação.** Ausência ou divergência das entradas de confiança deve causar erro explícito, sem fallback local.

### 3.7 Restauração não pode reabrir o anti-replay

Restaurar o banco para um instante anterior apaga reservas e consumos posteriores a esse instante. Um nonce já usado para um efeito externo voltaria a parecer livre. Isso contradiz o ADR-0001 §12.4 e é o risco mais sério deste desenho.

Regras normativas:

1. Toda restauração (PITR, `pg_restore` ou failover com perda de transações) abre uma **quarentena de restauração**. O ledger só volta a aceitar reservas depois de uma reconciliação assinada.
2. Quarentenar toda autorização cujo uso possa ter ocorrido no intervalo perdido, inclusive as emitidas antes do ponto restaurado e ainda válidas nele. A ausência em exportação periódica não comprova ausência de uso. Sem prova independente completa, manter o bloqueio. Uma nova autorização humana exige nonce novo e reconciliação assinada que referencie a reserva antiga, sem reabri-la.
3. Manter âncoras monotônicas independentes do banco para head e floor. Pins de configuração isolados não provam o último estado. Sem âncora atual e verificada, impedir a retomada.
4. Um export append-only e hash-encadeado das transições (`ledger_event`) é copiado periodicamente para fora do banco. A diferença entre export e banco restaurado dimensiona a quarentena.

## 4. Hospedagem ratificada (D1 / D3, consultada em `2026-12-15`)

Os dois fornecedores abaixo foram ratificados em `2026-12-15` para a topologia primária no Brasil (`gru` + `aws-sa-east-1`), com capacidades conferidas na documentação oficial publicada nesta data (sem registro de preços neste documento, conforme seção 8):

### 4.1 Fly.io — aplicação sem estado (`gru`, São Paulo)

| Aspecto | Verificação documental (`2026-12-15`) | Implicação operacional neste ADR | Fonte oficial |
| --- | --- | --- | --- |
| Região primária (`gru`) | `gru` (São Paulo, Brasil) é região suportada para Machines e gateway WireGuard; capacidade deve ser conferida antes do provisionamento via `fly platform regions`. | Alinha co-localização regional com `aws-sa-east-1` (`D8`). | `https://docs.fly.io/reference/regions` |
| Autostop / autostart | `auto_stop_machines` (`stop`/`suspend`) e `auto_start_machines` configuráveis via Fly Proxy e Flycast privado; `min_machines_running` controla máquinas mantidas ativas. | No caminho crítico de `60 s` antes do dispatch (`R2`), usar `min_machines_running >= 1` (ou validar cold-start empiricamente). | `https://docs.fly.io/launch/autostop-autostart` |
| Rede privada | Cada organização possui malha IPv6 privada isolada (`6PN` / WireGuard) e balanceamento interno via `.flycast` / `.internal`. | Comunicação interna entre serviços e túneis operacionais sem exposição pública. | `https://docs.fly.io/networking/private-networking` |
| Segredos | Segredos criptografados injetados em runtime fora do repositório e fora da imagem OCI. | Preserva `R10`; o código de aplicação ainda recebe credenciais somente por porta injetada. | `https://docs.fly.io/apps/secrets` |
| Tabela oficial de preços (D3) | Modelo por uso sem números registrados neste ADR. | Base externa para o modelo simbólico da seção 8. | `https://docs.fly.io/about/pricing` |

### 4.2 Neon — PostgreSQL 18 (`aws-sa-east-1`, São Paulo)

| Aspecto | Verificação documental (`2026-12-15`) | Implicação operacional neste ADR | Fonte oficial |
| --- | --- | --- | --- |
| Região primária (`aws-sa-east-1`) | AWS South America (São Paulo) suportada na criação do projeto; a região é fixa após criação (mudança exige novo projeto e `pg_dump`/`pg_restore`). | Provisionar o projeto diretamente em `aws-sa-east-1` (`D8`). | `https://neon.com/docs/introduction/regions` |
| Versão PostgreSQL 18 | Suporta PostgreSQL 18 no momento da criação do projeto; atualizações minor são automáticas e upgrade major exige novo projeto e migração. | Satisfaz `D2` (`PostgreSQL 18+`). | `https://neon.com/docs/postgresql/postgres-version-support` |
| Conexão direta vs. pooler (`-pooler`) | Endpoint padrão (sem sufixo `-pooler`) fornece sessão direta contínua até o limite `max_connections` do compute; endpoint `-pooler` usa PgBouncer em modo transação. | Obrigatório usar **conexão direta (sem `-pooler`)** para `pg_advisory_lock` de sessão (`D5`), migrações e `pg_dump`. | `https://neon.com/docs/connect/connection-pooling` |
| Janela de histórico / PITR | `Instant restore` restaura por timestamp ou LSN com branch automática de backup; janela máxima de **6 h** no Free, até **7 dias** no Launch e até **30 dias** no Scale. | Plano Free é **insuficiente** para `D4` (`PITR >= 7 dias`). Exige plano pago com janela configurada para **>= 7 dias** (e export `ledger_event` a cada `1 min`). | `https://neon.com/docs/postgres/backup-restore/history-window`, `https://neon.com/docs/postgres/backup-restore/branch-restore`, `https://neon.com/docs/introduction/plans` |
| Scale-to-zero, computes e failover | Storage desacoplado e replicado em múltiplas AZs; nos planos pagos Launch/Scale é possível desabilitar `scale-to-zero` (`always-on`), evitando reativação a frio (`R2`). | Configurar compute sem `scale-to-zero` no ledger de produção para proteger a janela de `60 s`. | `https://neon.com/docs/introduction/scale-to-zero`, `https://neon.com/docs/manage/computes`, `https://neon.com/docs/introduction/architecture-overview` |
| Conformidade e preços (D3) | Documentação de segurança/conformidade (SOC 2, ISO 27001/27701, GDPR) e tabela oficial de preços sem números no ADR. | Composição externa do modelo da seção 8 e insumo para revisão de privacidade (`D8`). | `https://neon.com/docs/security/compliance`, `https://neon.com/pricing` |

Condição obrigatória cumprida em ambiente descartável (`2026-12-16`): todos os 10 ensaios da seção 9 (`R-01`–`R-07`, `F-01`–`F-03`) e a medição empírica `Fly.io gru` ↔ `Neon aws-sa-east-1` executaram em recursos descartáveis com `effect_authorized: false`. A portabilidade da seção 7 permanece intacta para saída para qualquer outro PostgreSQL 18+.

### 4.3 Validação empírica descartável (`2026-12-16`)

Ensaio executado exclusivamente contra recursos efêmeros e descartáveis (`NON-PRODUCTION`, `effect_authorized: false`), destruídos imediatamente após a coleta:

- **Fly.io `gru` (São Paulo):** Provisionamento real de máquinas efêmeras em `gru` validado com boot entre ~2,3 s e 3,5 s (mesmo quando `gru` não aparecia na saída de `fly platform regions`). Latência empírica `Fly.io gru` → `Neon aws-sa-east-1` em 10 conexões: TCP mediana `4,81 ms` (mín `4,33 ms`, pico inicial `1160,09 ms`); TLS mediana `16,60 ms` (mín `15,52 ms`, pico inicial `1175,51 ms`).
- **Neon PostgreSQL `18.7` (`aws-sa-east-1`):** Endpoint direto sem sufixo `-pooler` validado com `pg_is_in_recovery()=false`, `pg_control_system()` e `pg_read_all_data` acessíveis ao papel proprietário gerenciado (`rolsuper=f`, `rolcreaterole=t`). Persistência verificada de `history_retention_seconds=604800` (`7 dias`, `D4`) e `suspend_timeout_seconds=-1` (`always-on`, `R2`). Latência empírica `SELECT 1` host → `Neon aws-sa-east-1` (5 amostras): mín `6,66 ms`, mediana `8,09 ms`, máx `8,36 ms`.
- **Tigris Object Storage (S3 compatível via Fly.io):** Validados `TigrisS3CellObjectStore` (`virtual` addressing, Object Lock `GOVERNANCE` de 1 dia) e `TigrisExternalAnchorStore`, além de bucket de backup com par de credenciais independente (`independent_destination()=True`) para o `R-07`.

Achados operacionais incorporados aos procedimentos:

1. **Privilégios `smart_ads_d4` em PostgreSQL 18 gerenciado (`CREATEROLE` sem `SUPERUSER`):** após aplicar `000_roles.sql`, o papel administrador gerenciado precisa de `GRANT smart_ads_d4_owner, smart_ads_d4_runtime, smart_ads_d4_admin TO CURRENT_USER;` antes de executar `001_schema.sql`, `002_decomposition_head.sql` ou `pg_restore` preservando dono em `smart_ads_d4`. Quando múltiplos papéis existem na branch Neon, `neon connection-string` exige `--role-name` explícito.
2. **Restauração por schema com `pg_restore`:** seguir o runbook executando `pg_dump` por schema sem repassar `--schema=` ao `pg_restore` (ou restaurando o arquivo custom completo gerado por `LogicalBackup` em banco destino limpo), preservando a criação dos schemas antes de funções/gatilhos.
3. **Tigris Object Lock na criação de buckets:** `fly storage create` provisiona buckets sem snapshots/Object Lock habilitados (`InvalidBucketState` em `PutObjectLockConfiguration`). Buckets com Object Lock exigem criação via S3 API `CreateBucket` com `--object-lock-enabled-for-bucket` seguida de `PutObjectLockConfiguration`.

## 5. Registro de riscos

| ID | Risco | Impacto | Mitigação proposta | Estado (`main` @ `f16c01a`) |
| --- | --- | --- | --- | --- |
| R1 | Restauração reabre nonces ou regride o head (seção 3.7) | Efeito externo repetido. Quebra do §12.4. | Quarentena, âncoras externas, export encadeado, drill R-04/R-05 | **Verificado** em CI (`#61`, `#62`, `#66`) e em Neon PG 18.7 + Tigris (`R-03`, `R-04`, `R-05`, `R-06` em `2026-12-16`) |
| R2 | Partida a frio do banco | A margem de validade de 60 s pode se esgotar antes do despacho. | Desabilitar `scale-to-zero` no plano pago Neon + rechecagem antes do transporte. | **Verificado** (`suspend_timeout_seconds=-1` persistido em Neon; `Fly.io gru` ↔ `Neon aws-sa-east-1` medido com mediana TLS `16,60 ms` em `2026-12-16`) |
| R3 | Pooler em modo transação quebra advisory locks de sessão | Recuperação insegura | Conexão direta obrigatória sem `-pooler` no ledger (`D5`). | Advisory lock + rejeição sintática de `-pooler` e `pg_is_in_recovery()` verificados em `tools/provider_runtime/` (`#60`) e `tools/runtime_host/pg_direct.py` (`#70`) |
| R4 | Failover ou reinício derruba sessões durante um dispatch | Executores ficam sem lock. Estado ambíguo. | Perda de sessão equivale a perda de worker. Só `recover()` converte. Teste F-01. | **Verificado** em PG 18.6 (`#60`) e com `pg_terminate_backend` real em Neon PG 18.7 (`F-01` em `2026-12-16`) |
| R5 | Commit ambíguo da TX2 do catálogo | Cliente sem resposta, estado incerto | Reler em conexão nova e `AmbiguousCutPending`. `reconcile`. | **Verificado** em PG 18.6 (`#46`, `#58`) e em Neon PG 18.7 + Tigris (`F-02` em `2026-12-16`) |
| R6 | Retries por conflito de serialização ou deadlock | Repetição indevida atravessando um efeito | Retry só em transações sem efeito externo. Ordem de travas fixa. | `READ COMMITTED`, ausência de retry atravessando efeito e `tx_retryable_failure_total` (`40001`/`40P01`) verificados em `#46`, `#47`, `#60` e `#66` |
| R7 | Leitura de autoridade em réplica atrasada | Head obsoleto aceito | Autoridade só no primário. Nenhuma leitura de réplica no caminho. | Verificado no desenho e em `pg_direct.py` (`pg_is_in_recovery()=false`, `#70`) |
| R8 | Residência de dados e LGPD/GDPR (o ADR-0001 já reconhece que zero payload não elimina essas obrigações) | Não conformidade | O esquema guarda só digests, nonces e estados; região Brasil (`sa-east-1`/`gru`) e retenção de `365 dias` definidas em `D8`. | Região e retenção ratificadas (`D8`); revisão formal de privacidade pendente antes de produção |
| R9 | Lock-in de fornecedor | Saída cara | Seção 7 + drill portátil `R-07` entre dois clusters PG 18 distintos. | **Verificado** em dois clusters PG 18.6 (`#61`) e entre dois projetos Neon PG 18.7 distintos via `LogicalBackup` em bucket Tigris independente (`R-07` em `2026-12-16`) |
| R10 | Segredos de conexão em repositório, logs ou imagem | Vazamento | Injeção por porta, zeragem (`ZeroizableCredentialHandle`), redação de erros e papéis mínimos. | Verificado em CI (`#45`–`#47`, `#59`–`#64`) |
| R11 | Relógio do banco usado por engano como autoridade | Decisão de frescor falsa | Proibido (princípio 5). `SignedHttpClockAdapter` + revisão estática. | Verificado em PG 18.6 e testes estáticos de ausência de `now()`/`clock_timestamp()` (`#45`, `#60`, `#62`–`#64`) |
| R12 | Mudança de dependência quebra a fronteira do wheel | Falha do `test_packaging_boundary` | Adaptadores e driver `psycopg` mantidos fora de `src/smart_ads/` (`D7`). | Verificado no CI (`test_packaging_boundary` verde) |
| R13 | Divergência entre ledger e object store | Head aponta para objeto ausente | Verificação cruzada periódica (`R-06`) e no teste de restauração. | Verificado em PG 18.6 (`R-06`, `#61`) |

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
3. **Imagem OCI portátil** para a aplicação, sem dependência do orquestrador (`tools/mcp_runtime/Containerfile`, não-root `65532:65532`).
4. **Configuração injetada** por portas, sem variáveis de ambiente lidas pelo código do ledger.
5. **Runbook de saída** (escrito em `tools/runtime_ops/EXIT-AND-RESTORE-RUNBOOK.md` e ensaiado em dois clusters PG 18.6 no `R-07`; reensaiar contra Neon descartável): dump lógico e restauração em qualquer PostgreSQL compatível, conferência por contagem e digest de cada tabela, congelamento de escrita, troca de pins e quarentena de restauração (seção 3.7) antes de reabrir.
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

Regra de leitura (`D3`): cada termo é `quantidade medida × preço unitário vigente`. As fontes oficiais vigentes consultadas em `2026-12-15` são `https://docs.fly.io/about/pricing` (Fly.io) e `https://neon.com/pricing` (Neon); nenhum valor monetário entra neste documento.

## 9. Testes de restauração e de transação

Todos executam apenas em PostgreSQL 18 descartável (`NON-PRODUCTION`, `effect_authorized: false`). Nenhum toca produção.

| ID | Cenário | Critério de aprovação | Estado (`main` @ `f16c01a` / ensaio `2026-12-16`) |
| --- | --- | --- | --- |
| R-01 | `pg_dump` e `pg_restore` para um PostgreSQL 18 novo | Contagem e digest por tabela idênticos. Invariantes da seção 3 verdadeiras. | **Verificado em PG 18.6 (CI `#61`) e Neon PG 18.7 descartável (`2026-12-16`)** (`rto_ms=26137`; `d4`, `catalog` e `provider` verificados) |
| R-02 | Esquema reconstruído só pelas migrações SQL, em banco vazio | Esquema igual ao do banco migrado incrementalmente. | **Verificado em PG 18.6 (CI `#59`, `#60`) e Neon PG 18.7 descartável (`2026-12-16`)** (`rto_ms=820`; `schema_differences=0`, `non_migration_writes=0`) |
| R-03 | PITR gerenciado para um instante `T` em ambiente isolado (Neon) | Estado igual ao observado em `T`. RPO medido e registrado (`<= 5 min`). | **Verificado em Neon PG 18.7 descartável (`2026-12-16`)** (`rpo_ms=54530` <= `300000`; `rto_ms=63271` <= `1800000`; branch PITR isolada com paridade exata pré-`T`) |
| R-04 | Restaurar em T após consumo de autorização emitida antes de T e usada depois | Bloquear o nonce e exigir reconciliação assinada, inclusive quando a exportação estiver incompleta. | **Verificado em PG 18.6 (CI `#62`) e Neon PG 18.7 descartável (`2026-12-16`)** (`rto_ms=970`; `lost_nonce_dispatch=blocked`, `reconciliation_signatures=required`, `incomplete_export_activation=blocked`) |
| R-05 | Restauração com head do catálogo anterior à âncora externa | Falha fechada. | **Verificado em PG 18.6 (CI `#62`) e Neon PG 18.7 + Tigris Object Lock (`2026-12-16`)** (`rto_ms=408`; `12` eventos arquivados no Tigris + branch PITR antiga rejeitada) |
| R-06 | Verificação cruzada ledger × object store após restauração | Todo head resolve para objetos com digests verificados. | **Verificado em PG 18.6 (CI `#61`) e Neon PG 18.7 + Tigris Object Lock (`2026-12-16`)** (`rto_ms=32866`) |
| R-07 | Ensaio de saída entre dois PostgreSQL de origens diferentes | Runbook executável sem recurso proprietário. RTO medido (`<= 30 min`). | **Verificado em dois clusters PG 18.6 (CI `#61`) e entre dois clusters Neon PG 18.7 distintos via `LogicalBackup` em Tigris independente (`2026-12-16`)** (`rto_ms=25135`, `88205` bytes, `source_system_id != target_system_id`) |
| F-01 | Queda de sessão ou failover durante dispatch | Estado final `in_doubt`. Um único dispatch. Nenhum retry. | **Verificado em PG 18.6 (CI `#60`) e com `pg_terminate_backend` real no Neon PG 18.7 (`2026-12-16`)** (`rto_ms=1735`; `session=interrupted`, `reservation=in_doubt`, `dispatch_count=1`, `retry=blocked`) |
| F-02 | Commit ambíguo da TX2 do catálogo | Releitura resolve para `committed` ou `AmbiguousCutPending`. Sem estado parcial. | **Verificado em PG 18.6 (CI `#46`, `#58`) e em Neon PG 18.7 + Tigris (`2026-12-16`)** (`rto_ms=23610`; `commit_ack=interrupted`, `publication=ambiguous_pending`, `partial_writes=0`) |
| F-03 | Corrupção intencional de linha do ledger | Falha fechada na leitura. | **Verificado em PG 18.6 (CI `#59`) e em Neon PG 18.7 descartável (`2026-12-16`)** (`rto_ms=1218`; `changed_objects=1`, `readback=rejected`) |

Parâmetros ratificados (`D4`): `PITR >= 7 dias`, `RPO <= 5 min` (com export externo de `ledger_event` a cada `1 min`), `RTO <= 30 min` e drill mensal. Restrição mantida: para reservas e consumos, um commit confirmado perdido na restauração nunca pode ser tratado como inexistente (seção 3.7).

## 10. Matriz de aceitação

Evidência em CI/local e em nuvem descartável refere-se exclusivamente a ambiente descartável (`NON-PRODUCTION`, `effect_authorized: false`).

| ID | Requisito | Referência | Evidência exigida | Estado (`main` @ `f16c01a` / `2026-12-16`) |
| --- | --- | --- | --- | --- |
| A-01 | Exatamente um corte vence a corrida pelo mesmo head. O epoch sobe 1. | ADR-0001 §6.3 | Teste concorrente multiprocesso | **Verificado** (`tests/catalog_runtime/test_concurrent_processes.py`, PG 18.6, `#46`) |
| A-02 | Genesis usado uma única vez, entre processos e reinícios | `curation_pipeline.py` | Teste multiprocesso com reinício | **Verificado** (`tests/catalog_runtime/test_concurrent_processes.py`, PG 18.6, `#46`) |
| A-03 | Crash em cada ponto de falha não deixa estado parcial. Retry diferente é rejeitado. Retry idêntico completa. | Seção 3.4 | Teste com falha injetada | **Verificado** (`tests/catalog_runtime/test_crash_and_reconcile.py` e `tests/provider_runtime/test_postgres_provider_runtime.py`, PG 18.6, `#46`, `#60`) |
| A-04 | Recibo byte a byte igual ao do serviço em memória e verificável | `curation_pipeline.py` | Teste de paridade | **Verificado** (`tests/catalog_runtime/test_genesis_and_compat.py`, PG 18.6, `#46`) |
| A-05 | Par `(autorização, nonce)` nunca reutilizado depois de `consumed` ou `in_doubt` | ADR-0001 §12.4 | Teste multiprocesso | **Verificado** (`tests/provider_runtime/test_crash_retry_and_races.py`, PG 18.6, `#47`, `#60`) |
| A-06 | Falha na primeira checagem: contadores zero e nenhuma reserva. Falha na segunda: `in_doubt`, transporte, socket e RPC zero. | ADR-0001 §5.3 | Teste de contadores | **Verificado** (`ExternalIOCounters` completos e ausência de linha em `tests/provider_runtime/test_live_lifecycle.py` [SQLite, `#47`]; logs `credential`/`build`/`dispatch == 0` na 1ª e `in_doubt` + `(0, 0, 0)` na 2ª em `tests/provider_runtime/test_postgres_provider_runtime.py` [PG 18.6, `#60`]) |
| A-07 | Limites de tempo ±1 µs e incerteza de 1001 ms rejeitados | ADR-0001 §5.3 | Teste de fronteira | **Verificado** (`tests/provider_runtime/test_revalidation_equations.py` [`#47`] e `tests/readiness_ops/test_authenticated_clock.py` [`#64`]) |
| A-08 | Kill após dispatch termina em `in_doubt` com dispatch igual a 1 | ADR-0001 §12.4 | Teste com falha injetada | **Verificado** (`tests/provider_runtime/test_crash_retry_and_races.py` [`#47`, `#60`] e `tests/provider_runtime/test_postgres_provider_runtime.py` [`#60`], PG 18.6) |
| A-09 | Credencial sempre zerada e ausente de mensagens de erro | R10 | Teste de redação | **Verificado** (`tests/provider_runtime/` [`#47`, `#60`] e `tests/readiness_ops/test_pipeboard_and_meta_harness.py` [`#64`]) |
| A-10 | CAS do registrador: versão correta com head obsoleto devolve `False` e não grava | `ProtectedRuntime` | Suíte de conformidade contra o runtime local e o novo | **Verificado** (`tests/d4_runtime/test_d4_runtime_conformance.py`, PG 18.6, `#45`) |
| A-11 | Floor monotônico. Mesmo epoch com outro digest rejeitado. Sobrevive a reinício. | `ProtectedRuntime` | Suíte de conformidade | **Verificado** (`tests/d4_runtime/test_d4_runtime_conformance.py`, PG 18.6, `#45`) |
| A-12 | Recuo, expiração e incerteza excessiva do relógio rejeitados | `ProtectedRuntime` | Suíte de conformidade | **Verificado** (`tests/d4_runtime/test_d4_runtime_conformance.py` [`#45`] e `tests/readiness_ops/test_postgres_verified_d4_admin.py` [`#64`], PG 18.6) |
| A-13 | CAS de N processos devolve `True` exatamente uma vez | `ProtectedRuntime` | Teste multiprocesso | **Verificado** (`tests/d4_runtime/test_d4_runtime_postgres_integration.py` com helper `tests/d4_runtime/_workers.py`, PG 18.6, `#59`) |
| A-14 | Pins divergentes ou portas ausentes interrompem a instalação sem fallback local. | Seção 3.6 | Teste de instalação | **Verificado** (`tests/d4_runtime/test_d4_runtime_adapter.py` [`#45`] e `tests/readiness_ops/test_verified_d4_admin_unit.py` [`#64`]) |
| A-15 | `AdmissionVerifier` roda de ponta a ponta com as fixtures B2 existentes | `decomposition_runtime.py` | Teste de integração | **Verificado** (`tests/d4_runtime/test_d4_runtime_conformance.py`, PG 18.6, `#45`) |
| A-16 | Ledger adulterado falha fechado | Seção 3.1 | Teste de adulteração | **Verificado** (`tests/catalog_runtime/test_tamper_and_store_integrity.py` [`#46`], `tests/d4_runtime/test_d4_runtime_postgres_integration.py` [`#59`] e `tests/provider_runtime/test_postgres_provider_runtime.py` [`#60`], PG 18.6) |
| A-17 | Restauração: R-01 a R-07 aprovados | Seção 9 | Relatório com saída bruta | **Verificado** (`R-01`–`R-07` executados e aprovados via `tools/runtime_host/drill_runner.py` em Neon PG 18.7 + Tigris descartáveis em `2026-12-16`; suíte PG 18.6 em CI `#61`, `#62`) |
| A-18 | Falhas F-01 a F-03 aprovadas | Seção 9 | Relatório com saída bruta | **Verificado** (`F-01`–`F-03` executados e aprovados via `tools/runtime_host/drill_runner.py` em Neon PG 18.7 + Tigris descartáveis em `2026-12-16`; suíte PG 18.6 em CI `#46`, `#58`, `#59`, `#60`) |
| A-19 | Observabilidade da seção 6 emitida sem dado sensível | Seção 6 | Revisão e teste de redação | **Verificado** (16 sinais/alertas da §6 verificados em `tests/runtime_ops/test_external_anchor_ledger_events_and_obs_unit.py` e 2 contadores vivos do DB em `tests/runtime_ops/test_pg18_quarantine_anchors_and_obs.py`, PG 18.6, `#62`) |
| A-20 | Fornecedores confirmados com URL e data de consulta, sem preço neste ADR | Seções 4 e 8 | Registro documental | **Verificado** (fontes oficiais registradas em `2026-12-15` e validação empírica em Fly.io `gru`, Neon PG 18.7 `aws-sa-east-1` e Tigris descartáveis concluída em `2026-12-16`) |
| A-21 | Adaptador fora do wheel. `test_packaging_boundary` e teste de completude do tooling inalterados e verdes. | R12 | Execução da suíte completa | **Verificado em CI** (`test_packaging_boundary` + `test_ratified_tooling_completeness` verdes) |
| A-22 | `effect_authorized: false` e docstrings "non-production" preservados nos adaptadores locais | README | Revisão | **Verificado em CI** (adaptadores locais em `tests/governance/test_decomposition_d4_and_local_runtime.py` e `tests/governance/test_decomposition_runtime.py`; higiene `NON-PRODUCTION` / `effect_authorized: false` nos novos pacotes em `tests/*_runtime`, `tests/runtime_ops`, `tests/mcp_runtime`, `tests/readiness_ops`) |

Nenhuma linha desta matriz autoriza efeito, implantação ou uso em produção. Concluí-la não torna o runtime pronto para produção sem cerimônia assinada offline, revisão formal de privacidade e autorização humana posterior.

## 11. Decisões ratificadas (`D1`–`D8`) e escolhas de contrato `7B`

Todas as decisões abaixo foram ratificadas em `2026-12-15`:

| ID | Pergunta | Decisão ratificada (`2026-12-15`) | Estado |
| --- | --- | --- | --- |
| D1 | Hospedagem de aplicação e PostgreSQL | **Fly.io** (aplicação OCI sem estado em `gru`) + **Neon** (PostgreSQL 18 em `aws-sa-east-1`, plano pago com always-on e PITR >= 7 dias), validada empiricamente na seção 9 em ambiente descartável da oferta real (`2026-12-16`). | **Ratificado e validado em nuvem descartável** |
| D2 | Piso de versão major do PostgreSQL | **PostgreSQL 18+** como piso major único (CI fixado em PostgreSQL `18.6`). | **Ratificado** |
| D3 | Fonte e data de consulta de qualquer número de custo | Modelo simbólico mantido sem preços no ADR; fontes oficiais registradas em `2026-12-15` (`https://docs.fly.io/about/pricing`, `https://neon.com/pricing`). | **Ratificado** |
| D4 | RPO e RTO alvo, janela de PITR e frequência de drills | **PITR >= 7 dias**, **RPO <= 5 min** (export de `ledger_event` a cada **1 min**), **RTO <= 30 min** e **drill mensal de restauração**. | **Ratificado** |
| D5 | Advisory lock em conexão direta ou tabela de leases com fencing | **`pg_advisory_lock` de sessão em conexão direta** (endpoint sem `-pooler`; pooler em modo transação proibido no caminho do ledger). | **Ratificado** |
| D6 | Razão de `in_doubt` para perda de worker antes de `dispatch_started` | **`ambiguous_external_effect`** (`failure_code='worker_loss_recovered'`), preservando o enum fechado do ADR-0001. | **Ratificado** |
| D7 | Empacotamento do driver PostgreSQL vs. fronteira do wheel | **Driver `psycopg` fora do wheel `smart_ads`**: `pyproject.toml` (`dependencies = []`) e `uv.lock` permanecem intocados; `psycopg==3.3.10` é pinado hoje em `tools/d4_runtime/ci-postgres.txt` para o CI (`runtime-postgres.yml`) e, prospectivamente, em qualquer imagem OCI que acesse PostgreSQL. | **Ratificado** |
| D8 | Região, retenção de logs e conformidade LGPD/GDPR | **Região primária Brasil (`sa-east-1` / `gru`)** e **retenção de auditoria/logs de 365 dias** sob **LGPD** (ledger grava apenas digests, nonces e referências opacas, zero payload/credencial/PII; revisão formal de privacidade obrigatória antes de produção). | **Ratificado** |

### 11.1 Escolhas ratificadas do contrato 7B (`src/smart_ads/reconciliation/bundle_7b.py`)

Foram ratificadas em `2026-12-15` todas as **6 decisões em aberto** explicitadas em `src/smart_ads/reconciliation/bundle_7b.py` (mantendo `src/smart_ads/` e o ADR-0001 inalterados):
1. Ordenação fixa de `REQUIRED_7B_METRICS`: `("metric:impressions_v1", "metric:clicks_v1", "metric:spend_v1")` (atalho `[impressions, clicks, spend]`).
2. Schema e gramática fechados de `native_request_projection/v1`: nomes dos membros e endpoint restrito a `\A(?:/(?:v[0-9]+(?:\.[0-9]+)*|[a-z][a-z_-]*))+\Z` (sem autoridade, query ou IDs numéricos).
3. `native_request_digest`: SHA-256 JCS sobre `to_dict()` completo, incluindo `integrity` quando presente.
4. `collection_result/v1` parcial levanta `collection_result_incomplete` em vez de devolver valor de falha.
5. `X(f)` para `fact_projection_digest` é o fato normalizado completo.
6. Revalidação em memória por referência (`from_dict(to_dict())`) mantida em vez de re-parse via bytes canônicos (`from_dict(loads(canonicalize_jcs(to_dict())))`) para preservar os códigos de erro determinísticos em casos de adulteração.

Limites de confiança externa reconhecidos no escopo de `bundle_7b.py` (não verificados por ausência de evidência resolvida nessa entrada):
- `wheel_digest`, `reference_workload_binary_digest`, `reference_code_digest` e `reference_run_digest` têm verificação restrita à gramática;
- em `verify_certification_7b_record`, além dos 5 campos comparados com `ResolvedGate3SelectionState`, os 6 campos declarados no fingerprint (`selected_meta_api_version`, `reference_client_identity_digest`, `official_source_locators_digest`, `parser_code_digest`, `adapter_code_digest`, `mapping_rules_digest`) e `certification_fingerprint_digest` são aceitos conforme a seleção Gate 3 assinada (sem fórmula no ADR para esse digest);
- conteúdos internos de `effect_proof/v1` não são modelados além dos dois locators, de sua distinção e dos locators de resultado.

## 12. Fora de escopo

Este ADR registra arquitetura de infraestrutura e ratifica as decisões `D1`–`D8` e `7B`. Ele não implementa adaptador, não adiciona dependência em `pyproject.toml`/`uv.lock`, não altera o ADR-0001, não toca `src/`, `docs/governance/`, `tooling/` nem `.github/`. Também não cria infraestrutura, contas, credenciais ou backups, não chama provedores e não concede nenhum gate do ADR-0001 (`effect_authorized: false`).

## 13. Status

```text
ADR status:                    RATIFICADO (D1-D8 e 7B em 2026-12-15; validação nuvem descartável em 2026-12-16; sem autorização de produção)
Hospedagem (Fly.io, Neon):     RATIFICADA E VALIDADA EM AMBIENTE DESCARTÁVEL (gru + aws-sa-east-1 + Tigris; R-03 aprovado em Neon PG 18.7)
Adaptadores PG 18 + readiness: IMPLEMENTADOS FORA DO WHEEL (PRs #45-#71 em main @ f16c01a; NON-PRODUCTION)
Testes da seção 9 e 10:        VERIFICADOS EM PG 18.6 (CI) E EM NEON PG 18.7 + TIGRIS DESCARTÁVEIS (R-01..R-07, F-01..F-03 aprovados)
Operações ao vivo:             NÃO AUTORIZADAS / NÃO EXECUTADAS (effect_authorized: false)
Prontidão para produção:       NÃO DECLARADA
```
