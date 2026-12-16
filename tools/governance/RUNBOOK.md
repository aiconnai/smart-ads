# Runbook — Toolkit de Governança Gate 2 (Smart Ads)

Guia operacional para um humano usar o toolkit em `tools/governance/` a fim de
gerar, assinar, verificar e armazenar os artefatos de governança do Gate 2
descritos na ADR-0001 (`docs/adr/ADR-0001-smart-ads-read-gateway.md`, seções
12.1-12.3 e a tabela de perfis P1 em torno da linha 3537).

**Nenhum comando deste toolkit gera chaves de produção nem chama rede por
conta própria** (exceto `check_branch_protection_via_gh`, que roda `gh api`
sob comando explícito do humano). O toolkit e o worker isolado priorizam
`libcrypto` do OpenSSL 3 via `ctypes` para as operações Ed25519 que ela
suporta. O executável `openssl` no `PATH` é usado quando o caminho nativo
está indisponível ou o formato da chave exige a CLI. Uma assinatura que o
verificador nativo identifica como inválida continua sendo rejeitada.

## 0. Pré-requisitos e o que ainda bloqueia

> **Estado em 2026-09-06.** Os itens abaixo descrevem o bloqueio que existia
> em 2026-09-03 e são mantidos como registro. Desde 2026-09-04: `main` está
> protegida (PR obrigatório, check `pytest` obrigatório, `enforce_admins`),
> o repositório é público, e o Gate 2 foi concedido — `gate2_approval_receipt/v1`
> em `cell-object:sha256:025558333632e8b7233151d7505ebff188e04cc2d46eced03b922bdc4e1514e0`,
> vinculado ao merge protegido `a3f19ef668748c64c5c679710c231426c5e05f6a`.
> As seções 1–7 estão concluídas; o caminho continua nas seções 8–10.

- `main` do repositório **não está protegida** (plano GitHub Free no momento
  desta implementação). A decisão de proteger `main` foi **adiada** por
  decisão humana — não é uma tarefa deste toolkit.
- Enquanto `main` não estiver protegida, `protected_merge_evidence/v1` **não
  pode ser produzido honestamente**. O builder
  (`artifacts.build_protected_merge_evidence`) recusa a construção a menos
  que o chamador prove explicitamente `branch_protection_verified=True`
  (nunca há valor default). A CLI consulta o GitHub para o repositório e a
  branch declarados nos parâmetros. O modo offline produz um diagnóstico
  local sem assinatura.
- Sem esse artefato, `gate2_approval_receipt/v1` pode ser **construído e
  assinado** (para fins de preparação/dry-run), mas não é uma autorização
  válida de efeito enquanto seu `protected_merge_evidence_locator` apontar
  para uma evidência que não existe/não foi assinada por evidência real de
  merge protegido.

## 1. Gerar chave do trust anchor e chave do operador (OFFLINE)

Rodar em uma máquina offline ou isolada, nunca dentro do repositório:

```bash
openssl genpkey -algorithm ed25519 -out trust-anchor.pem
openssl genpkey -algorithm ed25519 -out operator-ronaldo.pem
chmod 600 trust-anchor.pem operator-ronaldo.pem
```

Extrair a chave pública raw (base64) e o `key_id` de cada uma:

```bash
python3 -m tools.governance.cli key-id --pubkey-pem trust-anchor.pem
python3 -m tools.governance.cli key-id --pubkey-pem operator-ronaldo.pem
```

Guarde as chaves **privadas** fora do repositório (cofre de segredos, HSM, ou
disco criptografado offline). Apenas as chaves públicas (base64/hex) e os
`key_id` derivados entram nos artefatos versionados.

## 2. Build + pin do `cell_trust_anchor_config/v1`

```bash
python3 -m tools.governance.cli build-trust-anchor \
  --params trust_anchor_params.json \
  --out cell_trust_anchor_config.json
```

Este artefato **não é assinado via P1** — é ancorado fora de banda (ADR
seção 12.1: "A registry never self-authenticates with one of its own keys").
O comando também imprime `trust_anchor_pin` (`sha256:<hex>` do JCS do
artefato). Esse pin deve ser transportado para a configuração protegida fora
do repositório (ex.: variável de ambiente de produção, secret manager) — ele
é o que impede rollback do próprio trust anchor.

## 3. Build + assinar (anchor) + verificar + store-put do `key_authorization_registry/v1`

Inclua uma entrada para o operador (ex.: Ronaldo) autorizada para
`(gate2_approval_receipt/v1, gate2_approve)`:

```bash
python3 -m tools.governance.cli build-registry \
  --params registry_params.json --out registry_unsigned.json

python3 -m tools.governance.cli sign \
  --schema key_authorization_registry/v1 \
  --key trust-anchor.pem \
  --in registry_unsigned.json --out registry_signed.json

python3 -m tools.governance.cli verify \
  --schema key_authorization_registry/v1 \
  --pubkey-raw-base64 <trust-anchor raw pubkey base64> \
  --in registry_signed.json

python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects \
  --in registry_signed.json
```

Guarde o locator impresso por `store-put` — ele é `key_registry_snapshot_locator`
para os próximos artefatos.

## 4. Build + assinar (anchor) + verificar + store-put do `gate2_authority_policy/v1`

`designated_principals` usa o formato assumido `["principal:ronaldo"]` (ver
seção "Premissas"). `ci_review_policy_digest` é o `sha256:<hex>` do JSON de
branch protection/rulesets aplicado — **só existirá depois que `main` for
protegida**.

```bash
python3 -m tools.governance.cli build-policy \
  --params policy_params.json --out policy_unsigned.json

python3 -m tools.governance.cli sign \
  --schema gate2_authority_policy/v1 \
  --key trust-anchor.pem \
  --in policy_unsigned.json --out policy_signed.json

python3 -m tools.governance.cli verify \
  --schema gate2_authority_policy/v1 \
  --pubkey-raw-base64 <trust-anchor raw pubkey base64> \
  --in policy_signed.json

python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects \
  --in policy_signed.json
```

## 5. BLOQUEADO até proteção — `protected_merge_evidence/v1`

`build-merge-evidence` faz, **por padrão**, a checagem AO VIVO via
`gh api repos/<repo>/branches/<ref>` (função
`artifacts.check_branch_protection_via_gh`). Isso exige `--repository` e
`--ref`:

```bash
python3 -m tools.governance.cli build-merge-evidence \
  --params merge_params.json \
  --repository aiconnai/smart-ads --ref main \
  --out protected_merge_evidence_unsigned.json \
  > branch_protection_observation.json
```

Arquive o relatório JSON ao lado do artefato. O relatório registra a origem da
observação, o alvo consultado e o SHA-256 do arquivo de saída. A configuração
atual da branch deve ser acompanhada pela evidência de proteção na data do merge.

Omitir `--repository`/`--ref` (sem fornecer `--protection-json`) é erro de
uso (`exit 2`) — a CLI nunca cai silenciosamente em um caminho offline.

Use `--protection-json <arquivo>` para gerar um diagnóstico offline quando a API
do GitHub estiver indisponível. Esse modo exige também
`--offline-protection-ack I_UNDERSTAND_THIS_IS_NOT_LIVE_EVIDENCE` (o literal
exato) e emite um aviso em stderr — para que o caminho offline nunca seja
usado casualmente no lugar de evidência real:

```bash
python3 -m tools.governance.cli build-merge-evidence \
  --params merge_params.json \
  --protection-json protection.json \
  --offline-protection-ack I_UNDERSTAND_THIS_IS_NOT_LIVE_EVIDENCE \
  --out branch_protection_diagnostic.json
```

A consulta ao vivo exige que repositório e branch coincidam com os parâmetros
do artefato e registra o alvo e a origem no relatório JSON da CLI.
`protected_merge_evidence/v1` conserva o formato v1. Sua emissão pressupõe
proteção vigente no alvo e evidência de que o merge real ocorreu sob essa
proteção. A consulta ao GitHub informa a configuração atual da branch.

O arquivo offline identifica o resultado como `branch_protection_diagnostic`
com `signable: false`. Use-o para preparar a operação em ambiente local. A CLI
recusa sua assinatura como evidência de Gate 2.

## 6. Build + assinar (operador) + verificar + store-put do `gate2_approval_receipt/v1`

Sobre a identidade candidata atual (**válida apenas se o merge protegido do
passo 5 for exatamente este SHA** — se `main` precisar ser re-mergeada sob
proteção, a identidade muda e este passo deve ser refeito):

- `approved_adr_git_identity.commit_sha` = `merge 46e468d983989e85103b1ba967ce6c3bb943626d`
- `approved_adr_git_identity.git_blob_oid` = `a4a8c06b44e929b3562336dff86b61a55e10f79f`
- `approved_adr_git_identity.file_content_sha256` = `sha256:239b53e0af44c176b78c363dc271c9fd882910bd4ab2ffb6844cb8fb2458640e`
- `approved_adr_git_identity.path` = `docs/adr/ADR-0001-smart-ads-read-gateway.md`
- `legacy_source_identity` = `{"repository": "mbras-tech/mbras-campaigns", "commit_sha": "d26c73d8508c7c3d43161fe36a80c44a46bf0f2d"}` (fixo, validado pelo builder)

```bash
python3 -m tools.governance.cli build-receipt \
  --params receipt_params.json --out receipt_unsigned.json

python3 -m tools.governance.cli sign \
  --schema gate2_approval_receipt/v1 \
  --key operator-ronaldo.pem \
  --in receipt_unsigned.json --out receipt_signed.json

python3 -m tools.governance.cli verify \
  --schema gate2_approval_receipt/v1 \
  --pubkey-raw-base64 <operator raw pubkey base64> \
  --in receipt_signed.json

python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects \
  --in receipt_signed.json
```

## 7. Verificação independente + PR

1. Peça a uma segunda pessoa (ou re-execute você mesmo em máquina separada)
   `verify` em cada artefato assinado, usando a chave pública correta.
2. Abra um PR contendo apenas os `cell-object`s novos sob
   `docs/governance/cell-objects/` e os JSON de parâmetros usados (sem
   chaves privadas).
3. Merge e ativação do Gate 2 exigem autorização humana literal — nenhum
   comando deste toolkit avança o run automaticamente após `store-put`.

---

# Pós-Gate 2 — etapas 1 e 2 do `docs/governance/PATH-TO-GATE3.md`

As seções 8–10 cobrem `migration_run_context/v1` (ADR L2891-2893, perfil P1
`SMART-ADS:RUN-CONTEXT:V1\n`, signer "run initializer") e
`delivery_mode_decision_receipt/v1` (ADR L2895-2900, perfil P1
`SMART-ADS:DELIVERY-MODE:V1\n`, signer "delivery decision owner"). Ambos são
`H` na tabela de perfis: validade histórica de emissão, revalidada com `E`
antes de qualquer efeito. Nenhum deles chama rede. **Não** avançam para Gate 3,
chamadas ao vivo nem implementação do gateway.

## 8. Registry época 2 — habilitar as ações do run

A registry época 1 (`cell-object:sha256:4b0da88a…`) autoriza apenas
`registry_issue`, `policy_issue`, `merge_evidence_issue` (trust anchor) e
`gate2_approve` (operador). Os dois artefatos novos exigem ações próprias, e a
ADR (L2768-2778) manda que cada artefato assinado referencie exatamente uma
snapshot imutável cuja entrada permita o par `(schema, action)`. Logo a
primeira etapa é uma **nova** registry, aditiva, com `epoch: 2`:

| Entrada | Ação nova | Schema |
|---|---|---|
| `principal:smart-ads-trust-anchor` (chave do trust anchor) | `run_context_initialize` | `smart_ads/migration_run_context/v1` |
| `principal:ronaldo` (chave do operador) | `delivery_mode_decide` | `smart_ads/delivery_mode_decision_receipt/v1` |

Regras: mesmas chaves e mesmos `key_id` da época 1 (não gerar chave nova);
`epoch` estritamente maior; a época 1 permanece no store como proveniência
histórica dos artefatos do Gate 2 e **não** é apagada nem reescrita.

```bash
python3 -m tools.governance.cli build-registry \
  --params params_registry_epoch2.json --out registry_epoch2_unsigned.json
python3 -m tools.governance.cli sign \
  --schema key_authorization_registry/v1 \
  --key trust-anchor.pem \
  --in registry_epoch2_unsigned.json --out registry_epoch2_signed.json
python3 -m tools.governance.cli verify \
  --schema key_authorization_registry/v1 \
  --pubkey-raw-base64 <trust-anchor raw pubkey base64> \
  --in registry_epoch2_signed.json
python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects --in registry_epoch2_signed.json
```

Guarde o locator impresso: ele é o `key_registry_snapshot_locator` das seções
9 e 10.

Estado: **executado em 2026-09-06**; snapshot época 2 =
`cell-object:sha256:0a65b123f05234f563f4fa65f5fdb2354e58286fd98dabda727dccb754a87fdf`.

## 9. `migration_run_context/v1` — build + assinar (run initializer) + verificar + store-put

### 9.1 Identidade do run (convenção vigente — não criar uma segunda)

| Campo | Valor | Derivação |
|---|---|---|
| `tenant_ref` | `tenant:mbras` | prefixo `tenant:` + o campo `tenant` das entradas da registry (`"mbras"`), mesmo padrão de `principal:<slug>` |
| `cell_ref` | `cell:smart-ads-migration` | prefixo `cell:` + nome da célula de migração deste ADR; único cell definido |
| `run_id` | `run:gate2:<content_digest hex do gate2_approval_receipt/v1>:<seq>` | "unique run derived from Gate 2" (tabela de perfis L3547): o run é nomeado pelo digest do receipt que o originou, mais um sequencial começando em `1` |
| `created_at_utc` | instante da construção efetiva, UTC, `YYYY-MM-DDTHH:MM:SSZ` | nunca pré-datado nem copiado de outro artefato |

Valores em vigor (run 1):

- `run_id` = `run:gate2:025558333632e8b7233151d7505ebff188e04cc2d46eced03b922bdc4e1514e0:1`
- `gate2_receipt_locator` = locator do receipt em `cell-object:sha256:025558333632…`
- `approved_adr_git_identity` = **byte-idêntica** à do receipt (commit `a3f19ef6…`, blob `a4a8c06b…`, sha256 `239b53e0…`); o builder valida a forma, mas a igualdade com o receipt é responsabilidade de quem monta os params
- `legacy_source_identity` = fixa (`mbras-tech/mbras-campaigns@d26c73d8…`), validada pelo builder
- `signer_key_id` = `key_id` do trust anchor (`key:ed25519:2d20788f…`), papel "run initializer", com `run_context_initialize` na registry época 2
- `key_registry_snapshot_locator` = snapshot época 2 (seção 8)

Um segundo run sob o **mesmo** receipt (p.ex. após um rollback que exija
novo run context) usa `:2`, nunca reutiliza `:1`. Um novo Gate 2 gera um novo
digest e reinicia a sequência em `:1`.

### 9.2 Comandos

```bash
python3 -m tools.governance.cli build-run-context \
  --params params_run_context.json --out run_context_unsigned.json
python3 -m tools.governance.cli sign \
  --schema migration_run_context/v1 \
  --key trust-anchor.pem \
  --in run_context_unsigned.json --out run_context_signed.json
python3 -m tools.governance.cli verify \
  --schema migration_run_context/v1 \
  --pubkey-raw-base64 <trust-anchor raw pubkey base64> \
  --in run_context_signed.json
python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects --in run_context_signed.json
```

`params_run_context.json` contém exatamente: `gate2_receipt_locator`,
`approved_adr_git_identity`, `legacy_source_identity`, `tenant_ref`,
`cell_ref`, `run_id`, `created_at_utc`, `key_registry_snapshot_locator`,
`signer_key_id`. Chaves privadas nunca entram em params nem no repositório.

Estado: **executado em 2026-09-06T15:23:44Z**; run context =
`cell-object:sha256:e00667aeac303c63695180ebfba8539b99f80734ae001b0313d45129ca5f3a38`.

## 10. `delivery_mode_decision_receipt/v1` — build + assinar (operador) + verificar + store-put

Contém o locator exato do receipt do Gate 2, a identidade do ADR byte-idêntica,
o locator do run context da seção 9 e `delivery_mode: manual`. O builder **não
aceita** `delivery_mode` como parâmetro: o schema v1 admite apenas `manual` e
não possui campo de evidência autônoma (ADR L2898-2899). Autoriza a identidade
do ADR mergeada sob proteção, não a baseline legada.

Signer: o humano designado (`principal:ronaldo`, chave do operador,
`key:ed25519:55e6ef88…`) com `delivery_mode_decide` na registry época 2.
`decided_at_utc` é o instante da construção efetiva.

```bash
python3 -m tools.governance.cli build-delivery-mode \
  --params params_delivery_mode.json --out delivery_mode_unsigned.json
python3 -m tools.governance.cli sign \
  --schema delivery_mode_decision_receipt/v1 \
  --key operator-ronaldo.pem \
  --in delivery_mode_unsigned.json --out delivery_mode_signed.json
python3 -m tools.governance.cli verify \
  --schema delivery_mode_decision_receipt/v1 \
  --pubkey-raw-base64 <operator raw pubkey base64> \
  --in delivery_mode_signed.json
python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects --in delivery_mode_signed.json
```

`params_delivery_mode.json` contém exatamente: `gate2_receipt_locator`,
`approved_adr_git_identity`, `run_context_locator`, `decided_by_principal_ref`,
`decided_at_utc`, `key_registry_snapshot_locator`, `signer_key_id`.

Estado: **executado em 2026-09-06T15:25:28Z**; delivery mode =
`cell-object:sha256:986200b4663893111c46522563650c7772cd2a09e394436d0ff8e271b41cd102`.

Publicação: um único PR com os três cell-objects novos (registry época 2, run
context, delivery mode) e os JSON de params (sem chaves privadas), seguindo a
seção 7 — aberto como PR #11 (`governance/run-context-delivery-mode-artifacts`). Merge exige autorização humana literal. Após o merge, o próximo passo
é a etapa 3 do `PATH-TO-GATE3.md` (`legacy_step2_implementation_evidence/v1`),
coberta na seção 11.

## 11. `legacy_step2_implementation_evidence/v1` — etapa 3 do `PATH-TO-GATE3.md`

Contrato (ADR L2412-2426, L3159-3161, perfil P1 L3549, domínio
`SMART-ADS:LEGACY-STEP2-EVIDENCE:V1\n`, signer "legacy-evidence verifier",
`H / Git resolution`): evidência histórica **não autorizante**. Resolve as
identidades Git exatas e a proveniência de merge protegido de
`DOCUMENTATION/IBVI_ADS_STEP2_READINESS_EVIDENCE.md` e
`DOCUMENTATION/IBVI_ADS_STEP2_AUTHORIZATION.md` em
`mbras-tech/mbras-campaigns@d26c73d8…`, exige o estado
`STEP2_IMPLEMENTATION_AUTHORIZED_RUNTIME_BLOCKED` e vincula o merge W1-GATE
`25cc756c5f46db9ee67f17844196c4301c977ad6`. Não carrega run context, receipt
do Gate 2, expiração, nonce, reserva, credencial, chamada a provedor,
deployment nem execução; não pode ocupar slot de autorização ou de effect
proof. O builder exige tipos exatos em todos os campos dos facts (hex de 40 com
`fullmatch`, `introducing_pull_request` inteiro positivo ou `null`,
`present_in_w1_gate_tree` booleano) — objetos, listas ou strings nessas
posições são recusados antes de existir envelope — e, como defesa adicional,
percorre o envelope pronto e recusa qualquer chave `run`, `run_*` ou
`*gate2*` (comparação sem distinção de caixa e com `-` normalizado para `_`;
sufixos como `my_run_id` e palavras como `runtime` não são alvo) (exceto o
campo declarativo `authority.same_run`).

### 11.1 O que a resolução Git prova (fatos verificados em 2026-09-07)

| Documento | Blob em `d26c73d` | sha256 | Introduzido por | Último toque | Presente na árvore do W1-GATE? |
|---|---|---|---|---|---|
| `IBVI_ADS_STEP2_READINESS_EVIDENCE.md` | `fdf11262…` | `07ec7acb…` | `25cc756c` (squash do PR #18, `operator/w1-gate-step2-readiness-v1` → `main`) | `8ad119fc` | sim, com blob **diferente** (`08049728…`) |
| `IBVI_ADS_STEP2_AUTHORIZATION.md` | `ea1cce5d…` | `f4cb8999…` | `8ad119fc` (squash do PR #19, `governance/step2-activation-v1` → `main`) | `8ad119fc` | **não** |

O estado exigido aparece no readiness; o registro de autorização traz
`**Decision:** Authorized`. O artefato registra os dois fatos como estão: o
merge W1-GATE é vinculado por ser o que o ADR pina, **e** a proveniência do
registro de autorização é o merge `8ad119fc`, posterior. Isso fecha o achado
v16-history-001 (a frase do ADR "proveniência de ambos" era imprecisa) sem
reescrever o ADR: a evidência diz a verdade e o verificador a lê.

Todos os SHAs pinados (`d26c73d`, `25cc756c`, W1A `b4d4537f`, W1B-G `020d3e0c`,
W1B-P `a26f055d`, os dois caminhos e o estado) são **constantes do builder**,
não parâmetros: facts divergentes falham. Isso inclui o commit resolvido: o
resolvedor grava em `facts.resolved_baseline.commit_sha` o id canônico que
efetivamente leu, e o builder recusa qualquer valor diferente de
`d26c73d8508c7c3d43161fe36a80c44a46bf0f2d` — um `resolve` feito em outro
commit (por exemplo, um descendente de `d26c73d` que edite o readiness) não
pode ser emitido sob a identidade pinada.

### 11.2 Registry época 3 — habilitar `legacy_step2_evidence_resolve`

Mesmo padrão da seção 8: nova registry aditiva, mesmas chaves, `epoch: 3`,
acrescentando ao trust anchor a ação `legacy_step2_evidence_resolve` para
`smart_ads/legacy_step2_implementation_evidence/v1`. Assinada pelo anchor,
verificada, `store-put`; o locator impresso é o `key_registry_snapshot_locator`
da seção 11.4. A época 2 permanece como snapshot histórico do run context e da
decisão de entrega.

### 11.3 Resolver os fatos (offline, só `git`)

```bash
python3 -m tools.governance.cli resolve-legacy-step2 \
  --legacy-repo <clone local de mbras-tech/mbras-campaigns> \
  --baseline d26c73d8508c7c3d43161fe36a80c44a46bf0f2d \
  --out facts.json
```

Compare os valores com a tabela 11.1 antes de prosseguir. O comando não usa
rede; exige que o clone contenha o commit `d26c73d`. O `facts.json` traz
`resolved_baseline.commit_sha`; confira que é
`d26c73d8508c7c3d43161fe36a80c44a46bf0f2d` — o builder recusa qualquer outro.

### 11.4 Build + assinar (anchor) + verificar + store-put

```bash
python3 -m tools.governance.cli build-legacy-step2-evidence \
  --params params_legacy_step2.json --out legacy_step2_unsigned.json
python3 -m tools.governance.cli sign \
  --schema legacy_step2_implementation_evidence/v1 \
  --key trust-anchor.pem \
  --in legacy_step2_unsigned.json --out legacy_step2_signed.json
python3 -m tools.governance.cli verify \
  --schema legacy_step2_implementation_evidence/v1 \
  --pubkey-raw-base64 <trust-anchor raw pubkey base64> \
  --in legacy_step2_signed.json
python3 -m tools.governance.cli store-put \
  --root docs/governance/cell-objects --in legacy_step2_signed.json
```

`params_legacy_step2.json` contém exatamente: `facts_path` (ou `facts`
inline), `resolved_at_utc` (instante da construção efetiva),
`key_registry_snapshot_locator` (época 3), `signer_key_id` (anchor).

Publicação: um PR com a registry época 3, a evidência e os params (sem chaves
privadas), seção 7. Merge com autorização humana literal. Próximo passo após
o merge: etapa 4 (`decomposition_manifest/v1`), fora deste runbook.

## 12. Multi-chave, assinatura sem PEM e `live_read_activation`

### 12.1 Gate 3 e Shadow com um signatário por papel

Os verificadores de `gate3_cli` e `shadow_cli` resolvem cada signatário no registry quando recebem as duas flags:

- `--pubkey-raw-base64`: chave pública do **trust anchor**, não a de um signatário;
- `--key-registry-snapshot-digest`: digest do locator do `key_authorization_registry/v1`, ou seja, do envelope
  assinado completo. Não é o `integrity.content_digest`.

A assinatura do registry é verificada contra o anchor antes de qualquer signatário ser aceito. O digest sem a
chave, ou combinado com `--allow-unpinned` ou `--allow-unsigned`, é rejeitado. Sem
`--key-registry-snapshot-digest`, vale o modo anterior de chave única.

**Papel:** além da concessão em `allowed_actions`, o `role` da entrada precisa ser o papel ratificado do schema
(ADR-0001 §12.7). Em `authorization_receipt/v1` e `execution_receipt/v1`, o papel depende da `action` do envelope.
Nesses dois schemas a concessão também é exata: `allowed_actions` precisa conter o par `(schema, action)` do próprio
envelope. Uma concessão de `rollback_toggle` não autoriza um recibo de `shadow_mode_enable`.
Schema ou `action` sem papel ratificado é rejeitado. Só `legacy_step2_implementation_evidence/v1` aceita dois papéis:
`trust_anchor`, usado nos registries ratificados, e `legacy_evidence_verifier`, o nome do perfil na ADR.

**Validade:** um schema sem instante próprio, como `business_calendar/v1`, exige que a chave fosse válida no
`issued_at_utc` do registry referenciado.

**Épocas:** o digest fixa o tip. Um tip com `key_id` duplicado ou malformado é rejeitado, mesmo que a entrada não seja
usada. Um envelope pode apontar para o tip ou para um snapshot anterior, por exemplo evidência Step 2 na época 3 com o
tip na época 6. O snapshot anterior precisa estar no store, ser assinado pelo mesmo trust anchor, ter `epoch` menor e
`issued_at_utc` não posterior ao do tip. Cada chave dele precisa continuar no tip com os mesmos campos e valores. Só
`allowed_actions` pode mudar, e apenas por acréscimo. Época igual ou posterior à do tip, chave ausente, duplicada ou
alterada e ação retirada são rejeitadas. Isso inclui mudança de `lifecycle_state`: se o tip revoga uma chave, os
snapshots em que ela estava ativa deixam de ser aceitos.

### 12.2 Assinatura por porta injetada

`p1.sign_p1_with_port(payload, schema=..., signer_port=..., key_id=...)` entrega à porta a mensagem P1 exata
(`prefixo || 0x00 || SHA-256(JCS(preimagem))`) e espera 64 bytes. A porta não deve refazer o hash. Informe
`public_key_raw32` para conferir a assinatura antes de liberar o envelope.

### 12.3 Rascunho do `smart_ads_live_read_activation_receipt/v1`

```bash
python -m tools.governance.cli build-live-read-activation --params params.json --out activation.json
```

O resultado não é assinado e não autoriza efeito. O schema fechado não tem `effect_authorized`; o marcador é
`eligibility_only: true`. Os campos `*_digest` são derivados dos locators e não são parâmetros.

### 12.4 Runtime protegido injetado (d4-tip e admissão)

`decomposition_b2_cli.run_b2_command(args, runtime=...)` ou `register_b2_subparsers(sub, runtime=...)` usam o
runtime do chamador, que continua responsável por fechá-lo. Flags locais de estado e de relógio são rejeitadas.
Um runtime apoiado em arquivos precisa expor o diretório em `runtime_state_dir`: `--out` dentro dele é recusado, mesmo
com `--allow-overwrite`, e também quando o diretório foi movido ou substituído.
`--advance-cas` exige que o runtime implemente `compare_and_swap_decomposition_head` e passe a `post_lock_check`
o estado protegido, com os mesmos campos do `state.json` local (inclusive `config_bytes_b64`).

---

## Premissas (assunções explícitas)

- **Formato de `principal_ref`**: assumido como `"principal:<slug>"`
  (ex.: `"principal:ronaldo"`). A ADR não fixa um formato de string; este é
  um formato de trabalho, não normativo.
- **`key_authorization_registry/v1`.`integrity.key_registry_snapshot_locator`
  = `null`**: assumido como o sentinel de bootstrap. A ADR diz que "a
  registry never self-authenticates with one of its own keys" e que a
  verificação da registry é contra o trust anchor (bootstrap), não contra
  outra registry. Este toolkit modela isso como locator `null` mais
  verificação de `integrity.key_id` contra a chave do trust anchor
  (fornecida explicitamente pelo chamador do builder — nunca derivada da
  string legível `trust_anchor_id`).
- **Armazenamento em `docs/governance/cell-objects/` satisfaz
  `cell_immutable_object`**: assumido para os fins deste toolkit local; a
  ADR não define a implementação física do "cell immutable object store",
  apenas seu contrato de endereçamento por conteúdo.
- **`gate2_authority_policy/v1` assinado pela chave do trust anchor**: a ADR
  descreve o signer como "external governance anchor" (tabela de perfis);
  assumido aqui como a mesma chave de `cell_trust_anchor_config/v1`, não uma
  chave de policy separada — não há artefato ou seção que defina uma chave
  distinta.
- **Identidade candidata do passo 6 é válida apenas para o SHA de merge
  específico ali listado.** Qualquer re-merge sob proteção real invalida os
  valores fixados e exige regeneração de `gate2_approval_receipt/v1`.
- **Formato de `tenant_ref` / `cell_ref` / `run_id`** (seção 9.1): a ADR só
  exige que o run context "binds tenant, cell" e seja "unique run derived from
  Gate 2"; os prefixos `tenant:` / `cell:` / `run:gate2:<digest>:<seq>` são
  convenção de trabalho deste toolkit, escolhida para espelhar
  `principal:<slug>` e para que o `run_id` seja derivável do receipt sem
  estado externo. Não normativos.
- **Signer do `migration_run_context/v1` = chave do trust anchor**: a tabela
  de perfis nomeia o papel "run initializer" sem definir uma chave própria;
  assumido como a chave do trust anchor, habilitada por `run_context_initialize`
  na registry época 2. Se um dia existir uma chave dedicada de inicialização,
  basta uma nova época de registry.
- **Signer do `legacy_step2_implementation_evidence/v1` = chave do trust
  anchor** (papel "legacy-evidence verifier"), habilitada por
  `legacy_step2_evidence_resolve` na registry época 3 — mesma lógica do run
  initializer. **Forma do envelope**: a ADR descreve o conteúdo em prosa
  (L2418-2426) sem JSON de exemplo; os nomes de membro (`readiness_evidence`,
  `authorization_record`, `w1_gate_protected_merge_sha`,
  `wave1_protected_merges`, `authority`) são deste toolkit. Os merges Wave-1
  vêm do próprio readiness legado, não da ADR, e ficam pinados no builder.
- **Bump de época da registry é aditivo**: a época 1 continua resolvível e
  válida como snapshot histórico dos artefatos que a referenciam (receipt do
  Gate 2, policy, evidência de merge). Verificação `E` no momento de um efeito
  deve usar a época corrente mais alta, conforme ADR L2781-2790.
