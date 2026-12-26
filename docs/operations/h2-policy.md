# H2.E · Verificação e diff somente leitura da política da branch main

**Somente leitura.** A ferramenta [private_policy.py](../../tools/ci/private_policy.py) opera apenas sobre arquivos JSON locais capturados por fora. Ela nunca chama a rede, nunca executa `gh`, nunca lê credenciais ou variáveis de ambiente e nunca altera a proteção da branch. Toda saída mantém `read_only=true`, `effect_authorized=false`, `policy_change_authorized=false` e `authorization=NOT_GRANTED`. Nenhuma saída desta ferramenta aprova mudança de proteção, homologação privada ou certificação 7B real.

Consulte o [plano H1.D](h1-plan.md), os [critérios de aceitação](acceptance-7b.md), o [pacote de CI](../../tools/readiness_ops/CI_BUNDLE.md) e o [diagnóstico de homologação](../../tools/readiness_ops/HOMOLOGATION.md).

## Política alvo da branch `main`

Repositório alvo: `aiconnai/smart-ads`, branch `main`, exigindo atualização estrita (`strict=true`) e os três jobs agregadores vinculados ao aplicativo GitHub Actions (`app_id=15368`).

| Job obrigatório | Workflow | `app_id` exigido |
| --- | --- | ---: |
| `pytest` | [pytest.yml](../../.github/workflows/pytest.yml) | `15368` |
| `oci-governance` | [gov1-etapa11-oci.yml](../../.github/workflows/gov1-etapa11-oci.yml) | `15368` |
| `postgres-governance` | [runtime-postgres.yml](../../.github/workflows/runtime-postgres.yml) | `15368` |

Invariantes preservadas em qualquer diff ou transição:

- **Atualização estrita (`strict=true`):** obrigatória. Se a captura atual mostrar `strict=false` ou `required_status_checks` desabilitado, o diff bloqueia por padrão e exige aprovação específica do dono antes de prosseguir.
- **Checks extras e vínculos `app_id`:** todos os checks extras existentes são preservados com o `app_id` exato. Um check extra sem vínculo específico (`app_id=null` na leitura GET) recebe `app_id=-1` no `patch_payload` proposto para impedir que o GitHub o vincule automaticamente a outro aplicativo.
- **Outras proteções e regras herdadas:** revisões obrigatórias, `enforce_admins`, restrições, histórico linear, bloqueios de force push e exclusão, além das regras de `rules/branches/main`, devem permanecer inalteradas.
- **Recusa fechada sem vínculos:** uma captura legada que contenha apenas `contexts` (sem `checks` e `app_id`) é recusada com `missing_app_bindings`, evitando sobrescrever vínculos não observados.

## Códigos de saída da CLI

| Código | Significado |
| ---: | --- |
| `0` | `PASS` — política conforme, transição verificada ou check-runs válidos no mesmo SHA |
| `3` | `DRIFT` — diff ou plano de reversão calculado sem bloqueios; aguarda revisão e aprovação do dono (nada aplicado) |
| `1` | `BLOCKED` — bloqueio de política, ambiguidade, divergência de preservação ou arquivo inválido |
| `2` | Erro de uso da linha de comando (`argparse`) |

## Procedimento operacional

Armazene todas as fotografias JSON em diretório privado fora do repositório Git. Nunca versione capturas privadas.

### 1. Capturar fotografias somente leitura (responsável pela release)

```sh
gh api repos/aiconnai/smart-ads/branches/main/protection > "$DIR/before-protection.json"
gh api repos/aiconnai/smart-ads/rules/branches/main > "$DIR/before-rules.json"
gh api "repos/aiconnai/smart-ads/commits/$PR_SHA/check-runs?per_page=100&filter=latest" > "$DIR/pr-check-runs.json"
```

Não substitua a captura de proteção por `--jq '{strict,contexts}'`: esse filtro descarta `checks` (`app_id`) e os demais controles da branch.

### 2. Confirmar os três checks no mesmo SHA de PR

```sh
python3 -I tools/ci/private_policy.py check-runs \
  --input "$DIR/pr-check-runs.json" --head-sha "$PR_SHA"
```

Exija código `0` (`PASS`), confirmando `status=completed`, `conclusion=success`, `app.id=15368`, resposta completa sem truncamento e ausência de nomes duplicados ou ambíguos no mesmo SHA. Em caso de `BLOCKED`, suspenda.

### 3. Calcular o diff somente leitura e o payload proposto

```sh
python3 -I tools/ci/private_policy.py diff \
  --current "$DIR/before-protection.json" --rules "$DIR/before-rules.json"
```

Use `--format markdown` para obter um resumo em tabela sem expor caminhos locais.

- Se o retorno for `0` (`PASS`), a branch já atende à política estrita com os três jobs vinculados a `15368`.
- Se o retorno for `3` (`DRIFT`), revise `before_digest`, `added_checks`, `preserved_extra_checks`, `preserved_other_protection_keys`, `approval_gates` e `patch_payload`.
- Se `strict=false` ou `required_status_checks=null`, o comando retorna `1` (`BLOCKED`) e omite `patch_payload`. Somente após aprovação específica do dono para habilitar atualização estrita, reexecute com `--allow-strict-enable`.
- Se um check obrigatório existente estiver com `app_id=null`, o comando retorna `1` (`BLOCKED`). Somente após confirmar a origem GitHub Actions no PR e registrar aprovação específica do dono, reexecute com `--allow-rebind-unbound`.
- Se um check obrigatório estiver vinculado a um `app_id` diferente de `15368`, ou houver conflito com ruleset ou colisão de nome, o comando permanece `BLOCKED` sem gerar `patch_payload`. Suspenda e resolva com o dono.

### 4. Aprovação e aplicação manual (dono do repositório)

A ferramenta nunca aplica mudanças. Após aprovar formalmente os `approval_gates`, o dono aplica manualmente apenas o escopo de `required_status_checks` com o `patch_payload` revisado (ou, caso `required_status_checks` estivesse desabilitado na fotografia anterior, atualiza a proteção preservando integralmente todos os demais controles). Não usar bypass.

### 5. Releitura e verificação da transição

Capture novamente a proteção e as regras herdadas após a alteração:

```sh
gh api repos/aiconnai/smart-ads/branches/main/protection > "$DIR/after-protection.json"
gh api repos/aiconnai/smart-ads/rules/branches/main > "$DIR/after-rules.json"
```

Verifique o estado final isoladamente e confronte com a fotografia anterior:

```sh
python3 -I tools/ci/private_policy.py verify \
  --snapshot "$DIR/after-protection.json" --rules "$DIR/after-rules.json"

python3 -I tools/ci/private_policy.py verify-transition \
  --before "$DIR/before-protection.json" --after "$DIR/after-protection.json" \
  --before-rules "$DIR/before-rules.json" --after-rules "$DIR/after-rules.json"
```

Ambos devem retornar `0` (`PASS`). Caso a mudança tenha incluído habilitação aprovada de `strict=true` ou vínculo aprovado de check obrigatório antes sem `app_id`, informe respectivamente `--allow-strict-enable` ou `--allow-rebind-unbound`. Caso haja adição concorrente legítima de check extra previamente conciliada pelo dono, informe `--allow-extra-additions`.

Em seguida, valide em um PR descartável (sem bypass) que o merge permanece bloqueado enquanto `postgres-governance` estiver pendente ou falho, e só é liberado quando os três jobs obrigatórios e os demais controles passam.

### 6. Divergência e reversão seletiva

Se `verify` ou `verify-transition` retornar `1` (`BLOCKED`), suspenda merges imediatamente. Após aprovação específica do dono para a reversão, gere o plano seletivo:

```sh
python3 -I tools/ci/private_policy.py rollback \
  --before "$DIR/before-protection.json" --current "$DIR/after-protection.json" \
  --before-rules "$DIR/before-rules.json" --current-rules "$DIR/after-rules.json"
```

O comando remove apenas os checks obrigatórios acrescentados desde a fotografia `before`, preservando os checks extras anteriores, seus vínculos `app_id` e eventuais adições concorrentes de checks extras. Alterações concorrentes em `strict`, proteções irmãs ou regras herdadas bloqueiam o plano para conciliação manual. Após qualquer reversão que remova `postgres-governance`, mantenha a homologação privada bloqueada (`homologation_status=BLOCKED`) e repita a releitura da proteção.

## Bloqueios e ações

| Código | Ação imediata |
| --- | --- |
| `missing_app_bindings` | Refazer a captura incluindo `checks` com `app_id`, sem filtrar apenas `contexts` |
| `strict_disabled_requires_explicit_approval` / `unapproved_strict_change` | Bloquear avanço até registrar aprovação específica do dono para `strict=true` |
| `unbound_required_check` / `unapproved_required_rebind` | Confirmar origem `15368` no PR e obter aprovação específica para vincular `app_id` |
| `wrong_required_app_binding` / `conflicting_ruleset_bindings` | Suspender e conciliar com o dono a divergência de aplicativo ou ruleset |
| `ambiguous_check_name` / `ambiguous_check_runs` | Suspender e eliminar nomes duplicados ou colisões de maiúsculas/minúsculas |
| `dropped_extra_checks` / `mutated_extra_app_bindings` | Suspender merges e restaurar checks extras e vínculos `app_id` originais |
| `other_protection_changed` / `inherited_rules_changed` | Suspender merges e conciliar alterações fora de `required_status_checks` |
| `snapshot_shape_mismatch` / `missing_rules_snapshot` | Capturar pares compatíveis (proteção completa + `rules/branches/main`) antes e depois |
| `truncated_check_runs` / `head_sha_mismatch` / `unsuccessful_required_check_runs` | Repetir a captura completa no mesmo SHA após os três jobs concluírem com `success` |

## Limites

- A ferramenta é estritamente offline e não autentica a origem das capturas JSON; a integridade da coleta depende do operador e do registro independente dos digests (`snapshot_digest`, `before_digest`, `after_digest`, `before_rules_digest`, `after_rules_digest`).
- Não aplica patches no GitHub, não inspeciona privilégios de bypass em tempo real e não substitui o ensaio prático em PR descartável.
- Um resultado `PASS` valida apenas a coerência da política de branch nas fotografias fornecidas; não autoriza execução privada, acesso a provedores nem certificação 7B real.

## Testes offline

Os testes de contrato e regressão ficam em [test_private_policy.py](../../tests/contract/test_private_policy.py) e rodam integralmente offline com dados sintéticos:

```sh
python -m pytest -q -W error tests/contract/test_private_policy.py
```

### Procedência e limites

Exija a URL da captura da proteção ou dos requisitos avulsos. Para resultados,
exija a contagem total e a URL de cada job obrigatório no repositório. Confira
por canal independente a origem da captura, o SHA e o workflow. O ID da
aplicação sozinho não identifica o workflow. Uma proposta sem requisitos
ativos requer revisão específica da criação e reversão da política. Não
aplique automaticamente o conteúdo de uma proposta de alteração.
