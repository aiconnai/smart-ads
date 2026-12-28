# Runbook Operacional — Gate de Identidade Sintética H3.1

## Escopo e Limites de Segurança

`tools/runtime_host/h31_identity.py` implementa exclusivamente o gate offline de verificação criptográfica de atestações sintéticas externas do Smart Ads H3.1.

- **Somente verificação:** não assina artefatos, não lê arquivos de chave nem variáveis de ambiente, não usa rede, não fornece relógio (`at`) e não gerencia reserva ou consumo único.
- **Falha fechada (`fail closed`):** qualquer entrada inválida, janela expirada ou > 2h, revogação, chave reutilizada, replay entre papéis ou indisponibilidade do `libcrypto` (OpenSSL 3) lança `H31IdentityError` com código fechado, sem expor payloads brutos, segredos ou erros internos.
- **Sem efeito operacional:** o gate exige `operational == "BLOCKED"`, `synthetic is True` e `effect_authorized is False`, nunca autorizando efeitos operacionais, retries ou release.

## Esquema Exato do Manifesto

`manifest` deve ser um `dict` (carregado via `smart_ads.contracts.jcs.loads_strict_json` quando vier de JSON) contendo exatamente as 10 chaves abaixo:

| Campo | Tipo / Regra |
| --- | --- |
| `schema` | `"smart_ads/h31_synthetic_attestation/v1"` |
| `synthetic_run_digest` | `sha256:<64 hex minúsculos>` |
| `image_pins` | `dict` com 1 a 16 entradas; chave `[a-z][a-z0-9_.-]{0,63}`, valor `sha256:<64 hex>` |
| `pair_digest` | `sha256:<64 hex minúsculos>` |
| `authority_intent_digest` | `sha256:<64 hex minúsculos>` |
| `issued_utc` | UTC RFC 3339 estrito (`YYYY-MM-DDTHH:MM:SS[.ffffff]Z`) |
| `expires_utc` | UTC RFC 3339 estrito; `0 < expires_utc - issued_utc <= 2h` |
| `operational` | `"BLOCKED"` |
| `synthetic` | `True` (booleano estrito) |
| `effect_authorized` | `False` (booleano estrito) |

Janela de validade avaliada contra `at` (string UTC `Z` ou `datetime` em UTC): `[issued_utc, expires_utc)`.

## Separação de Domínios e Papéis

Cada papel obrigatório (`reviewer`, `custodian`, `approver`) deve possuir chave pública Ed25519 bruta (32 `bytes`) distinta e independentemente fixada em `trusted`, assinando sobre `ROLE_DOMAINS[role] + canonicalize_jcs(manifest)`:

- `reviewer`: `b"smart_ads/h31_synthetic_attestation/v1/role/reviewer\x00"`
- `custodian`: `b"smart_ads/h31_synthetic_attestation/v1/role/custodian\x00"`
- `approver`: `b"smart_ads/h31_synthetic_attestation/v1/role/approver\x00"`

`revoked` deve ser `set | frozenset | tuple | list` de identificadores válidos (`sha256:<64 hex>` ou `key:ed25519:<64 hex>`) e bloqueia o digest do manifesto, `synthetic_run_digest`, cada digest de `image_pins`, `pair_digest`, `authority_intent_digest` e as chaves fixadas (`key_id` e `key_digest`).

## Exemplo Exato de Interface para o Integrador

```python
from tools.runtime_host.h31_identity import SCHEMA, verify

manifest = {
    "schema": SCHEMA,
    "synthetic_run_digest": "sha256:" + "1" * 64,
    "image_pins": {
        "candidate": "sha256:" + "2" * 64,
        "reference": "sha256:" + "3" * 64,
    },
    "pair_digest": "sha256:" + "4" * 64,
    "authority_intent_digest": "sha256:" + "5" * 64,
    "issued_utc": "2026-12-28T12:00:00Z",
    "expires_utc": "2026-12-28T14:00:00Z",
    "operational": "BLOCKED",
    "synthetic": True,
    "effect_authorized": False,
}

# Chaves públicas Ed25519 brutas (32 bytes distintos) fixadas fora do manifesto.
trusted = {
    "reviewer": reviewer_raw32,
    "custodian": custodian_raw32,
    "approver": approver_raw32,
}

# Assinaturas Ed25519 brutas (64 bytes) sobre ROLE_DOMAINS[role] + canonical_manifest(manifest).
signatures = {
    "reviewer": reviewer_sig64,
    "custodian": custodian_sig64,
    "approver": approver_sig64,
}

verified_digest = verify(
    manifest,
    signatures,
    trusted,
    at="2026-12-28T12:30:00Z",  # obtido de provedor de relógio autenticado externo
    revoked=frozenset(),        # conjunto de digests/key_ids revogados
)
# Retorno em caso de sucesso: "sha256:<64 hex minúsculos>" (digest JCS do manifesto)
```

## Verificação Local e Diagnóstico

1. Pré-requisito: OpenSSL 3 (`libcrypto`) disponível no host e binário local `openssl` apenas para a suíte de testes sintéticos.
2. Executar testes offline:
   ```bash
   pytest tests/runtime_host/test_h31_identity.py
   ```
3. Em rejeições (`H31IdentityError`), inspecione apenas `err.reason` (ex.: `expired`, `revoked`, `reused_key`, `replayed_signature`, `invalid_signature`, `verifier_unavailable`) sem registrar payloads brutos, chaves ou assinaturas em logs.
