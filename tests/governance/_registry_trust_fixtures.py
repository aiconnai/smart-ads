"""Role-separated signers for the registry-pinned Gate 3 / shadow tests (one Ed25519 key per ADR-0001 §12.7 role)."""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from tests.governance._pr45_fixtures import all_pr45_actions, build_key_registry_entry, make_ed25519_keypair
from tools.governance import p1

REGISTRY_SCHEMA = "smart_ads/key_authorization_registry/v1"
REGISTRY_PREFIX = p1.DOMAIN_PREFIXES["key_authorization_registry/v1"]
SUPPORT_ROLE = "support"
# Role names of ADR-0001 12.7 for every schema the nine commands resolve. Any other schema is signed by `support`,
# which is no ratified role: the verifier must never accept it.
ROLE_SCHEMAS: Mapping[str, tuple[str, ...]] = {
    "clock": ("clock_attestation",),
    "gate3_policy_owner": ("gate3_freshness_profile",),
    "gate3_verifier": ("gate3_evidence_packet",),
    "gate3_selector": ("gate3_selection_receipt",),
    "live_read_activator": ("smart_ads_live_read_activation_receipt",),
    "legacy_evidence_verifier": ("legacy_step2_implementation_evidence",),
    "reconciliation_authority": ("reservation_reconciliation_record",),
    "decomposition_owner": ("decomposition_manifest",),
    "decomposition_head_service": ("decomposition_manifest_head",),
    "decomposition_adjudicator": ("decomposition_fork_adjudication",),
    "action_authorizer": ("authorization_receipt",),
    "reservation_service": ("authorization_reservation_record",),
    "action_executor": ("execution_receipt",),
    "consumption_ledger": ("authorization_consumption_record",),
    "readiness_builder": ("effect_proof",),
    "consumer_routing_verifier": (
        "shadow_mode_activation_result", "consumer_feature_flag_contract", "ibvi_ads_delegation_contract",
    ),
    "host_conductor": ("ibvi_ads_delegation_context",),
    "hermes_deployment_surface_verifier": ("consumer_deployment_readback",),
    "protected_release_verifier": ("legacy_seam_release",),
    "seam_verifier": ("seam_parity_record",),
    "build_provenance_verifier": ("wheel_build_provenance",),
    "git_provenance_verifier": ("git_artifact_provenance",),
    "provider_port_policy_owner": ("pipeboard_phase1_contract",),
    "private_registry_publisher": ("expected_resource_inventory",),
    "admission_runtime": ("admitted_collection",),
    "collection_executor": ("collection_result",),
    "collection_evidence_verifier": ("operational_read_evidence",),
    "generation_publisher": ("generation_manifest",),
    "snapshot_publisher": ("dataset_snapshot",),
    "report_executor": ("report_execution",),
    "acceptance_policy_owner": ("acceptance_profile",),
    "calendar_authority": ("business_calendar",),
    "shadow_operator": ("daily_acceptance_token", "weekly_acceptance_token"),
    "acceptance_verifier": ("operational_read_proof_set", "shadow_acceptance_record"),
}
SCHEMA_ROLE: Mapping[str, str] = {f"smart_ads/{s}/v1": role for role, names in ROLE_SCHEMAS.items() for s in names}
_AUTHORIZATION, _EXECUTION = "smart_ads/authorization_receipt/v1", "smart_ads/execution_receipt/v1"
# Seeded actions whose authorizer/executor has a dedicated role instead of the generic `action_*` one.
EFFECT_ROLE: Mapping[tuple[str, str], str] = {
    (_AUTHORIZATION, "provider_call_7b_candidate"): "readiness_authorizer",
    (_AUTHORIZATION, "deployment_config_apply"): "readiness_authorizer",
    (_AUTHORIZATION, "workload_identity_provision"): "readiness_authorizer",
    (_EXECUTION, "deployment_config_apply"): "deployment_verifier",
    (_EXECUTION, "workload_identity_provision"): "workload_identity_verifier",
}
ROLES: tuple[str, ...] = (*ROLE_SCHEMAS, *dict.fromkeys(EFFECT_ROLE.values()), SUPPORT_ROLE)

RegistryMutator = Callable[[dict[str, Any]], dict[str, Any]]


def roles_of(schema: str) -> set[str]:
    """Every fixture role that may sign `schema`, whatever the envelope action."""
    return {SCHEMA_ROLE.get(schema, SUPPORT_ROLE), *(role for (name, _), role in EFFECT_ROLE.items() if name == schema)}


def _role_entries(
    keys: Mapping[str, tuple[Path, bytes, str]], extra_grants: Mapping[str, str]
) -> list[dict[str, Any]]:
    by_role: dict[str, list[tuple[str, str]]] = {role: [] for role in keys}
    for schema, action in all_pr45_actions():
        by_role[EFFECT_ROLE.get((schema, action), SCHEMA_ROLE.get(schema, SUPPORT_ROLE))].append((schema, action))
    for role, schema in extra_grants.items():
        by_role[role].append((schema, "sign"))
    return [
        build_key_registry_entry(key_id=kid, raw32=raw32, actions=by_role[role], role=role)
        for role, (_, raw32, kid) in keys.items()
    ]


def make_role_signers(
    tmp_dir: Path, store: FilesystemCellObjectStore, *, issued_at_utc: str = "2026-09-01T00:00:00Z",
    mutate_signed_registry: RegistryMutator | None = None, swap_roles: Mapping[str, str] | None = None,
    extra_grants: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Anchor-signed registry with one key per role, shaped like `make_ed25519_signer` plus `by_schema`.

    `swap_roles` signs the schemas of one role with the key of another; `mutate_signed_registry` corrupts the
    registry after the anchor signed it, so every envelope then references the corrupted snapshot. `extra_grants`
    (role -> schema) gives a role an `allowed_actions` entry that its ratified profile does not include.
    """
    anchor_priv, anchor_raw32, anchor_kid = make_ed25519_keypair(tmp_dir, "anchor")
    keys = {role: make_ed25519_keypair(tmp_dir, role) for role in ROLES}
    registry = p1.sign_envelope({
        "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:test-root", "epoch": 5, "issued_at_utc": issued_at_utc,
        "entries": _role_entries(keys, extra_grants or {}), "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
    }, REGISTRY_PREFIX, anchor_priv)
    if mutate_signed_registry is not None:
        registry = mutate_signed_registry(registry)
    reg_locator = store.put_json_artifact(REGISTRY_SCHEMA, registry)

    def signer(role: str) -> dict[str, Any]:
        priv, raw32, kid = keys[(swap_roles or {}).get(role, role)]
        return {
            "priv_pem": priv, "raw32": raw32, "key_id": kid, "reg_locator": reg_locator,
            "pubkey_b64": base64.b64encode(raw32).decode("ascii"),
        }

    return {
        **signer(SUPPORT_ROLE), "registry": registry, "anchor_key_id": anchor_kid,
        "anchor_pub": base64.b64encode(anchor_raw32).decode("ascii"), "registry_digest": reg_locator.content_digest,
        "by_schema": {schema: signer(role) for schema, role in SCHEMA_ROLE.items()},
        "by_effect": {effect: signer(role) for effect, role in EFFECT_ROLE.items()},
        "role_key_ids": {role: kid for role, (_, _, kid) in keys.items()},
    }
