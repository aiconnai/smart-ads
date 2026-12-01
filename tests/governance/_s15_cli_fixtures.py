"""Signed Subprojeto 15 readiness / Gate-4 / cutover world for the wheel-backed Gate-4 CLI tests.

The four head records the CLI commands start from (`manifest_validation_record/v1`, `readiness_attestation/v1`,
`gate4_verification_record/v1`, `cutover_execution_result/v1`) are the valid S15 contract cores of
`tests.contract._s15_instances`, Ed25519-signed by their ADR §12.7 role key and stored in a `FilesystemCellObjectStore`
behind a real anchor-signed `key_authorization_registry/v1`. Their downstream references stay unresolved on purpose:
a verifier that authenticates the head record, its role pin and its typed contract then fails closed with a store miss,
which proves end-to-end binding through the isolated wheel without re-creating the 19-slot manifest world.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.gate4_cutover_verification import S15_ALL_ROLE_KEYS
from smart_ads.application.readiness_manifest_slots import S15_MANIFEST_ROLE_KEYS
from smart_ads.application.readiness_manifest_verification import compute_profile_inventory_digest
from smart_ads.application.rollback_drill_checks import ROLLBACK_ROLE_KEYS
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity
from tests.contract._s15_instances import s15_cores
from tests.governance import _s14_cli_fixtures as s14
from tests.governance._pr45_fixtures import make_ed25519_keypair, sign_and_store_envelope
from tools.governance import p1
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

Key = s14.Key
write_json, dummy_env, loc_dict, store_names, copy_store, tamper_object = (
    s14.write_json, s14.dummy_env, s14.loc_dict, s14.store_names, s14.copy_store, s14.tamper_object,
)
CLI_COMMANDS = (
    "verify-manifest-validation", "verify-readiness-attestation", "verify-gate4-verification", "verify-cutover-execution",
)
VERIFIED = dict(zip(CLI_COMMANDS, (
    "manifest_validation_record", "readiness_attestation", "gate4_verification_record", "cutover_execution_result",
)))
# CLI command -> (stored head record schema, signing role, locator param name).
HEAD_RECORDS: Mapping[str, tuple[str, str, str]] = {
    "verify-manifest-validation": ("smart_ads/manifest_validation_record/v1", "readiness_validator", "validation_record_locator"),
    "verify-readiness-attestation": ("smart_ads/readiness_attestation/v1", "readiness_attestor", "attestation_locator"),
    "verify-gate4-verification": ("smart_ads/gate4_verification_record/v1", "gate4_verifier", "gate4_record_locator"),
    "verify-cutover-execution": ("smart_ads/cutover_execution_result/v1", "cutover_executor", "cutover_result_locator"),
}
# Commands whose `role_key_ids` pins the 16 S15 roles (the others pin the 12 manifest roles).
GATE4_COMMANDS = frozenset({"verify-gate4-verification", "verify-cutover-execution"})
_SHARED_ROLLBACK = frozenset({"reservation_service", "consumption_ledger", "readiness_builder"})
_EXTRA_SIGNERS = (
    *(f"rb_{role}" for role in ROLLBACK_ROLE_KEYS if role not in _SHARED_ROLLBACK),
    "shadow_operator", "shadow_authorizer", "shadow_executor", "clock",
)
SIGNER_NAMES = (*S15_ALL_ROLE_KEYS, *_EXTRA_SIGNERS)
CLOCK_MS = s14.T0 + 70_000
SHA_A, SHA_B, SHA_C = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64


def make_keys(tmp: Path) -> dict[str, Key]:
    """Pairwise-distinct Ed25519 keys: 16 S15 roles, 7 S14-only rollback roles, S13 shadow keys and the clock."""
    out = {}
    for name in SIGNER_NAMES:
        pem, raw32, key_id = make_ed25519_keypair(tmp, name)
        out[name] = Key(pem, raw32, key_id)
    return out


def replay_json(**over: Any) -> dict[str, Any]:
    """JSON `ManifestReplayInputs`: typed locators plus `<base_key>_utf8` / `<base_key>_b64` byte inputs."""
    base = {
        "expected_active_decomposition_head_locator": loc_dict("decomposition_manifest_head", "head"),
        "wheel_boundary_report_locator": loc_dict("wheel_boundary_report", "wbr"),
        "seam_raw_bytes_utf8": "def seam():\n    return None\n",
        "conductor_raw_bytes_b64": "cGFzcwo=",
    }
    return {**base, **over}


def validator_identity_json() -> dict[str, str]:
    return {"binary_digest": SHA_A, "build_digest": SHA_B, "source_digest": SHA_C,
            "profile_inventory_digest": compute_profile_inventory_digest()}


def gate4_identity_json() -> dict[str, str]:
    return {"verifier_build_digest": SHA_A, "verifier_profile_digest": SHA_B}


@dataclass(frozen=True)
class S15World:
    """Immutable handle on a seeded signed store; `params_for` yields the worker params of each CLI command."""
    root: Path
    keys: Mapping[str, Key]
    registry_loc: ArtifactLocator
    locs: Mapping[str, ArtifactLocator]

    @property
    def registry_digest(self) -> str:
        return self.registry_loc.content_digest

    def key_id(self, name: str) -> str:
        return self.keys[name].key_id

    def role_ids(self, cmd: str) -> dict[str, str]:
        roles = S15_ALL_ROLE_KEYS if cmd in GATE4_COMMANDS else S15_MANIFEST_ROLE_KEYS
        return {role: self.key_id(role) for role in roles}

    def rollback_ids(self) -> dict[str, str]:
        return {role: self.key_id(role if role in _SHARED_ROLLBACK else f"rb_{role}") for role in ROLLBACK_ROLE_KEYS}

    def shadow_maps(self) -> dict[str, dict[str, str]]:
        effect = {"authorization": "shadow_authorizer", "reservation": "reservation_service", "execution": "shadow_executor",
                  "consumption": "consumption_ledger", "effect_proof": "readiness_builder"}
        return {"shadow_operator_key_ids": {"principal:ops-01": self.key_id("shadow_operator")},
                "shadow_effect_key_ids": {slot: self.key_id(name) for slot, name in effect.items()}}

    def sign_clock(self, signer: str = "clock", ms: int = CLOCK_MS, unc: int = 250) -> dict[str, Any]:
        """A validly signed (unstored) `ClockAttestation` by any registered key."""
        key = self.keys[signer]
        body = {**s14.make_clock("outer", ms, unc).to_dict(), "integrity": P1Integrity(key.key_id, self.registry_loc).to_dict()}
        return p1.sign_envelope(body, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/clock_attestation/v1"], key.pem)

    def downstream_digest_hex(self, cmd: str) -> str:
        """Hex digest of the first unresolved reference each verifier reaches after authenticating the head record."""
        if cmd == "verify-cutover-execution":
            return str(self.params_for(cmd)["effect_proof_locator"]["content_digest"]).split(":", 1)[1]
        field = {"verify-manifest-validation": "clock_attestation_locator", "verify-readiness-attestation": "payload_locator",
                 "verify-gate4-verification": "gate4_freshness_profile_locator"}[cmd]
        return str(s15_cores()[HEAD_RECORDS[cmd][0]][field]["content_digest"]).split(":", 1)[1]

    def params_for(self, cmd: str) -> dict[str, Any]:
        _, _, loc_param = HEAD_RECORDS[cmd]
        params: dict[str, Any] = {
            loc_param: self.locs[cmd].to_dict(), "replay": replay_json(), "role_key_ids": self.role_ids(cmd),
            "rollback_role_key_ids": self.rollback_ids(), **self.shadow_maps(),
            "expected_validator_identity": validator_identity_json(), "expected_clock_key_id": self.key_id("clock"),
        }
        if cmd in ("verify-readiness-attestation", "verify-cutover-execution"):
            params["effect_proof_locator"] = loc_dict("effect_proof", f"proof:{cmd}")
        if cmd in GATE4_COMMANDS:
            params["expected_gate4_verifier_identity"] = gate4_identity_json()
        return params


def seed_s15_world(
    tmp: Path, keys: Mapping[str, Key], *, signer: Mapping[str, str] | None = None, key_until: Mapping[str, str] | None = None,
) -> S15World:
    """Store the registry and the 4 signed S15 head records; `signer` swaps a command's signing key (tampering hook)."""
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    reg = s14.put_registry(store, keys, tmp / "anchor_keys", key_until=key_until)
    cores, swaps, locs = s15_cores(), dict(signer or {}), {}
    for cmd, (schema, role, _) in HEAD_RECORDS.items():
        key = keys[swaps.get(cmd, role)]
        _, locs[cmd] = sign_and_store_envelope(store, cores[schema], key.pem, registry_locator=reg, key_id=key.key_id)
    return S15World(root, keys, reg, locs)


__all__ = [
    "CLI_COMMANDS", "CLOCK_MS", "GATE4_COMMANDS", "HEAD_RECORDS", "Key", "S15World", "SIGNER_NAMES", "VERIFIED", "copy_store",
    "dummy_env", "gate4_identity_json", "loc_dict", "make_keys", "replay_json", "seed_s15_world", "store_names",
    "tamper_object", "validator_identity_json", "write_json",
]
