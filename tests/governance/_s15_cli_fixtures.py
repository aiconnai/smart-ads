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
from smart_ads.application.readiness_manifest_slots import S15_CERT_7B_ROLE_KEYS, S15_MANIFEST_ROLE_KEYS
from smart_ads.application.readiness_manifest_verification import compute_profile_inventory_digest
from smart_ads.application.rollback_drill_checks import ROLLBACK_ROLE_KEYS
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity
from tests.contract._s15_instances import s15_cores
from tests.governance import _s14_cli_fixtures as s14
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance._pr45_fixtures import make_ed25519_keypair, sign_and_store_envelope
from tests.unit import _bundle_7b_world as b7w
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
SIGNER_NAMES = (*S15_ALL_ROLE_KEYS, *S15_CERT_7B_ROLE_KEYS, *_EXTRA_SIGNERS)
CLOCK_MS = s14.T0 + 70_000
SHA_A, SHA_B, SHA_C = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64
# Pinned packaged native-to-canonical 7B projection algorithm digests (Spec MAJOR-1), as JSON replay input.
ALGO_DIGESTS: Mapping[str, str] = {"candidate": b7w.CAND_ALGO, "reference": b7w.REF_ALGO}


def make_keys(tmp: Path) -> dict[str, Key]:
    """Pairwise-distinct Ed25519 keys: 16 S15 roles, 3 7B roles, 7 S14-only rollback roles, S13 shadow keys and the clock."""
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
        "cert_7b_algorithm_digests": dict(ALGO_DIGESTS),
    }
    return {**base, **over}


def validator_identity_json() -> dict[str, str]:
    return {"binary_digest": SHA_A, "build_digest": SHA_B, "source_digest": SHA_C,
            "profile_inventory_digest": compute_profile_inventory_digest()}


def gate4_identity_json() -> dict[str, str]:
    return {"verifier_build_digest": SHA_A, "verifier_profile_digest": SHA_B}


def resolved_live_certification_json() -> dict[str, Any]:
    """A well-formed re-resolved live certification state (M-1); its chain stays unresolved like every downstream ref."""
    return {
        "head_locator": loc_dict("live_certification_head", "lc-head"),
        "transition_locator": loc_dict("live_certification_transition", "lc-transition"),
        "certificate_locator": loc_dict("live_certification_certificate", "lc-certificate"),
        "tenant_ref": "tenant:t1", "binding_ref": "binding:b1", "resource_scope_ref": "scope:s1", "driver_id": "pipeboard_hosted",
        "driver_contract_digest": SHA_A, "canonical_query_digest": SHA_B, "schema_bundle_digest": SHA_C,
        "resource_mapping_contract_digest": SHA_A, "certificate_issued_at_utc": "2026-11-29T00:01:00Z",
        "certificate_valid_until_utc": "2027-03-01T00:00:00Z", "certified_fingerprint_digest": SHA_B,
        "renewal_selection_role": "certification", "renewal_fingerprint_digest": SHA_B,
    }


def signed_envelope(w: "S15World", body: Mapping[str, Any], signer: str) -> dict[str, Any]:
    """Sign (without storing) any P1 body by a registered key under the world's registry (timestamp-bound tests)."""
    key = w.keys[signer]
    unsigned = {**body, "integrity": P1Integrity(key.key_id, w.registry_loc).to_dict()}
    return p1.sign_envelope(unsigned, PR45_CLI_P1_DOMAIN_PREFIXES[str(body["$schema"])], key.pem)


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

    def cert_7b_ids(self) -> dict[str, str]:
        return {role: self.key_id(role) for role in S15_CERT_7B_ROLE_KEYS}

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
            "cert_7b_role_key_ids": self.cert_7b_ids(), "resolved_live_certification": resolved_live_certification_json(),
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


# --- `_RegistryPinnedVerifier` probe: the real worker source with one extra in-wheel action ---
_WORKER_MAIN = 'if __name__ == "__main__":'
_PROBE_TAIL = """def _op_probe_registry_pinned(ctx):
    pinned = _RegistryPinnedVerifier(ctx["verifier"], ctx["params"]["digest"])
    out = []
    for item in ctx["params"]["envelopes"]:
        try:
            pinned.verify_p1_envelope_signature(envelope=item["envelope"], domain_prefix=item["domain_prefix"], store=ctx["store"])
            out.append("PASS")
        except ClosedValidationError as exc:
            out.append(str(exc))
    return {"status": "PASS", "results": out}


def _probe_noop_verifier(*, store, signature_verifier, require_signed, allow_unpinned):
    return {"bound": type(signature_verifier).__name__}


def _op_probe_run_verifier(ctx):
    return _gate4_run_verifier(_probe_noop_verifier, "probe", ctx)


_PROBES = {"probe_registry_pinned": _op_probe_registry_pinned, "probe_run_verifier": _op_probe_run_verifier}
if __name__ == "__main__":
    raise SystemExit(_run_worker_main({**GATE4_ACTION_HANDLERS, **_PROBES}))
"""
EXPIRED_SIGNER, EXPIRED_UNTIL = "shadow_operator", "2026-12-01T09:00:00Z"
TS_EARLY, TS_LATE = "2026-11-30T12:00:00Z", "2026-12-01T12:00:00Z"
# (schema, timestamp field) pairs unknown to the frozen worker core that the pinned wrapper must bound (B-1).
EXPIRY_CASES = (
    ("rollback_toggle_event", "toggled_at_utc"), ("rollback_toggle_result", "recorded_at_utc"),
    ("rollback_query_log", "log_captured_at_utc"), ("shadow_mode_activation_result", "activated_at_utc"),
    ("operational_read_proof_set", "assembled_at_utc"),
)
OUTSIDE, TIMELESS = "envelope timestamp outside signer validity interval", "carries no recognized timestamp"


def probe_ops_source(worker_src: str) -> str:
    head, sep, _ = worker_src.rpartition(_WORKER_MAIN)
    if not sep:
        raise ValueError("worker source has no __main__ dispatcher")
    return head + _PROBE_TAIL


def clock_probe_cases(w: S15World) -> list[tuple[str, dict[str, Any], str]]:
    """B-1: a `clock_attestation/v1` whose `issued_at_utc` is inside the expired signer window but `now_utc` is past it."""
    def clock(tag: str, now: str) -> dict[str, Any]:
        body = ClockAttestation(f"clock:{tag}", now, 250, "2026-11-30T12:00:00Z", "2026-12-02T00:00:00Z", 172_800).to_dict()
        return signed_envelope(w, body, EXPIRED_SIGNER)

    return [("clock_attestation.now_utc late (issued_at_utc in window)", clock("late", "2026-12-01T12:00:00.000000Z"), OUTSIDE),
            ("clock_attestation.now_utc early", clock("early", "2026-12-01T08:00:00.000000Z"), "PASS")]


def timestamp_probe_cases(w: S15World) -> list[tuple[str, dict[str, Any], str]]:
    """(label, signed envelope, expected probe result) for the expired `EXPIRED_SIGNER` key."""
    def env(name: str, **fields: Any) -> dict[str, Any]:
        return signed_envelope(w, {"$schema": f"smart_ads/{name}/v1", **fields}, EXPIRED_SIGNER)

    cases = []
    for name, field in EXPIRY_CASES:
        cases += [(f"{name}.{field} late", env(name, **{field: TS_LATE}), OUTSIDE),
                  (f"{name}.{field} early", env(name, **{field: TS_EARLY}), "PASS")]
    return [*cases, *clock_probe_cases(w),
            ("readiness_attestation without timestamp", env("readiness_attestation", payload="x"), TIMELESS),
            ("readiness_attestation null timestamp", env("readiness_attestation", attested_at_utc=None), TIMELESS),
            ("unlisted *_at_utc key", env("readiness_attestation", attested_at_utc=TS_EARLY, probed_at_utc=TS_LATE), OUTSIDE),
            ("7B nested retrieved_at_utc", env("certification_7b_record", reference_execution={"retrieved_at_utc": TS_LATE}), OUTSIDE),
            ("collection_result nested", env("collection_result", retrieval_context={"retrieved_at_utc": TS_LATE}), OUTSIDE),
            ("future expiry fields ignored", env("shadow_mode_activation_result", activated_at_utc=TS_EARLY,
                                                 shadow_authorization_expires_at_utc=TS_LATE, valid_until_utc=TS_LATE), "PASS"),
            ("timeless schema", env("business_calendar", calendar_id="cal:1"), "PASS")]


__all__ = [
    "ALGO_DIGESTS", "CLI_COMMANDS", "CLOCK_MS", "EXPIRED_SIGNER", "EXPIRED_UNTIL", "EXPIRY_CASES", "GATE4_COMMANDS", "HEAD_RECORDS", "Key", "S15World", "SIGNER_NAMES", "VERIFIED", "copy_store",
    "dummy_env", "gate4_identity_json", "loc_dict", "make_keys", "probe_ops_source", "replay_json", "resolved_live_certification_json",
    "clock_probe_cases", "seed_s15_world", "signed_envelope", "store_names", "tamper_object", "timestamp_probe_cases", "validator_identity_json", "write_json",
]
