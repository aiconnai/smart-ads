"""Unit tests for the store-backed non-PR4 four-record effect proof verifier (real Ed25519 via openssl)."""
from __future__ import annotations

import ast
import base64
from collections.abc import Mapping
import copy
from dataclasses import dataclass
from pathlib import Path
import subprocess
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.storage import CellObjectStorePort
from tools.governance import p1 as gov_p1

_REPO = Path(__file__).resolve().parents[2]
_MODULE_PATH = _REPO / "src/smart_ads/application/non_pr4_effect_verification.py"
_TEST_PATH = Path(__file__).resolve()
_RUN_SCHEMA = "smart_ads/migration_run_context/v1"
_KEY_REG_SCHEMA = "smart_ads/key_authorization_registry/v1"
_ACTION, _SLOT = "shadow_mode_enable", "shadow_mode_effect_proof"
_RESULT_SCHEMA = "smart_ads/shadow_mode_activation_result/v1"
_NONCE = "nonce-shadow-0001"
_TIMES = {
    "issued": "2026-11-20T10:00:00Z", "valid_until": "2026-11-20T11:00:00Z", "reserved": "2026-11-20T10:01:00Z",
    "executed": "2026-11-20T10:02:00Z", "consumed": "2026-11-20T10:03:00Z", "verified": "2026-11-20T10:04:00Z",
}
_ROLES = ("authorization", "reservation", "execution", "consumption", "effect_proof")


def _expect(condition: bool, message: str = "expectation failed") -> None:
    if not condition:
        raise AssertionError(message)


@dataclass(frozen=True)
class _Key:
    pem: Path
    raw32: bytes
    key_id: str


class _Ed25519Verifier:
    """Real Ed25519 P1 verifier: domain-separated message, key registry membership, openssl verify."""

    def __init__(self, keys: Mapping[str, bytes]) -> None:
        self._keys = dict(keys)
        self.verified: list[str] = []

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        schema_id = envelope.get("$schema")
        if type(schema_id) is not str or ADR_P1_DOMAIN_PREFIXES.get(schema_id) != domain_prefix:
            raise ClosedValidationError(f"verifier: domain mismatch for {schema_id!r}")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        if integ.key_id not in store.get_json_artifact(integ.key_registry_snapshot_locator).get("keys", ()):
            raise ClosedValidationError("verifier: key not in registry snapshot")
        raw32 = self._keys.get(integ.key_id)
        if raw32 is None:
            raise ClosedValidationError("verifier: unknown key id")
        try:
            gov_p1.verify_envelope(copy.deepcopy(dict(envelope)), domain_prefix, raw32)
        except ValueError as exc:
            raise ClosedValidationError(f"verifier: {exc}") from None
        self.verified.append(schema_id)


def _gen_key(directory: Path, name: str) -> _Key:
    pem = directory / f"{name}.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
    raw32 = gov_p1.raw_public_key_from_pem(pem)
    return _Key(pem, raw32, gov_p1.key_id_for(raw32))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> tuple[_Key, _Key]:
    directory = tmp_path_factory.mktemp("non_pr4_keys")
    return _gen_key(directory, "a"), _gen_key(directory, "b")


@dataclass
class _World:
    store: InMemoryCellObjectStore
    key_reg: ArtifactLocator
    run_loc: ArtifactLocator
    key_a: _Key
    key_b: _Key

    @property
    def verifier(self) -> _Ed25519Verifier:
        return _Ed25519Verifier({self.key_a.key_id: self.key_a.raw32, self.key_b.key_id: self.key_b.raw32})

    def put(self, unsigned: Mapping[str, Any], *, key: _Key | None, bad_sig: bool = False, tamper: bool = False) -> ArtifactLocator:
        schema = str(unsigned["$schema"])
        if key is None:
            return self.store.put_json_artifact(schema, dict(unsigned))
        base = {**copy.deepcopy(dict(unsigned)), "integrity": P1Integrity(key.key_id, self.key_reg).to_dict()}
        signed = gov_p1.sign_envelope(base, ADR_P1_DOMAIN_PREFIXES[schema], key.pem)
        if bad_sig:
            signed["integrity"]["signature_base64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
        if tamper:
            signed[_ID_FIELD[schema]] = signed[_ID_FIELD[schema]] + "-tampered"
        return self.store.put_json_artifact(schema, signed)


_ID_FIELD = {
    AuthorizationReceipt.SCHEMA: "authorization_id", AuthorizationReservationRecord.SCHEMA: "reservation_id",
    ExecutionReceipt.SCHEMA: "execution_id", AuthorizationConsumptionRecord.SCHEMA: "consumption_id",
    EffectProof.SCHEMA: "effect_proof_id",
}


@pytest.fixture
def world(keys: tuple[_Key, _Key]) -> _World:
    store = InMemoryCellObjectStore()
    key_reg = store.put_json_artifact(_KEY_REG_SCHEMA, {"$schema": _KEY_REG_SCHEMA, "keys": sorted([keys[0].key_id, keys[1].key_id])})
    run_loc = store.put_json_artifact(_RUN_SCHEMA, {"$schema": _RUN_SCHEMA, "run_id": "run:non-pr4"})
    return _World(store, key_reg, run_loc, keys[0], keys[1])


def _subject(w: _World) -> dict[str, Any]:
    return {"subject_kind": "shadow_target", "migration_run_context_locator": w.run_loc.to_dict(), "target_ref": "target:shadow-1"}


def _result_loc() -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(_RESULT_SCHEMA, b'{"result":"shadow-enabled"}')


def _auth_doc(w: _World) -> dict[str, Any]:
    return {
        "$schema": AuthorizationReceipt.SCHEMA, "authorization_id": "auth:shadow-1", "migration_run_context_locator": w.run_loc.to_dict(),
        "action": _ACTION, "dag_slot": _SLOT, "subject": _subject(w), "parameters_digest": "sha256:" + "1" * 64,
        "predecessor_locators": [], "approving_principal_ref": "principal:operator", "issued_at_utc": _TIMES["issued"],
        "valid_until_utc": _TIMES["valid_until"], "single_use_nonce": _NONCE,
    }


def _resv_doc(w: _World, a: ArtifactLocator) -> dict[str, Any]:
    return {
        "$schema": AuthorizationReservationRecord.SCHEMA, "reservation_id": "resv:shadow-1", "migration_run_context_locator": w.run_loc.to_dict(),
        "authorization_locator": a.to_dict(), "authorization_receipt_digest": a.content_digest, "single_use_nonce": _NONCE,
        "action": _ACTION, "dag_slot": _SLOT, "subject": _subject(w), "reservation_status": "reserved",
        "in_doubt_reason": None, "reserved_at_utc": _TIMES["reserved"],
    }


def _exec_doc(w: _World, a: ArtifactLocator, r: ArtifactLocator) -> dict[str, Any]:
    return {
        "$schema": ExecutionReceipt.SCHEMA, "execution_id": "exec:shadow-1", "migration_run_context_locator": w.run_loc.to_dict(),
        "authorization_locator": a.to_dict(), "reservation_locator": r.to_dict(), "single_use_nonce": _NONCE,
        "action": _ACTION, "dag_slot": _SLOT, "subject": _subject(w), "execution_status": "succeeded",
        "action_result_locator": _result_loc().to_dict(), "executed_at_utc": _TIMES["executed"],
    }


def _cons_doc(w: _World, a: ArtifactLocator, r: ArtifactLocator, e: ArtifactLocator) -> dict[str, Any]:
    return {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, "consumption_id": "cons:shadow-1", "migration_run_context_locator": w.run_loc.to_dict(),
        "authorization_locator": a.to_dict(), "authorization_receipt_digest": a.content_digest, "reservation_locator": r.to_dict(),
        "execution_locator": e.to_dict(), "single_use_nonce": _NONCE, "action": _ACTION, "dag_slot": _SLOT,
        "consumption_status": "consumed", "consumed_at_utc": _TIMES["consumed"],
    }


def _proof_doc(w: _World, locs: Mapping[str, ArtifactLocator]) -> dict[str, Any]:
    return {
        "$schema": EffectProof.SCHEMA, "effect_proof_id": "proof:shadow-1", "migration_run_context_locator": w.run_loc.to_dict(),
        "action": _ACTION, "dag_slot": _SLOT, "authorization_locator": locs["authorization"].to_dict(),
        "reservation_locator": locs["reservation"].to_dict(), "execution_locator": locs["execution"].to_dict(),
        "consumption_locator": locs["consumption"].to_dict(), "action_result_locator": _result_loc().to_dict(),
        "verified_at_utc": _TIMES["verified"],
    }


def _apply(doc: dict[str, Any], patch: Mapping[str, Any] | None) -> dict[str, Any]:
    out = {**doc, **(patch or {})}
    return {k: v for k, v in out.items() if v is not _DROP}


_DROP = object()


def _build(
    w: _World, *, patches: Mapping[str, Mapping[str, Any]] | None = None, signers: Mapping[str, _Key | None] | None = None,
    bad_sig: str | None = None, tamper: str | None = None,
) -> ArtifactLocator:
    pt, sg = patches or {}, signers or {}
    locs: dict[str, ArtifactLocator] = {}

    def put(role: str, doc: dict[str, Any]) -> ArtifactLocator:
        locs[role] = w.put(_apply(doc, pt.get(role)), key=sg.get(role, w.key_a), bad_sig=bad_sig == role, tamper=tamper == role)
        return locs[role]

    a = put("authorization", _auth_doc(w))
    r = put("reservation", _resv_doc(w, a))
    e = put("execution", _exec_doc(w, a, r))
    put("consumption", _cons_doc(w, a, r, e))
    return put("effect_proof", _proof_doc(w, locs))


def _verify(w: _World, proof_loc: ArtifactLocator, **overrides: Any) -> tuple[dict[str, Any], dict[str, Any], ArtifactLocator]:
    kwargs: dict[str, Any] = {
        "store": w.store, "effect_proof_locator": proof_loc, "expected_action": _ACTION, "expected_dag_slot": _SLOT,
        "expected_result_schema": _RESULT_SCHEMA, "signature_verifier": w.verifier,
    }
    return verify_non_pr4_four_record_effect_proof(**{**kwargs, **overrides})


def test_happy_path_real_ed25519_chain_returns_proof_auth_and_result(world: _World) -> None:
    proof_loc = _build(world)
    seen: list[Mapping[str, Any]] = []
    verifier = world.verifier
    proof, auth, res_loc = _verify(
        world, proof_loc, expected_result_locator=_result_loc(), subject_validator=seen.append, signature_verifier=verifier,
        expected_key_ids={role: world.key_a.key_id for role in _ROLES},
    )
    _expect(proof["$schema"] == EffectProof.SCHEMA and proof["effect_proof_id"] == "proof:shadow-1")
    _expect(auth["$schema"] == AuthorizationReceipt.SCHEMA and auth["single_use_nonce"] == _NONCE)
    _expect(res_loc == _result_loc(), "result locator must be returned")
    _expect(seen == [auth["subject"]], "subject_validator must receive authorization subject")
    _expect(sorted(verifier.verified) == sorted(c.SCHEMA for c in (AuthorizationReceipt, AuthorizationReservationRecord, ExecutionReceipt, AuthorizationConsumptionRecord, EffectProof)))


def test_consumed_reservation_status_is_accepted(world: _World) -> None:
    proof_loc = _build(world, patches={"reservation": {"reservation_status": "consumed"}})
    _expect(_verify(world, proof_loc)[2] == _result_loc())


def test_unsigned_chain_accepted_only_when_require_signed_false(world: _World) -> None:
    proof_loc = _build(world, signers={role: None for role in _ROLES})
    _expect(_verify(world, proof_loc, signature_verifier=None, require_signed=False)[2] == _result_loc())
    with pytest.raises(ClosedValidationError):
        _verify(world, proof_loc)
    with pytest.raises(ClosedValidationError, match="key_id"):
        _verify(world, proof_loc, signature_verifier=None, require_signed=False, expected_key_ids={"execution": world.key_a.key_id})


def test_missing_verifier_rejected_when_require_signed(world: _World) -> None:
    with pytest.raises(ClosedValidationError, match="signature_verifier"):
        _verify(world, _build(world), signature_verifier=None)


@pytest.mark.parametrize("role", _ROLES)
def test_each_unsigned_record_rejected(world: _World, role: str) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, signers={role: None}))


@pytest.mark.parametrize("role", _ROLES)
def test_each_bad_signature_rejected(world: _World, role: str) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, bad_sig=role))


@pytest.mark.parametrize("role", ("authorization", "execution", "effect_proof"))
def test_content_digest_mismatch_rejected(world: _World, role: str) -> None:
    with pytest.raises(ClosedValidationError, match="content_digest|preimage"):
        _verify(world, _build(world, tamper=role))


def test_locator_digest_mismatch_rejected(world: _World) -> None:
    proof_loc = _build(world)
    forged = ArtifactLocator.from_digest(EffectProof.SCHEMA, "sha256:" + "9" * 64)
    with pytest.raises(ClosedValidationError):
        _verify(world, forged)
    with pytest.raises(ClosedValidationError):
        _verify(world, ArtifactLocator.for_canonical_bytes(AuthorizationReceipt.SCHEMA, b"{}"))
    _expect(_verify(world, proof_loc)[0]["effect_proof_id"] == "proof:shadow-1")


@pytest.mark.parametrize(("role", "patch"), [
    ("effect_proof", {"extra": 1}),
    ("authorization", {"extra": 1}),
    ("consumption", {"consumption_status": _DROP}),
    ("reservation", {"in_doubt_reason": _DROP}),
])
def test_extra_or_missing_core_keys_rejected(world: _World, role: str, patch: Mapping[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, patches={role: patch}))


def test_wrong_key_id_rejected_and_pinned_alternate_key_accepted(world: _World) -> None:
    proof_loc = _build(world, signers={"execution": world.key_b})
    _expect(_verify(world, proof_loc)[2] == _result_loc(), "both keys trusted without pinning")
    pinned = {role: world.key_a.key_id for role in _ROLES}
    with pytest.raises(ClosedValidationError, match="execution.integrity.key_id"):
        _verify(world, proof_loc, expected_key_ids=pinned)
    ok = _verify(world, proof_loc, expected_key_ids={**pinned, "execution": world.key_b.key_id})
    _expect(ok[2] == _result_loc())


@pytest.mark.parametrize("bad", [{"bogus_role": "key:ed25519:" + "a" * 64}, {"execution": "key:rsa:abc"}, ["execution"]])
def test_malformed_expected_key_ids_rejected(world: _World, bad: object) -> None:
    with pytest.raises(ClosedValidationError, match="expected_key_ids"):
        _verify(world, _build(world), expected_key_ids=bad)


def test_unknown_signer_key_rejected(world: _World, tmp_path: Path) -> None:
    rogue = _gen_key(tmp_path, "rogue")
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, signers={"consumption": rogue}))


@pytest.mark.parametrize("overrides", [
    {"expected_action": "cutover_execution"},
    {"expected_dag_slot": "cutover_effect_proof"},
    {"expected_result_schema": "smart_ads/cutover_execution_result/v1"},
    {"expected_result_locator": ArtifactLocator.for_canonical_bytes(_RESULT_SCHEMA, b'{"result":"other"}')},
    {"expected_action": "retention_release"},
    {"expected_result_locator": ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b"{}")},
    {"subject_validator": "not-callable"},
])
def test_slot_action_and_result_substitution_rejected(world: _World, overrides: Mapping[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world), **overrides)


def test_record_level_slot_and_action_substitution_rejected(world: _World) -> None:
    with pytest.raises(ClosedValidationError, match="dag_slot"):
        _verify(world, _build(world, patches={"execution": {"dag_slot": "cutover_effect_proof"}}))
    with pytest.raises(ClosedValidationError, match="action"):
        _verify(world, _build(world, patches={"consumption": {"action": "cutover_execution"}}))
    other_res = ArtifactLocator.for_canonical_bytes(_RESULT_SCHEMA, b'{"result":"other"}').to_dict()
    with pytest.raises(ClosedValidationError, match="chain mismatch"):
        _verify(world, _build(world, patches={"execution": {"action_result_locator": other_res}}))


def test_consumption_subject_rejected(world: _World) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, patches={"consumption": {"subject": _subject(world)}}))
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, patches={"consumption": {"subject": {**_subject(world), "target_ref": "target:x"}}}))


@pytest.mark.parametrize("role", ("reservation", "execution"))
def test_extra_subject_key_or_divergent_subject_rejected(world: _World, role: str) -> None:
    with pytest.raises(ClosedValidationError, match="JCS bytes diverge"):
        _verify(world, _build(world, patches={role: {"subject": {**_subject(world), "extra": True}}}))
    with pytest.raises(ClosedValidationError, match="JCS bytes diverge"):
        _verify(world, _build(world, patches={role: {"subject": {**_subject(world), "target_ref": "target:other"}}}))


def test_subject_run_context_mismatch_rejected(world: _World) -> None:
    other_run = ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b'{"run":"other"}').to_dict()
    subj = {**_subject(world), "migration_run_context_locator": other_run}
    patch = {"subject": subj}
    with pytest.raises(ClosedValidationError, match="run mismatch"):
        _verify(world, _build(world, patches={"authorization": patch, "reservation": patch, "execution": patch}))


def test_subject_validator_exception_propagates(world: _World) -> None:
    def reject(subject: Mapping[str, Any]) -> None:
        raise ClosedValidationError(f"subject rejected: {subject['subject_kind']}")

    with pytest.raises(ClosedValidationError, match="subject rejected: shadow_target"):
        _verify(world, _build(world), subject_validator=reject)


@pytest.mark.parametrize(("role", "patch"), [
    ("execution", {"single_use_nonce": "nonce-other"}),
    ("consumption", {"migration_run_context_locator": ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b'{"x":1}').to_dict()}),
    ("reservation", {"authorization_receipt_digest": "sha256:" + "2" * 64}),
    ("consumption", {"authorization_receipt_digest": "sha256:" + "2" * 64}),
    ("execution", {"reservation_locator": ArtifactLocator.for_canonical_bytes(AuthorizationReservationRecord.SCHEMA, b"{}").to_dict()}),
    ("consumption", {"execution_locator": ArtifactLocator.for_canonical_bytes(ExecutionReceipt.SCHEMA, b"{}").to_dict()}),
    ("reservation", {"reservation_status": "in_doubt", "in_doubt_reason": "ambiguous_external_effect"}),
    ("reservation", {"in_doubt_reason": "ambiguous_external_effect"}),
    ("execution", {"execution_status": "failed"}),
    ("consumption", {"consumption_status": "released"}),
])
def test_chain_link_and_status_violations_rejected(world: _World, role: str, patch: Mapping[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, patches={role: patch}))


@pytest.mark.parametrize(("role", "patch"), [
    ("reservation", {"reserved_at_utc": "2026-11-20T09:59:00Z"}),
    ("execution", {"executed_at_utc": "2026-11-20T10:00:30Z"}),
    ("consumption", {"consumed_at_utc": "2026-11-20T10:01:30Z"}),
    ("effect_proof", {"verified_at_utc": "2026-11-20T10:02:30Z"}),
    ("authorization", {"valid_until_utc": "2026-11-20T10:02:00Z"}),
    ("authorization", {"valid_until_utc": "2026-11-20T09:00:00Z"}),
])
def test_chronology_and_expiry_violations_rejected(world: _World, role: str, patch: Mapping[str, Any]) -> None:
    with pytest.raises(ClosedValidationError):
        _verify(world, _build(world, patches={role: patch}))


def test_key_registry_snapshot_mismatch_rejected(world: _World) -> None:
    alt_reg = world.store.put_json_artifact(_KEY_REG_SCHEMA, {"$schema": _KEY_REG_SCHEMA, "keys": [world.key_a.key_id]})
    alt = _World(world.store, alt_reg, world.run_loc, world.key_a, world.key_b)
    a = alt.put(_auth_doc(world), key=world.key_a)
    r = world.put(_resv_doc(world, a), key=world.key_a)
    e = world.put(_exec_doc(world, a, r), key=world.key_a)
    c = world.put(_cons_doc(world, a, r, e), key=world.key_a)
    p = world.put(_proof_doc(world, {"authorization": a, "reservation": r, "execution": e, "consumption": c}), key=world.key_a)
    with pytest.raises(ClosedValidationError, match="key_registry_snapshot_locator"):
        _verify(world, p)


def test_bad_inputs_rejected(world: _World) -> None:
    proof_loc = _build(world)
    with pytest.raises(ClosedValidationError):
        _verify(world, proof_loc, store=object())
    with pytest.raises(ClosedValidationError):
        _verify(world, proof_loc.to_dict())
    with pytest.raises(ClosedValidationError):
        _verify(world, proof_loc, require_signed=1)
    with pytest.raises(ClosedValidationError):
        _verify(world, proof_loc, expected_action=" shadow_mode_enable")


def _function_spans(tree: ast.AST) -> list[tuple[str, int]]:
    return [
        (node.name, (node.end_lineno or node.lineno) - node.lineno + 1)
        for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


@pytest.mark.parametrize("path", [_MODULE_PATH, _TEST_PATH])
def test_ast_budget_line_and_function_limits(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    _expect(len(source.splitlines()) <= 550, f"{path.name}: exceeds 550 lines")
    too_long = [(name, span) for name, span in _function_spans(ast.parse(source)) if span > 49]
    _expect(not too_long, f"{path.name}: functions over 49 lines: {too_long}")


def test_module_has_no_assert_and_exports_single_entrypoint() -> None:
    tree = ast.parse(_MODULE_PATH.read_text(encoding="utf-8"))
    _expect(not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), "module must not use assert")
    import smart_ads.application.non_pr4_effect_verification as mod

    _expect(mod.__all__ == ["verify_non_pr4_four_record_effect_proof"])
