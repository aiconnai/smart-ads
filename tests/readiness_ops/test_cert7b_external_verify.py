"""Full external 7B verification over the real-Ed25519 signed S15 world (both PR4 effect-proof chains)."""
from __future__ import annotations

import base64
import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops._signed_7b_world import RESULT_ROLES, anchor_check, build_signed_7b_world, seed_signed_base, sign_as
from tests.unit._s16_readiness_fixtures import _strip
from tools.governance import p1 as gov_p1
from tools.readiness_ops import cert7b_external_verify as ext
from tools.readiness_ops import cert7b_main
from tools.readiness_ops.cert7b_external_verify import (
    FULL_7B_STATUS,
    ExpectedReferenceDigests,
    External7BVerificationError,
    Full7BSubject,
    RegistryPinnedEd25519Verifier,
    verify_7b_externally,
)

role_keys, signed_base = world.role_keys, world.signed_base
_CERT_DOMAIN = ADR_P1_DOMAIN_PREFIXES[CERTIFICATION_7B_RECORD_SCHEMA]


@pytest.fixture(scope="module")
def w7b(signed_base: SimpleNamespace) -> SimpleNamespace:
    return build_signed_7b_world(signed_base)


def _verify(w: SimpleNamespace, **overrides: Any) -> Any:
    kwargs: dict[str, Any] = dict(store=w.store, signature_verifier=w.verifier, anchors=w.anchors, subject=w.subject,
                                  expected_fingerprint=w.fingerprint, expected_reference_digests=w.digests)
    kwargs.update(overrides)
    return verify_7b_externally(**kwargs)


def _resign_record(w: SimpleNamespace, mutate: Any, *, signer_role: str = "certification_7b_record") -> ArtifactLocator:
    body = copy.deepcopy(_strip(w.record))
    mutate(body)
    key = w.keys[signer_role]
    unsigned = {**body, "integrity": {"key_id": key.key_id, "key_registry_snapshot_locator": w.reg_loc.to_dict()}}
    return w.store.put_json_artifact(CERTIFICATION_7B_RECORD_SCHEMA, gov_p1.sign_envelope(unsigned, _CERT_DOMAIN, key.pem))


def _raises(stage: str, fn: Any) -> str:
    with pytest.raises(External7BVerificationError) as info:
        fn()
    assert str(info.value).startswith(f"cert7b_external[{stage}]"), str(info.value)
    return str(info.value)


def test_full_external_verification_passes_on_signed_world(w7b: SimpleNamespace) -> None:
    verdict = _verify(w7b)
    assert verdict.status == FULL_7B_STATUS and verdict.effect_authorized is False
    assert verdict.certification_fingerprint_digest == w7b.transition["certified_fingerprint_digest"]
    assert verdict.record_locator == w7b.subject.record_locator
    assert verdict.to_dict()["effect_authorized"] is False


def test_bad_ed25519_signature_on_record_is_rejected(w7b: SimpleNamespace) -> None:
    env = copy.deepcopy(w7b.record)
    sig = bytearray(base64.b64decode(env["integrity"]["signature_base64"]))
    sig[5] ^= 0x01
    env["integrity"]["signature_base64"] = base64.b64encode(bytes(sig)).decode("ascii")
    bad_loc = w7b.store.put_json_artifact(CERTIFICATION_7B_RECORD_SCHEMA, env)
    _raises("effect_proof_pair", lambda: _verify(w7b, subject=Full7BSubject(bad_loc, *(
        getattr(w7b.subject, k) for k in ("candidate_effect_proof_locator", "reference_effect_proof_locator", "migration_run_context_locator", "gate3_selection_locator")))))


@pytest.mark.parametrize("member", ExpectedReferenceDigests.KEYS)
def test_mismatched_external_wheel_binary_code_or_run_digest_is_rejected(w7b: SimpleNamespace, member: str) -> None:
    wrong = ExpectedReferenceDigests(**{**{k: getattr(w7b.digests, k) for k in ExpectedReferenceDigests.KEYS}, member: "sha256:" + "e" * 64})
    msg = _raises("external_digests", lambda: _verify(w7b, expected_reference_digests=wrong))
    assert member in msg


def test_swapped_or_missing_effect_proofs_are_rejected(w7b: SimpleNamespace) -> None:
    s = w7b.subject
    swapped = Full7BSubject(s.record_locator, s.reference_effect_proof_locator, s.candidate_effect_proof_locator, s.migration_run_context_locator, s.gate3_selection_locator)
    _raises("effect_proof_pair", lambda: _verify(w7b, subject=swapped))
    same = Full7BSubject(s.record_locator, s.candidate_effect_proof_locator, s.candidate_effect_proof_locator, s.migration_run_context_locator, s.gate3_selection_locator)
    _raises("effect_proof_pair", lambda: _verify(w7b, subject=same))
    ghost = ArtifactLocator.from_digest("smart_ads/effect_proof/v1", "sha256:" + "9" * 64)
    missing = Full7BSubject(s.record_locator, s.candidate_effect_proof_locator, ghost, s.migration_run_context_locator, s.gate3_selection_locator)
    _raises("effect_proof_pair", lambda: _verify(w7b, subject=missing))


@pytest.mark.parametrize("member", ["selected_meta_api_version", "parser_code_digest", "official_source_locators_digest", "reference_client_identity_digest"])
def test_fingerprint_tampering_is_rejected(w7b: SimpleNamespace, member: str) -> None:
    value = "v99.0" if member == "selected_meta_api_version" else "sha256:" + "f" * 64
    with pytest.raises(External7BVerificationError, match="fingerprint"):
        _verify(w7b, expected_fingerprint={**w7b.fingerprint, member: value})
    with pytest.raises(External7BVerificationError, match="expected_fingerprint"):
        _verify(w7b, expected_fingerprint={k: v for k, v in w7b.fingerprint.items() if k != member})


def test_record_resigned_by_legit_key_with_tampered_fingerprint_or_reconciliation_still_fails(w7b: SimpleNamespace) -> None:
    s = w7b.subject

    def _subject(loc: ArtifactLocator) -> Full7BSubject:
        return Full7BSubject(loc, s.candidate_effect_proof_locator, s.reference_effect_proof_locator, s.migration_run_context_locator, s.gate3_selection_locator)

    def tamper_fp(body: dict[str, Any]) -> None:
        for side in ("candidate_execution", "reference_execution"):
            body[side]["gate3_certification_fingerprint"]["adapter_code_digest"] = "sha256:" + "a" * 64

    msg = _raises("effect_proof_pair", lambda: _verify(w7b, subject=_subject(_resign_record(w7b, tamper_fp))))
    assert "fingerprint" in msg

    def tamper_retrieval(body: dict[str, Any]) -> None:
        at = body["candidate_execution"]["retrieved_at_utc"]
        body["candidate_execution"]["retrieved_at_utc"] = at[:17] + f"{(int(at[17:19]) + 1) % 60:02d}" + at[19:]

    # Internally consistent and correctly signed, but contradicts the store-resolved candidate result.
    _raises("recompute", lambda: _verify(w7b, subject=_subject(_resign_record(w7b, tamper_retrieval))))


def test_wrong_role_or_unpinned_signer_is_rejected(w7b: SimpleNamespace) -> None:
    s = w7b.subject
    loc = _resign_record(w7b, lambda _b: None, signer_role="candidate_execution")
    subject = Full7BSubject(loc, s.candidate_effect_proof_locator, s.reference_effect_proof_locator, s.migration_run_context_locator, s.gate3_selection_locator)
    _raises("effect_proof_pair", lambda: _verify(w7b, subject=subject))
    # Pin the wrong-role key: signature + pin pass, but the trusted registry denies the role/grant.
    pins = {**w7b.anchors.cert_7b_role_key_ids, "certification_7b_record": w7b.keys["candidate_execution"].key_id}
    anchors = replace(w7b.anchors, cert_7b_role_key_ids=pins)
    msg = _raises("registry_grants", lambda: _verify(w7b, subject=subject, anchors=anchors))
    assert "certification_7b_record" in msg
    with pytest.raises(External7BVerificationError, match="must pin exactly"):
        replace(w7b.anchors, role_key_ids={})


def _write_fs_store(w: SimpleNamespace, root: Path) -> Path:
    fs = FilesystemCellObjectStore(root / "store")
    for ref in w.store.iter_object_refs():
        fs.put_bytes(w.store.get_bytes(ref))
    return root / "store"


def _cli_params(w: SimpleNamespace, anchor_raw32: bytes) -> dict[str, Any]:
    s = w.subject
    return {
        "trust_anchor_public_key": {"public_key_base64": base64.b64encode(anchor_raw32).decode("ascii"),
                                    "public_key_sha256": "sha256:" + hashlib.sha256(anchor_raw32).hexdigest()},
        "trusted_key_registry_locator": w.reg_loc.to_dict(),
        "role_key_ids": dict(w.anchors.role_key_ids), "cert_7b_role_key_ids": dict(w.anchors.cert_7b_role_key_ids),
        "cert_7b_algorithm_digests": dict(w.anchors.cert_7b_algorithm_digests), "collection_result_roles": dict(w.anchors.collection_result_roles),
        "subject": {k: getattr(s, k).to_dict() for k in ("record_locator", "candidate_effect_proof_locator", "reference_effect_proof_locator",
                                                         "migration_run_context_locator", "gate3_selection_locator")},
        "expected_fingerprint": w.fingerprint,
        "expected_reference_digests": {k: getattr(w.digests, k) for k in ExpectedReferenceDigests.KEYS},
    }


def test_cli_verify_7b_full_uses_anchor_pinned_ed25519_and_fails_closed(w7b: SimpleNamespace, tmp_path: Path) -> None:
    store_dir = _write_fs_store(w7b, tmp_path)
    params_path, out_path = tmp_path / "params.json", tmp_path / "verdict.json"
    params_path.write_bytes(canonicalize_jcs(_cli_params(w7b, w7b.anchor_key.raw32)))
    assert cert7b_main(["verify-7b-full", "--store", str(store_dir), "--params", str(params_path), "--out", str(out_path)]) == 0
    verdict = json.loads(out_path.read_text(encoding="utf-8"))
    assert verdict["status"] == FULL_7B_STATUS and verdict["effect_authorized"] is False
    wrong_anchor = tmp_path / "wrong_anchor.json"
    wrong_anchor.write_bytes(canonicalize_jcs(_cli_params(w7b, w7b.keys["certification_7b_record"].raw32)))
    assert cert7b_main(["verify-7b-full", "--store", str(store_dir), "--params", str(wrong_anchor)]) == 2
    bad_digest = tmp_path / "bad_digest.json"
    params = _cli_params(w7b, w7b.anchor_key.raw32)
    params["expected_reference_digests"]["reference_workload_binary_digest"] = "sha256:" + "e" * 64
    bad_digest.write_bytes(canonicalize_jcs(params))
    assert cert7b_main(["verify-7b-full", "--store", str(store_dir), "--params", str(bad_digest)]) == 2
    assert cert7b_main(["verify-7b-full", "--store", str(tmp_path / "nope"), "--params", str(params_path)]) == 2
    leaked = tmp_path / "leak.json"
    leaked.write_bytes(canonicalize_jcs({**_cli_params(w7b, w7b.anchor_key.raw32), "private_key_pem": "x"}))
    assert cert7b_main(["verify-7b-full", "--store", str(store_dir), "--params", str(leaked)]) == 2


def test_registry_pinned_verifier_rejects_foreign_registry_and_untrusted_anchor(w7b: SimpleNamespace) -> None:
    raw = w7b.anchor_key.raw32
    anchor = {"public_key_base64": base64.b64encode(raw).decode("ascii"), "public_key_sha256": "sha256:" + hashlib.sha256(raw).hexdigest()}
    other_reg = ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "4" * 64)
    verifier = RegistryPinnedEd25519Verifier(trust_anchor_public_key=anchor, trusted_key_registry_locator=other_reg)
    with pytest.raises(External7BVerificationError, match="pinned key registry snapshot"):
        verifier.verify_p1_envelope_signature(envelope=w7b.record, domain_prefix=_CERT_DOMAIN, store=w7b.store)
    good = RegistryPinnedEd25519Verifier(trust_anchor_public_key=anchor, trusted_key_registry_locator=w7b.reg_loc)
    good.verify_p1_envelope_signature(envelope=w7b.record, domain_prefix=_CERT_DOMAIN, store=w7b.store)
    with pytest.raises(External7BVerificationError, match="domain prefix"):
        good.verify_p1_envelope_signature(envelope=w7b.record, domain_prefix="SMART-ADS:CLOCK:V1\n", store=w7b.store)
    with pytest.raises(External7BVerificationError, match="invalid trust anchor"):
        RegistryPinnedEd25519Verifier(trust_anchor_public_key={**anchor, "public_key_sha256": "sha256:" + "0" * 64}, trusted_key_registry_locator=w7b.reg_loc)


def test_fingerprint_stage_compares_all_eleven_members_even_when_digest_is_supplied(w7b: SimpleNamespace) -> None:
    """Defence in depth: a pair whose digest claims a match but whose members differ is still rejected."""
    from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
    from tools.readiness_ops.cert7b_external_verify import _check_fingerprint

    expected = Gate3CertificationFingerprintContract.from_dict(w7b.fingerprint)
    assert len(Gate3CertificationFingerprintContract.KEYS) == 11
    record = SimpleNamespace(
        candidate_execution=SimpleNamespace(gate3_certification_fingerprint=expected),
        reference_execution=SimpleNamespace(gate3_certification_fingerprint=expected),
    )
    pair = SimpleNamespace(record=record, fingerprint_digest=expected.digest())
    assert _check_fingerprint(pair, expected, expected) == expected.digest()  # type: ignore[arg-type]
    for member in Gate3CertificationFingerprintContract.KEYS:
        value = "v99.0" if member == "selected_meta_api_version" else ("scope:other" if member == "authorized_certification_scope" else "sha256:" + "f" * 64)
        drifted = Gate3CertificationFingerprintContract.from_dict({**w7b.fingerprint, member: value})
        with pytest.raises(External7BVerificationError, match=f"fingerprint.{member}: gate3_selection_receipt"):
            _check_fingerprint(pair, drifted, expected)  # type: ignore[arg-type]
    with pytest.raises(External7BVerificationError, match="digest recomputation mismatch"):
        _check_fingerprint(SimpleNamespace(record=record, fingerprint_digest="sha256:" + "0" * 64), expected, expected)  # type: ignore[arg-type]


# --- H4: every envelope of the chain needs a live grant, not only a valid signature -----------------------------------

SA = "smart_ads/"
_CAND, _REF = "provider_call_7b_candidate", "provider_call_7b_reference"
# label -> (registry entry whose grant is removed, removed {schema, action})
MISSING_ACTIONS: dict[str, tuple[str, str, str]] = {
    "certification_7b_record": ("certification_7b_record", "certification_7b_record/v1", "sign"),
    **{f"{side}_{name}": (signer or f"{side}_execution", schema, act) for side, act in (("candidate", _CAND), ("reference", _REF))
       for name, signer, schema in (
           ("effect_proof", "readiness_builder", "effect_proof/v1"), ("authorization", "readiness_authorizer", "authorization_receipt/v1"),
           ("reservation", "reservation_service", "authorization_reservation_record/v1"), ("execution", None, "execution_receipt/v1"),
           ("consumption", "consumption_ledger", "authorization_consumption_record/v1"))},
    "candidate_collection_result": ("upstream", "collection_result/v1", "sign"),
    "candidate_native_request_projection": ("candidate_execution", "native_request_projection/v1", "sign"),
    "reference_native_request_projection": ("reference_execution", "native_request_projection/v1", "sign"),
    "gate3_selection_receipt": ("gate3_selector", "gate3_selection_receipt/v1", "sign"),
    "gate3_evidence_packet": ("gate3_verifier", "gate3_evidence_packet/v1", "sign"),
    "gate3_freshness_profile": ("gate3_policy_owner", "gate3_freshness_profile/v1", "sign"),
    "git_artifact_provenance": ("git_provenance_verifier", "git_artifact_provenance/v1", "git_artifact_provenance_issue"),
    "admitted_collection": ("admission_runtime", "admitted_collection/v1", "sign"),
    "pipeboard_phase1_contract": ("provider_port_policy_owner", "pipeboard_phase1_contract/v1", "pipeboard_phase1_contract_issue"),
    "tolerance_profile": ("gate3_tolerance_authority", "tolerance_profile/v1", "sign"),
    "migration_run_context": ("trust_anchor", "migration_run_context/v1", "run_context_initialize"),
    "gate2_approval_receipt": ("delivery_decision_owner", "gate2_approval_receipt/v1", "gate2_approve"),
    "gate2_authority_policy": ("trust_anchor", "gate2_authority_policy/v1", "policy_issue"),
    "protected_merge_evidence": ("trust_anchor", "protected_merge_evidence/v1", "merge_evidence_issue"),
    "live_certification_transition": ("certification_transition_authority", "live_certification_transition/v1", "sign"),
    "live_certification_certificate": ("certification_transition_authority", "live_certification_certificate/v1", "sign"),
    "live_certification_head": ("certification_head_service", "live_certification_head/v1", "sign"),
}
# label -> (registry entry, signing instant of the first envelope of the chain that entry signs)
SIGNED_AT: dict[str, tuple[str, str]] = {
    "certification_7b_record": ("certification_7b_record", "2026-11-11T04:17:30Z"),  # no own timestamp: latest bound retrieval
    "candidate_effect_proof": ("readiness_builder", "2026-11-11T04:20:00Z"),
    "candidate_authorization": ("readiness_authorizer", "2026-11-11T04:00:00Z"),
    "candidate_reservation": ("reservation_service", "2026-11-11T04:10:00Z"),
    "candidate_execution": ("candidate_execution", "2026-11-11T04:14:00Z"),
    "reference_execution": ("reference_execution", "2026-11-11T04:16:00Z"),
    "candidate_consumption": ("consumption_ledger", "2026-11-11T04:14:30Z"),
    "candidate_collection_result": ("upstream", "2026-11-11T04:15:00Z"),
    "gate3_selection_receipt": ("gate3_selector", "2026-11-11T04:05:00Z"),
    "gate3_evidence_packet": ("gate3_verifier", "2026-11-11T04:05:00Z"),
    "gate3_freshness_profile": ("gate3_policy_owner", "2026-11-01T00:00:00Z"),
    "git_artifact_provenance": ("git_provenance_verifier", "2026-11-10T00:00:00Z"),
    "admitted_collection": ("admission_runtime", "2026-11-11T04:05:00Z"),
    "pipeboard_phase1_contract": ("provider_port_policy_owner", "2026-09-01T00:00:00Z"),  # timeless: registry issuance
    "tolerance_profile": ("gate3_tolerance_authority", "2026-09-01T00:00:00Z"),  # timeless: registry issuance
    "migration_run_context": ("trust_anchor", "2026-09-02T00:00:00Z"),
    "gate2_approval_receipt": ("delivery_decision_owner", "2026-09-01T12:00:00Z"),
    "live_certification_transition": ("certification_transition_authority", "2026-11-29T00:00:00Z"),
    "live_certification_head": ("certification_head_service", "2026-11-29T00:02:00Z"),
}


@pytest.fixture
def regrant(w7b: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Let the verifier observe the trusted registry with one entry edited (signatures stay valid)."""
    real = ext.load_trusted_registry

    def install(name: str, edit: Any) -> None:
        def load(*args: Any, **kwargs: Any) -> dict[str, Any]:
            doc = copy.deepcopy(real(*args, **kwargs))
            [entry] = [e for e in doc["entries"] if e["key_id"] == w7b.keys[name].key_id]
            edit(entry)
            return doc

        monkeypatch.setattr(ext, "load_trusted_registry", load)

    return install


def _with_head(w: SimpleNamespace) -> Full7BSubject:
    return replace(w.subject, live_certification_head_locator=w.head_loc)


def _denied(w: SimpleNamespace, label: str) -> str:
    stage = "live_certification_head" if label.startswith("live_certification") else "migration_run_context" if label in world.LINEAGE else "registry_grants"
    msg = _raises(stage, lambda: _verify(w, subject=_with_head(w)))
    assert msg.startswith(f"cert7b_external[{stage}]: {label}: "), msg
    return msg


@pytest.mark.parametrize("label", sorted(MISSING_ACTIONS))
def test_missing_schema_action_grant_is_rejected_for_every_envelope(w7b: SimpleNamespace, regrant: Any, label: str) -> None:
    name, schema, action = MISSING_ACTIONS[label]
    grant = {"schema": SA + schema, "action": action}

    def remove(entry: dict[str, Any]) -> None:
        assert grant in entry["allowed_actions"]
        entry["allowed_actions"] = [a for a in entry["allowed_actions"] if a != grant]

    regrant(name, remove)
    assert "signer lacks grant" in _denied(w7b, label)


@pytest.mark.parametrize("label", sorted(SIGNED_AT))
@pytest.mark.parametrize("defect", ["role", "revoked", "expired", "not_yet_valid", "duplicate"])
def test_wrong_role_lifecycle_or_validity_is_rejected_for_every_signer(
    w7b: SimpleNamespace, regrant: Any, monkeypatch: pytest.MonkeyPatch, label: str, defect: str,
) -> None:
    name, signed_at = SIGNED_AT[label]
    after = f"{signed_at[:17]}{int(signed_at[17:19]) + 1:02d}Z"
    edits = {
        "role": lambda e: e.update(role="cutover_executor"), "revoked": lambda e: e.update(lifecycle_state="revoked"),
        "expired": lambda e: e["validity"].update(until=signed_at), "not_yet_valid": lambda e: e["validity"].update({"from": after}),
    }
    if defect == "duplicate":
        real = ext.load_trusted_registry

        def load(*args: Any, **kwargs: Any) -> dict[str, Any]:
            doc = copy.deepcopy(real(*args, **kwargs))
            doc["entries"] += [e for e in doc["entries"] if e["key_id"] == w7b.keys[name].key_id]
            return doc

        monkeypatch.setattr(ext, "load_trusted_registry", load)
    else:
        regrant(name, edits[defect])
    expected = {"role": "is not an active", "revoked": "is not an active", "duplicate": "exactly one trusted registry entry"}
    assert expected.get(defect, "outside its validity interval") in _denied(w7b, label)


def test_collection_result_role_is_explicit_per_side_and_enforced(w7b: SimpleNamespace) -> None:
    for side in ("candidate", "reference"):
        anchors = replace(w7b.anchors, collection_result_roles={**RESULT_ROLES, side: "collection_executor"})
        msg = _raises("registry_grants", lambda a=anchors: _verify(w7b, anchors=a))
        assert f"{side}_collection_result: signer is not an active 'collection_executor' key" in msg
    for bad in ({}, {"candidate": "upstream"}, {**RESULT_ROLES, "operational": "upstream"}, {**RESULT_ROLES, "candidate": ""}):
        with pytest.raises(External7BVerificationError, match="collection_result_roles"):
            replace(w7b.anchors, collection_result_roles=bad)


def test_live_head_chain_is_verified_and_bound_to_the_subject(w7b: SimpleNamespace) -> None:
    verdict = _verify(w7b, subject=_with_head(w7b))
    assert verdict.live_certification_head_locator == w7b.head_loc and verdict.effect_authorized is False
    assert _verify(w7b).to_dict()["live_certification_head_locator"] is None
    head = w7b.store.get_json_artifact(w7b.head_loc)

    def head_with(**changes: Any) -> Full7BSubject:
        return replace(w7b.subject, live_certification_head_locator=w7b.store.put_json_artifact(
            head["$schema"], sign_as(w7b, {**head, **changes}, "certification_head_service")))

    ghost = ArtifactLocator.from_digest("smart_ads/live_certification_transition/v1", "sha256:" + "9" * 64).to_dict()
    for subject in (head_with(transition_locator=ghost), head_with(certified_fingerprint_digest="sha256:" + "f" * 64)):
        _raises("live_certification_head", lambda s=subject: _verify(w7b, subject=s))
    # Valid signature by another active registry key.
    forged = w7b.store.put_json_artifact(head["$schema"], sign_as(w7b, head, "certification_transition_authority"))
    msg = _raises("live_certification_head", lambda: _verify(w7b, subject=replace(w7b.subject, live_certification_head_locator=forged)))
    assert "live_certification_head: signer is not an active 'certification_head_service' key" in msg
    with pytest.raises(External7BVerificationError, match="subject.live_certification_head_locator"):
        replace(w7b.subject, live_certification_head_locator=w7b.run_loc)


def test_grants_come_from_the_really_signed_registry(role_keys: Any, tmp_path: Path) -> None:
    """No patched registry: a whole world signed under a registry whose reservation key lacks the reference action."""
    allowed = tuple((SA + "authorization_reservation_record/v1", a) for a in ("workload_identity_provision", "deployment_config_apply", _CAND))
    base = seed_signed_base(role_keys, tmp_path, action_overrides={"reservation_service": allowed})
    w = build_signed_7b_world(base)
    msg = _raises("registry_grants", lambda: _verify(w, registry_anchor_check=anchor_check(w)))
    assert f"reference_reservation: signer lacks grant {{schema: '{SA}authorization_reservation_record/v1', action: '{_REF}'}}" in msg


@pytest.mark.parametrize("role", ["gate3_selector", "gate3_verifier", "gate3_policy_owner", "gate3_tolerance_authority", "admission_runtime"])
def test_active_key_without_its_gate3_grant_fails_although_every_signature_is_valid(role_keys: Any, tmp_path: Path, role: str) -> None:
    """The reviewed defect, with no patched registry: valid P1 signatures, active key, wrong grant."""
    w = build_signed_7b_world(seed_signed_base(role_keys, tmp_path, action_overrides={role: ((SA + "clock_attestation/v1", "sign"),)}))
    schema = world.DEDICATED_ROLES[role]
    msg = _raises("registry_grants", lambda: _verify(w, registry_anchor_check=anchor_check(w)))
    assert f"{schema.split('/')[1]}: signer lacks grant {{schema: '{schema}', action: 'sign'}}" in msg


def test_every_resolved_envelope_is_grant_checked_and_unprofiled_schemas_fail_closed(w7b: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[ext._RecordingVerifier] = []
    monkeypatch.setattr(ext, "_RecordingVerifier", type("_Spy", (ext._RecordingVerifier,), {
        "__init__": lambda self, inner: (super(type(self), self).__init__(inner), built.append(self))[0]}))
    real, checked = ext.check_registry_grant, set()

    def spy(registry: Any, envelope: Any, **kwargs: Any) -> None:
        checked.add(canonicalize_jcs(dict(envelope)))
        real(registry, envelope, **kwargs)

    monkeypatch.setattr(ext, "check_registry_grant", spy)
    _verify(w7b, subject=_with_head(w7b))
    [recorder] = built
    assert set(recorder.resolved) == checked
    resolved = {env["$schema"] for env in recorder.resolved.values()}
    assert {SA + schema for _, schema, _ in MISSING_ACTIONS.values()} == resolved
    monkeypatch.setattr(ext, "RESOLVED_GRANTS", {k: v for k, v in ext.RESOLVED_GRANTS.items() if "tolerance_profile" not in k})
    assert "resolved envelope has no registry grant profile" in _raises("registry_grants", lambda: _verify(w7b))


@pytest.mark.parametrize("exc_type", [RuntimeError, OSError, ValueError, KeyError, External7BVerificationError])
def test_injected_callback_exceptions_never_leak(w7b: SimpleNamespace, exc_type: type[Exception]) -> None:
    """M11: the registry anchor callback may raise anything."""
    secret = "hsm://slot/7 pin=1234"

    def leak(*_a: Any, **_k: Any) -> Any:
        raise exc_type(secret)

    msg = _raises("trusted_registry", lambda: _verify(w7b, registry_anchor_check=leak))
    assert msg == "cert7b_external[trusted_registry]: trusted_key_registry: trust anchor check failed"
    with pytest.raises(External7BVerificationError) as err:
        ext.load_trusted_registry(w7b.store, w7b.reg_loc, anchor_check=leak)
    assert secret not in str(err.value) and err.value.__cause__ is None and err.value.__suppress_context__


def test_cli_subject_accepts_the_optional_head_and_nothing_else(w7b: SimpleNamespace, tmp_path: Path) -> None:
    store_dir, params = _write_fs_store(w7b, tmp_path), _cli_params(w7b, w7b.anchor_key.raw32)
    params["subject"]["live_certification_head_locator"] = w7b.head_loc.to_dict()
    assert ext.run_full_verification_cli(params, store_dir=str(store_dir))["live_certification_head_locator"] == w7b.head_loc.to_dict()
    for mutate in (lambda p: p["subject"].update(extra=w7b.head_loc.to_dict()), lambda p: p.pop("collection_result_roles")):
        bad = copy.deepcopy(params)
        mutate(bad)
        with pytest.raises(External7BVerificationError, match="expected exactly"):
            ext.run_full_verification_cli(bad, store_dir=str(store_dir))
