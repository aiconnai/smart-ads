"""``verify-7b-full`` over the migration run context, its Gate-2 evidence and the registry epochs that signed them."""
from __future__ import annotations

import base64
from collections.abc import Callable
import copy
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts import ArtifactLocator, ClosedValidationError, canonicalize_jcs
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops._signed_7b_world import (
    LINEAGE,
    anchor_check,
    build_signed_7b_world,
    drop_blob,
    genesis_entries,
    lineage_locators,
    put_registry,
    registry_entries,
    relink_run,
    seed_signed_base,
)
from tests.readiness_ops.test_cert7b_external_verify import _cli_params, _write_fs_store
from tools.readiness_ops import cert7b_cli, cert7b_main
from tools.readiness_ops import cert7b_external_verify as ext
from tools.readiness_ops.cert7b_external_verify import (
    FULL_7B_STATUS,
    External7BVerificationError,
    RegistryPinnedEd25519Verifier,
    verify_7b_externally,
)
from tools.readiness_ops.cert7b_run_lineage import MERGE_SCHEMA, RunLineage, check_registry_chain, check_run_context

role_keys, signed_base = world.role_keys, world.signed_base
GOVERNANCE = Path(__file__).resolve().parents[2] / "docs" / "governance"
STAGE = "cert7b_external[migration_run_context]: "
SECRET_PATH = "/private/tmp/secret/path"


@pytest.fixture(scope="module")
def historical_base(role_keys: dict[str, Any], tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    return seed_signed_base(role_keys, tmp_path_factory.mktemp("historical_7b_base"), historical=True)


@pytest.fixture
def w7b(signed_base: SimpleNamespace) -> SimpleNamespace:
    return build_signed_7b_world(signed_base)


@pytest.fixture
def hist(historical_base: SimpleNamespace) -> SimpleNamespace:
    return build_signed_7b_world(historical_base)


def _verify(w: SimpleNamespace, run: ArtifactLocator | None = None, **overrides: Any) -> Any:
    subject = w.subject if run is None else replace(w.subject, migration_run_context_locator=run)
    kwargs: dict[str, Any] = dict(store=w.store, signature_verifier=w.verifier, anchors=w.anchors, subject=subject, expected_fingerprint=w.fingerprint,
                                  expected_reference_digests=w.digests, registry_anchor_check=anchor_check(w))
    return verify_7b_externally(**{**kwargs, **overrides})


def _refused(w: SimpleNamespace, run: ArtifactLocator | None = None, **overrides: Any) -> str:
    with pytest.raises(External7BVerificationError) as info:
        _verify(w, run, **overrides)
    assert str(info.value).startswith(STAGE), str(info.value)
    return str(info.value).removeprefix(STAGE)


def _flip_signature(doc: dict[str, Any]) -> None:
    sig = bytearray(base64.b64decode(doc["integrity"]["signature_base64"]))
    sig[5] ^= 0x01
    doc["integrity"]["signature_base64"] = base64.b64encode(bytes(sig)).decode("ascii")


# --- one registry epoch ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", LINEAGE)
def test_missing_or_corrupted_lineage_document_is_rejected(w7b: SimpleNamespace, name: str) -> None:
    loc = lineage_locators(w7b)[name]
    w7b.store._blobs[loc.object_ref] = w7b.store._blobs[loc.object_ref].replace(b"smart", b"smarT", 1)
    assert _refused(w7b) == "object_store: get_json_artifact failed (ClosedValidationError)"
    drop_blob(w7b, loc)
    assert _refused(w7b) == "object_store: get_json_artifact failed (ClosedValidationError)"


@pytest.mark.parametrize("name", LINEAGE)
def test_tampered_or_wrongly_signed_lineage_document_is_rejected(w7b: SimpleNamespace, name: str) -> None:
    assert "P1 signature verification failed" in _refused(w7b, relink_run(w7b, name, post=_flip_signature))
    # A valid signature by another active key of the trusted registry.
    other = "trust_anchor" if name == "gate2_approval_receipt" else "delivery_decision_owner"
    assert f"{name}: signer is not an active" in _refused(w7b, relink_run(w7b, name, role=other))
    unsigned = relink_run(w7b, name, post=lambda doc: doc["integrity"].pop("signature_base64"))
    assert _refused(w7b, unsigned)


@pytest.mark.parametrize(("name", "action"), [("migration_run_context", "run_context_initialize"), ("gate2_authority_policy", "policy_issue")])
def test_really_signed_registry_without_the_grant_is_rejected(role_keys: dict[str, Any], tmp_path: Path, name: str, action: str) -> None:
    """No patched registry: every signature is valid and the trust anchor key is active, only the grant is missing."""
    [entry] = [e for e in registry_entries(role_keys) if e["key_id"] == role_keys["trust_anchor"].key_id]
    allowed = tuple((a["schema"], a["action"]) for a in entry["allowed_actions"] if a["action"] != action)
    w = build_signed_7b_world(seed_signed_base(role_keys, tmp_path, action_overrides={"trust_anchor": allowed}))
    assert _refused(w) == f"{name}: signer lacks grant {{schema: 'smart_ads/{name}/v1', action: '{action}'}}"


def test_relinked_lineage_is_valid_until_its_documents_disagree(w7b: SimpleNamespace) -> None:
    """Control: an untouched relinked lineage passes this stage and only then fails as another run than the record's."""
    with pytest.raises(External7BVerificationError, match=r"cert7b_external\[effect_proof_pair\]"):
        _verify(w7b, relink_run(w7b, "migration_run_context", edit=lambda d: d.update(run_id="run:another-01")))
    other_sha = "7" * 40
    cases: tuple[tuple[str, Callable[[dict[str, Any]], Any], str], ...] = (
        ("gate2_approval_receipt", lambda d: d.update(approval_status="rejected"), "approval_status"),
        ("gate2_approval_receipt", lambda d: d.update(approved_at_utc="2026-09-02T00:00:01Z"), "approval_status"),
        ("gate2_approval_receipt", lambda d: d.update(protected_merge_sha=other_sha), "protected_merge_sha"),
        ("gate2_approval_receipt", lambda d: d["approved_adr_git_identity"].update(git_blob_oid=other_sha), "approved_adr_git_identity"),
        ("gate2_approval_receipt", lambda d: d["legacy_source_identity"].update(commit_sha=other_sha), "legacy_source_identity"),
        ("gate2_approval_receipt", lambda d: d.update(approver_principal_ref="principal:someone"), "approver_principal_ref"),
        ("gate2_authority_policy", lambda d: d.update(designated_principals=["principal:someone"]), "approver_principal_ref"),
        ("gate2_authority_policy", lambda d: d.update(repository="aiconnai/other"), "repository"),
        ("gate2_authority_policy", lambda d: d.update(protected_ref="refs/heads/dev"), "protected_ref"),
        ("protected_merge_evidence", lambda d: d.update(protected_merge_sha=other_sha), "protected_merge_sha"),
        ("protected_merge_evidence", lambda d: d["branch_protection_policy"].update(digest="sha256:" + "0" * 64), "branch_protection_policy"),
    )
    for name, edit, member in cases:
        assert _refused(w7b, relink_run(w7b, name, edit=edit)).startswith(f"gate2_lineage.{member}: "), (name, member)
    assert _refused(w7b, relink_run(w7b, "gate2_authority_policy", edit=lambda d: d.update(note="x")))


def test_gate2_signer_must_be_the_approving_principal(role_keys: dict[str, Any], w7b: SimpleNamespace) -> None:
    """The approver named in the receipt is not self-declared: the signing key's registry entry names the same principal."""
    entries = registry_entries(role_keys)
    for entry in entries:
        entry["principal"] = "principal:test-ops"
    loc = put_registry(w7b.store, w7b.anchor_key, entries, epoch=1, issued_at_utc="2026-09-01T00:00:00Z")
    run = relink_run(w7b, "gate2_authority_policy", all_under=loc)
    anchors = replace(w7b.anchors, trusted_key_registry_locator=loc)
    assert _refused(w7b, run, anchors=anchors).startswith("gate2_lineage.approver_principal_ref: ")


# --- Gate-2 merge evidence: CI and exact-head review ------------------------------------------------------------------


def _recorded_evidence(doc: dict[str, Any]) -> None:
    """Give the world's merge evidence the members of the one really committed under ``docs/governance``."""
    [real] = [raw for path in (GOVERNANCE / "cell-objects" / "sha256").glob("*.json")
              if (raw := json.loads(path.read_text(encoding="utf-8"))).get("$schema") == MERGE_SCHEMA]
    doc.update({name: real[name] for name in ("reviewed_head_sha", "required_ci_results", "exact_head_review_evidence")})
    doc["required_ci_results"][0]["completed_at"] = "2026-09-01T12:00:00Z"  # the world's Gate-2 approval instant


def _passes_run_context(w: SimpleNamespace, run: ArtifactLocator) -> None:
    """The run passes its own stage; unless it is the one the record binds, verification then fails at the next."""
    if run == w.run_loc:
        assert _verify(w, run).status == FULL_7B_STATUS
        return
    with pytest.raises(External7BVerificationError, match=r"cert7b_external\[effect_proof_pair\]"):
        _verify(w, run)


CI, REVIEW, OTHER_SHA = "required_ci_results", "exact_head_review_evidence", "7" * 40
# (recorded form?, list, changed members of its first entry, refusal)
BAD_MERGE_ENTRIES: tuple[tuple[bool, str, dict[str, Any], str], ...] = (
    (False, CI, {"status": "failure"}, "CI check did not pass"),
    (False, CI, {"status": "skipped"}, "CI check did not pass"),
    (False, CI, {"status": True}, "expected str"),
    (False, REVIEW, {"reviewed_head_sha": OTHER_SHA}, "reviewed_head_sha mismatch"),
    (False, REVIEW, {"state": "CHANGES_REQUESTED"}, "review not approved"),
    (False, REVIEW, {"reviewer": "principal:someone"}, "no approving reviewer is a designated principal"),
    (True, CI, {"result": "failure"}, "CI check did not pass"),
    (True, CI, {"result": "cancelled"}, "CI check did not pass"),
    (True, CI, {"head_sha": OTHER_SHA}, "CI ran on another commit than the reviewed head"),
    (True, CI, {"completed_at": "2026-09-01T12:00:01Z"}, "CI completed after the Gate-2 approval"),
    (True, CI, {"check_run_id": 0}, "check_run_id"),
    (True, CI, {"extra": 1}, "required_ci_results[0]"),
    (True, REVIEW, {"sha": OTHER_SHA}, "reviewed_head_sha mismatch"),
    (True, REVIEW, {"verdict": "APPROVE 1 blocking / 0 non-blocking"}, "not an approval"),
    (True, REVIEW, {"verdict": "REQUEST_CHANGES 0 blocking / 0 non-blocking"}, "not an approval"),
    (True, REVIEW, {"verdict": None}, "not an approval"),
    (True, REVIEW, {"evidence_sha256": "sha256:short"}, "evidence_sha256"),
    (True, REVIEW, {"reviewer": "principal:someone"}, "no approving reviewer is a designated principal"),
)


@pytest.mark.parametrize(("recorded", "member", "changes", "refusal"), BAD_MERGE_ENTRIES)
def test_failed_ci_or_unapproved_head_is_rejected(
    w7b: SimpleNamespace, recorded: bool, member: str, changes: dict[str, Any], refusal: str,
) -> None:
    """The evidence is correctly signed and granted; only what it says about the merge is wrong."""

    def edit(doc: dict[str, Any], **changed: Any) -> None:
        if recorded:
            _recorded_evidence(doc)
        doc[member][0].update(changed)

    _passes_run_context(w7b, relink_run(w7b, "protected_merge_evidence", edit=edit))
    assert refusal in _refused(w7b, relink_run(w7b, "protected_merge_evidence", edit=lambda doc: edit(doc, **changes)))


def test_substituted_authority_digest_for_applied_policy_is_rejected(w7b: SimpleNamespace) -> None:
    policy_loc = lineage_locators(w7b)["gate2_authority_policy"]

    def subst(doc: dict[str, Any]) -> None:
        doc["branch_protection_policy"] = {
            "locator": policy_loc.to_dict(),
            "digest": policy_loc.content_digest,
        }

    assert "branch_protection_policy" in _refused(w7b, relink_run(w7b, "protected_merge_evidence", edit=subst))


def test_every_ci_check_and_review_counts(w7b: SimpleNamespace) -> None:
    def refused(edit: Callable[[dict[str, Any]], Any], name: str = "protected_merge_evidence") -> str:
        return _refused(w7b, relink_run(w7b, name, edit=edit))

    def recorded_review_only(doc: dict[str, Any]) -> None:
        ci = doc[CI]
        _recorded_evidence(doc)
        doc[CI] = ci

    for member in (CI, REVIEW):
        assert "expected non-empty list" in refused(lambda d, m=member: d.update({m: []}))
        assert "expected non-empty list" in refused(lambda d, m=member: d.update({m: None}))
    assert "required_ci_results[1]: CI check did not pass" in refused(lambda d: d[CI].append({"check": "lint", "status": "failure"}))
    stale = {"reviewer": "principal:other", "reviewed_head_sha": OTHER_SHA, "state": "APPROVED"}
    assert "exact_head_review_evidence[1]: reviewed_head_sha mismatch" in refused(lambda d: d[REVIEW].append(stale))
    assert "exact_head_review_evidence[0]" in refused(recorded_review_only)
    assert "names the pull request head" in refused(lambda d: d.update(reviewed_head_sha=d["protected_merge_sha"]))
    assert "reviewed_head_sha: expected 40" in refused(lambda d: d.update(reviewed_head_sha="main"))
    assert "pr_number" in refused(lambda d: d.update(pr_number=0))
    for principals in (["principal:ronaldo", "principal:a"], ["principal:ronaldo", "principal:ronaldo"]):
        assert "designated_principals" in refused(lambda d, p=principals: d.update(designated_principals=p), "gate2_authority_policy")
    # A second reviewer at the exact head needs no designation while a designated principal also approved it.
    extra = lambda d: d[REVIEW].insert(0, {**d[REVIEW][0], "reviewer": "principal:other"})  # noqa: E731
    _passes_run_context(w7b, relink_run(w7b, "protected_merge_evidence", edit=extra))


# --- predecessor registry epochs -------------------------------------------------------------------------------------


def _pinned(w: SimpleNamespace) -> dict[str, Any]:
    """The verifier and anchor check ``verify-7b-full`` installs: pinned to the trusted registry snapshot only."""
    params = _cli_params(w, w.anchor_key.raw32)
    verifier = RegistryPinnedEd25519Verifier(trust_anchor_public_key=params["trust_anchor_public_key"], trusted_key_registry_locator=w.reg_loc)
    return dict(signature_verifier=verifier, registry_anchor_check=verifier.verify_registry_anchor)


def test_run_context_signed_under_continuous_predecessor_epochs_passes(hist: SimpleNamespace, tmp_path: Path) -> None:
    epochs = {name: hist.store.get_json_artifact(world.loc_of(hist.store.get_json_artifact(loc)["integrity"], "key_registry_snapshot_locator"))["epoch"]
              for name, loc in lineage_locators(hist).items()}
    assert epochs == {**dict.fromkeys(LINEAGE, 1), "migration_run_context": 2}
    assert hist.store.get_json_artifact(hist.reg_loc)["epoch"] == 3
    for overrides in ({}, _pinned(hist)):
        verdict = _verify(hist, **overrides)
        assert verdict.status == FULL_7B_STATUS and verdict.effect_authorized is False
    assert "registry_anchor_check is required" in _refused(hist, registry_anchor_check=None)
    params_path = tmp_path / "params.json"
    params_path.write_bytes(canonicalize_jcs(_cli_params(hist, hist.anchor_key.raw32)))
    assert cert7b_main(["verify-7b-full", "--store", str(_write_fs_store(hist, tmp_path)), "--params", str(params_path)]) == 0


@pytest.mark.parametrize("name", LINEAGE)
def test_historical_lineage_still_needs_its_document_and_signature(hist: SimpleNamespace, name: str) -> None:
    old = world.loc_of(hist.store.get_json_artifact(lineage_locators(hist)[name])["integrity"], "key_registry_snapshot_locator")
    flipped = relink_run(hist, name, post=_flip_signature)
    assert "Ed25519 P1 signature verification failed" in _refused(hist, flipped, **_pinned(hist))
    drop_blob(hist, old)
    assert _refused(hist) == "object_store: get_json_artifact failed (ClosedValidationError)"


def _edited(entries: list[dict[str, Any]], **changes: Any) -> list[dict[str, Any]]:
    return [{**entries[0], **changes}, *entries[1:]]


# label -> (changes to the predecessor entries, changes to its top-level members, refusal)
BROKEN_PREDECESSORS: dict[str, tuple[Callable[[list[dict[str, Any]], Any], list[dict[str, Any]]], dict[str, Any], str]] = {
    "same_epoch": (lambda e, _k: e, dict(epoch=3), "epoch must be lower"),
    "later_epoch": (lambda e, _k: e, dict(epoch=4), "epoch must be lower"),
    "boolean_epoch": (lambda e, _k: e, dict(epoch=True), "epoch must be lower"),
    "issued_later": (lambda e, _k: e, dict(issued_at_utc="2026-10-01T00:00:01Z"), "issued after the trusted key registry"),
    "other_anchor_id": (lambda e, _k: e, dict(trust_anchor_id="anchor:other"), "trust anchor differs"),
    "altered_role": (lambda e, _k: _edited(e, role="operator"), {}, "not carried forward unchanged"),
    "altered_validity": (lambda e, _k: _edited(e, validity={"from": "2025-01-01T00:00:00Z", "until": "2029-01-01T00:00:00Z"}), {}, "not carried forward unchanged"),
    "altered_lifecycle": (lambda e, _k: _edited(e, lifecycle_state="revoked"), {}, "not carried forward unchanged"),
    "dropped_action": (lambda e, _k: _edited(e, allowed_actions=[*e[0]["allowed_actions"], {"schema": "smart_ads/x/v1", "action": "x"}]), {}, "not carried forward unchanged"),
    "dropped_key": (lambda e, _k: [*e, {**e[0], "key_id": "key:ed25519:" + "0" * 64}], {}, "not carried forward unchanged"),
    "malformed_entry": (lambda e, _k: [*e, "not-an-entry"], {}, "not carried forward unchanged"),
    "no_run_grant": (lambda e, k: genesis_entries(e, k, "run_context_initialize"), {}, "signer lacks grant"),
}


@pytest.mark.parametrize("label", sorted(BROKEN_PREDECESSORS))
def test_discontinuous_predecessor_registry_fails_closed(hist: SimpleNamespace, label: str) -> None:
    """Each snapshot is really signed by the trust anchor and really signs the run context."""
    edit, changes, refusal = BROKEN_PREDECESSORS[label]
    entries = genesis_entries(hist.store.get_json_artifact(hist.reg_loc)["entries"], hist.keys)
    members = {"epoch": 2, "issued_at_utc": "2026-09-01T18:00:00Z", **changes}
    old = put_registry(hist.store, hist.anchor_key, edit(entries, hist.keys), **members)
    assert refusal in _refused(hist, relink_run(hist, "migration_run_context", under=old))


def test_two_distinct_snapshots_of_one_epoch_are_rejected(hist: SimpleNamespace) -> None:
    """Both are signed by the trust anchor and each continues into the trusted registry on its own."""
    tip = hist.store.get_json_artifact(hist.reg_loc)
    entries = genesis_entries(tip["entries"], hist.keys, "run_context_initialize")
    twin = put_registry(hist.store, hist.anchor_key, entries, epoch=1, issued_at_utc="2026-09-01T06:00:00Z")
    check_registry_chain([hist.store.get_json_artifact(twin)], tip)
    _passes_run_context(hist, relink_run(hist, "protected_merge_evidence"))
    for overrides in ({}, _pinned(hist)):
        run = relink_run(hist, "protected_merge_evidence", under=twin)
        assert _refused(hist, run, **overrides) == "predecessor_key_registry: two distinct snapshots share epoch 1"


def test_duplicate_key_id_in_oldest_snapshot_cannot_hide_dropped_grant(hist: SimpleNamespace) -> None:
    tip = hist.store.get_json_artifact(hist.reg_loc)
    base_entries = genesis_entries(tip["entries"], hist.keys, "run_context_initialize")
    extra_kid = hist.keys["delivery_decision_owner"].key_id
    spoiled = copy.deepcopy(base_entries)
    dropped_entry = next(copy.deepcopy(e) for e in spoiled if e["key_id"] == extra_kid)
    dropped_entry["allowed_actions"] = [{"schema": "smart_ads/unrelated_dummy/v1", "action": "sign"}]
    spoiled.append(dropped_entry)
    bad_epoch1 = put_registry(hist.store, hist.anchor_key, spoiled, epoch=1, issued_at_utc="2026-09-01T00:00:00Z")
    run = relink_run(hist, "protected_merge_evidence", under=bad_epoch1)
    assert "duplicate or malformed key_id" in _refused(hist, run)


# label -> (entries of the epoch-2 snapshot built from the genesis ones, its issuance, refusal)
BROKEN_INTERMEDIATES: dict[str, tuple[Callable[[list[dict[str, Any]], str], list[dict[str, Any]]], str, str]] = {
    "dropped_key": (lambda e, gate2: [x for x in e if x["key_id"] != gate2], "2026-09-01T18:00:00Z", "not carried forward unchanged into the next"),
    "withdrawn_action": (lambda e, gate2: [{**x, "allowed_actions": []} if x["key_id"] == gate2 else x for x in e],
                         "2026-09-01T18:00:00Z", "not carried forward unchanged into the next"),
    "issued_before_epoch_1": (lambda e, _gate2: e, "2026-08-31T00:00:00Z", "issued after the next referenced epoch"),
}


@pytest.mark.parametrize("label", sorted(BROKEN_INTERMEDIATES))
def test_intermediate_epoch_must_continue_the_earlier_one(hist: SimpleNamespace, label: str) -> None:
    """Epoch 2 agrees with the trusted epoch 3, and so does epoch 1, but epoch 2 does not continue epoch 1."""
    edit, issued, refusal = BROKEN_INTERMEDIATES[label]
    tip = hist.store.get_json_artifact(hist.reg_loc)
    entries = edit(genesis_entries(tip["entries"], hist.keys), hist.keys["delivery_decision_owner"].key_id)
    epoch2 = put_registry(hist.store, hist.anchor_key, entries, epoch=2, issued_at_utc=issued)
    epoch1 = world.loc_of(hist.store.get_json_artifact(lineage_locators(hist)["gate2_approval_receipt"])["integrity"], "key_registry_snapshot_locator")
    for alone in (epoch1, epoch2):
        check_registry_chain([hist.store.get_json_artifact(alone)], tip)
    assert refusal in _refused(hist, relink_run(hist, "migration_run_context", under=epoch2))


def test_predecessor_registry_of_another_anchor_fails_closed(hist: SimpleNamespace) -> None:
    entries = genesis_entries(hist.store.get_json_artifact(hist.reg_loc)["entries"], hist.keys)
    forged = put_registry(hist.store, hist.keys["upstream"], entries, epoch=2, issued_at_utc="2026-09-01T18:00:00Z")
    run = relink_run(hist, "migration_run_context", under=forged)
    for overrides in ({}, _pinned(hist)):
        assert _refused(hist, run, **overrides) == "predecessor_key_registry: trust anchor check failed"
    # Even an anchor check that accepts everything cannot switch to another anchor key.
    assert "trust anchor differs" in _refused(hist, run, registry_anchor_check=lambda _doc: None)


def test_predecessor_epochs_are_only_accepted_for_the_run_lineage(hist: SimpleNamespace) -> None:
    epoch2 = world.loc_of(hist.store.get_json_artifact(hist.run_loc)["integrity"], "key_registry_snapshot_locator")
    record = world.sign_as(hist, hist.record, "certification_7b_record", under=epoch2)
    subject = replace(hist.subject, record_locator=hist.store.put_json_artifact(record["$schema"], record))
    with pytest.raises(External7BVerificationError, match=r"cert7b_external\[effect_proof_pair\]"):
        _verify(hist, subject=subject)


def test_real_governance_run_context_verifies_under_the_current_registry_epoch() -> None:
    """The ratified artifacts: run context under epoch 2, Gate-2 evidence under epoch 1, trusted registry epoch 5."""
    store = FilesystemCellObjectStore(GOVERNANCE / "cell-objects", read_only=True)
    anchor = json.loads((GOVERNANCE / "trust-anchor" / "cell_trust_anchor_config.json").read_text(encoding="utf-8"))
    run_loc = ArtifactLocator.from_dict(json.loads((GOVERNANCE / "run-context" / "params" / "run_context_store_put.out").read_text(encoding="utf-8")))
    registries = [doc for path in sorted((GOVERNANCE / "cell-objects" / "sha256").glob("*.json"))
                  if (doc := json.loads(path.read_text(encoding="utf-8"))).get("$schema") == ext.KEY_REGISTRY_SCHEMA]
    tip = max(registries, key=lambda doc: doc["epoch"])
    tip_loc = ArtifactLocator.for_canonical_bytes(ext.KEY_REGISTRY_SCHEMA, canonicalize_jcs(tip))
    assert tip["epoch"] >= 5
    verifier = RegistryPinnedEd25519Verifier(trusted_key_registry_locator=tip_loc, trust_anchor_public_key={
        k: anchor[k] for k in ("public_key_base64", "public_key_sha256")})
    verifier.verify_registry_anchor(tip)
    lineage = RunLineage(store, ext._RecordingVerifier(verifier), ext._GrantChecks(tip, tip_loc), verifier.verify_registry_anchor)
    check_run_context(lineage, run_loc)
    assert lineage.observed_epochs == [1, 2, tip["epoch"]]


# --- redaction of injected ports --------------------------------------------------------------------------------------


class _FailingStore:
    """Delegating store that raises ``exc`` for the one object it is told to fail on."""

    def __init__(self, inner: Any, bad: ArtifactLocator, exc: Exception) -> None:
        self._inner, self._bad, self._exc = inner, bad, exc

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def _guard(self, object_ref: str) -> None:
        if object_ref == self._bad.object_ref:
            raise self._exc

    def put_bytes(self, raw: bytes) -> str:
        return self._inner.put_bytes(raw)

    def put_json_artifact(self, schema_id: str, payload: Any) -> ArtifactLocator:
        return self._inner.put_json_artifact(schema_id, payload)

    def has_object(self, object_ref: str) -> bool:
        self._guard(object_ref)
        return self._inner.has_object(object_ref)

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        self._guard(object_ref)
        return self._inner.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        self._guard(locator.object_ref)
        return self._inner.get_json_artifact(locator)


LEAKS = (ClosedValidationError(f"object missing at {SECRET_PATH}"), External7BVerificationError(f"cert7b_external[x]: {SECRET_PATH}"),
         FileNotFoundError(2, "No such file", SECRET_PATH), RuntimeError(SECRET_PATH))


HOOK = "is_authenticated_historical_role_key"


def _with_other_builder_pin(w: SimpleNamespace) -> Any:
    """Anchors whose ``readiness_builder`` pin is not the key that signed, so the verifier consults the hook."""
    return replace(w.anchors, role_key_ids={**w.anchors.role_key_ids, "readiness_builder": w.keys["upstream"].key_id})


@pytest.mark.parametrize("exc", LEAKS, ids=lambda e: type(e).__name__)
def test_store_and_verifier_errors_keep_the_stage_and_drop_the_text(w7b: SimpleNamespace, exc: Exception) -> None:
    subject = replace(w7b.subject, live_certification_head_locator=w7b.head_loc)
    result = world.side_documents(w7b, "candidate")["collection_result"]
    for stage, bad in (("trusted_registry", w7b.reg_loc), ("migration_run_context", w7b.run_loc), ("effect_proof_pair", subject.record_locator),
                       ("gate3_selection", subject.gate3_selection_locator), ("recompute", result), ("live_certification_head", w7b.head_loc)):
        with pytest.raises(External7BVerificationError) as info:
            _verify(w7b, subject=subject, store=_FailingStore(w7b.store, bad, exc))
        text = str(info.value)
        assert SECRET_PATH not in text and text.endswith(f" failed ({type(exc).__name__})") and "object_store: get_" in text
        assert text.startswith("cert7b_external[") and (stage == "recompute" or text.startswith(f"cert7b_external[{stage}]")), (stage, text)
        assert info.value.__suppress_context__ and info.value.__cause__ is None

    class _LeakyVerifier:
        def verify_p1_envelope_signature(self, **_kwargs: Any) -> None:
            raise exc

    assert _refused(w7b, signature_verifier=_LeakyVerifier()) == f"signature_verifier: P1 signature verification failed ({type(exc).__name__})"


@pytest.mark.parametrize("exc", LEAKS, ids=lambda e: type(e).__name__)
def test_historical_role_hook_failures_never_leak(w7b: SimpleNamespace, exc: Exception) -> None:
    """Looking the optional hook up, calling it and reading its answer are all redacted, closed domain errors included."""
    class _Base:
        verify_p1_envelope_signature = staticmethod(w7b.verifier.verify_p1_envelope_signature)

    class _Answer:
        def __bool__(self) -> bool:
            raise exc

    def fail(*_args: Any) -> Any:
        raise exc

    lookup = type("_Lookup", (_Base,), {HOOK: property(fail)})
    dynamic = type("_Dynamic", (_Base,), {"__getattr__": fail})
    call = type("_Call", (_Base,), {HOOK: fail})
    answer = type("_Truth", (_Base,), {HOOK: lambda *_a: _Answer()})
    anchors = _with_other_builder_pin(w7b)
    for cls, operation in ((lookup, "optional hook lookup failed"), (dynamic, "optional hook lookup failed"),
                           (call, "optional hook failed"), (answer, "optional hook failed")):
        with pytest.raises(External7BVerificationError) as info:
            _verify(w7b, signature_verifier=cls(), anchors=anchors)
        assert str(info.value) == f"cert7b_external[effect_proof_pair]: signature_verifier: {operation} ({type(exc).__name__})"
        assert info.value.__suppress_context__ and info.value.__cause__ is None


def test_absent_historical_role_hook_keeps_the_exact_pins(w7b: SimpleNamespace) -> None:
    class _Base:
        verify_p1_envelope_signature = staticmethod(w7b.verifier.verify_p1_envelope_signature)

    def missing(*_args: Any) -> Any:
        raise AttributeError(SECRET_PATH)

    anchors, messages = _with_other_builder_pin(w7b), set()
    for members in ({}, {HOOK: None}, {HOOK: "not callable"}, {HOOK: property(missing)}, {HOOK: lambda *_a: False}):
        verifier = type("_Verifier", (_Base,), members)()
        assert _verify(w7b, signature_verifier=verifier).status == FULL_7B_STATUS
        with pytest.raises(External7BVerificationError) as info:
            _verify(w7b, signature_verifier=verifier, anchors=anchors)
        messages.add(str(info.value))
    [message] = messages
    assert message.startswith("cert7b_external[effect_proof_pair]: ") and message.endswith("does not match role_key_ids['readiness_builder']")
    granting = type("_Verifier", (_Base,), {HOOK: lambda _self, _integrity, role: role == "readiness_builder"})()
    assert _verify(w7b, signature_verifier=granting, anchors=anchors).status == FULL_7B_STATUS


def test_cli_stderr_names_the_stage_but_never_a_path(w7b: SimpleNamespace, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    store_dir, params_path = _write_fs_store(w7b, tmp_path), tmp_path / "params.json"
    params_path.write_bytes(canonicalize_jcs(_cli_params(w7b, w7b.anchor_key.raw32)))
    run = ["verify-7b-full", "--store", str(store_dir), "--params", str(params_path)]

    def refused(argv: list[str], expected: str) -> None:
        assert cert7b_main(argv) == 2
        captured = capsys.readouterr()
        assert captured.out == "" and expected in captured.err, captured.err
        assert not any(text in captured.err for text in (str(tmp_path), tmp_path.name, "/private/", "secret")), captured.err

    [blob] = list((store_dir / "sha256").glob(f"{w7b.run_loc.content_digest.removeprefix('sha256:')}*"))
    blob.unlink()
    refused(run, "error: cert7b_external[migration_run_context]: object_store: get_json_artifact failed (ClosedValidationError)")
    refused([*run[:2], str(tmp_path), *run[3:]], "--store must be an existing non-symlink object store directory")
    refused([*run[:4], str(tmp_path / "absent.json")], "--params must be a readable regular file")
    for exc in (OSError(13, "Permission denied", SECRET_PATH), ValueError(SECRET_PATH)):
        def fail(*_args: Any, _exc: Exception = exc) -> Any:
            raise _exc

        monkeypatch.setattr(cert7b_cli, "_run_command", fail)
        refused(run, f"error: cert7b_cli: verify-7b-full failed ({type(exc).__name__})")
    monkeypatch.setattr(cert7b_cli, "_run_command", lambda *_a: {"status": "x"})
    refused([*run, "--out", str(params_path)], "cannot write --out")
