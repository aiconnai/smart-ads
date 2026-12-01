"""Activation (transitive Step-2), reservation reconciliation and decomposition fork adjudication verifiers."""
from __future__ import annotations

import ast
import copy
import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.application.reconciliation_and_fork_verification import (
    VerifiedForkAdjudication, VerifiedLiveReadActivation, VerifiedReservationReconciliation,
    verify_decomposition_fork_adjudication, verify_live_read_activation_receipt, verify_reservation_reconciliation,
)
from smart_ads.contracts.activation_reconciliation import ReservationReconciliationRecord, SmartAdsLiveReadActivationReceipt
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, ProviderCallTarget
from smart_ads.contracts.fork_adjudication import DecompositionForkAdjudication
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s12_prereqs import build_step2_envelope
from tests.unit.test_seam_and_tripartite_verification import (
    _KEY_ID, FullDomainP1Verifier, _build_real_decomposition_artifacts, _put_signed_dict, _put_signed_model,
)
from tools.governance import decomposition as gov_decomp

_SRC = Path(__file__).resolve().parents[2] / "src" / "smart_ads" / "application" / "reconciliation_and_fork_verification.py"
_RUN = "smart_ads/migration_run_context/v1"
_STEP2 = "smart_ads/legacy_step2_implementation_evidence/v1"
_DMH = "smart_ads/decomposition_manifest_head/v1"
_DM = "smart_ads/decomposition_manifest/v1"
_KEY_REG = "smart_ads/key_authorization_registry/v1"


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.from_digest(schema, _digest(tag))


class _World:
    def __init__(self) -> None:
        self.store = InMemoryCellObjectStore()
        self.key_reg = self.store.put_json_artifact(_KEY_REG, {"$schema": _KEY_REG, "keys": [_KEY_ID]})
        self.verifier = FullDomainP1Verifier()
        self.run = _loc(_RUN, "run-1")

    def put_signed(self, payload: dict[str, Any]) -> ArtifactLocator:
        return _put_signed_dict(self.store, payload, self.key_reg)[1]

    def put_model(self, obj: Any) -> tuple[Any, ArtifactLocator]:
        return _put_signed_model(self.store, obj, self.key_reg)


# --- live-read activation -----------------------------------------------------------------------------------


def _activation(w: _World, step2_loc: ArtifactLocator, *, run: ArtifactLocator | None = None) -> ArtifactLocator:
    receipt = SmartAdsLiveReadActivationReceipt(
        "activation-001", True, run or w.run, _loc("smart_ads/wheel_build_provenance/v1", "wheel"), _digest("wheel"),
        _loc("smart_ads/legacy_seam_release/v1", "seam"), _digest("seam"), "limaronaldo/hermes-ronaldo", "3" * 40,
        _loc("smart_ads/ibvi_ads_delegation_contract/v1", "deleg"), _digest("deleg"),
        _loc("smart_ads/consumer_feature_flag_contract/v1", "flag"), _digest("flag"),
        "scope:campaigns-active", "principal:ops-lead", step2_loc, step2_loc.content_digest,
        "2026-11-10T00:00:00Z", "2026-11-12T00:00:00Z",
    )
    return w.put_model(receipt)[1]


def _step2(w: _World, mutate: Callable[[dict[str, Any]], None] | None = None, *, signed: bool = True) -> ArtifactLocator:
    env = build_step2_envelope(w.key_reg)
    if mutate is not None:
        mutate(env)
    return w.put_signed(env) if signed else w.store.put_json_artifact(_STEP2, env)


def _clock(now: str = "2026-11-11T00:00:00.000000Z", unc: int = 500) -> ClockAttestation:
    return ClockAttestation("clock:test-01", now, unc, "2026-11-10T23:59:00Z", "2026-11-11T00:05:00Z", 600)


def _verify_act(w: _World, act_loc: ArtifactLocator, **kw: Any) -> VerifiedLiveReadActivation:
    base: dict[str, Any] = {"signature_verifier": w.verifier, "step2_signature_verifier": w.verifier}
    return verify_live_read_activation_receipt(store=w.store, activation_locator=act_loc, **{**base, **kw})


def test_activation_happy_path_signed_step2_run_and_clock() -> None:
    w = _World()
    step2_loc = _step2(w)
    act_loc = _activation(w, step2_loc)
    out = _verify_act(w, act_loc, expected_run_context_locator=w.run, clock=_clock())
    assert out.activation_locator == act_loc
    assert out.legacy_step2_evidence_locator == step2_loc
    assert out.legacy_step2_evidence["required_state"] == "STEP2_IMPLEMENTATION_AUTHORIZED_RUNTIME_BLOCKED"
    assert out.clock_lower_us is not None and out.clock_upper_us is not None
    assert {"smart_ads/smart_ads_live_read_activation_receipt/v1", _STEP2} <= set(w.verifier.verified_schemas)
    with pytest.raises(TypeError):
        out.legacy_step2_evidence["required_state"] = "x"  # type: ignore[index]


def test_activation_unsigned_step2_needs_no_step2_verifier_but_rejects_with_one() -> None:
    w = _World()
    act_loc = _activation(w, _step2(w, signed=False))
    out = _verify_act(w, act_loc, step2_signature_verifier=None)
    assert out.clock_lower_us is None
    with pytest.raises(ClosedValidationError):
        _verify_act(w, act_loc)


def _set_nested(path: tuple[str, ...], value: Any) -> Callable[[dict[str, Any]], None]:
    def mutate(env: dict[str, Any]) -> None:
        target = env
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return mutate


@pytest.mark.parametrize(("mutate", "match"), [
    (_set_nested(("required_state",), "STEP2_RUNTIME_ENABLED"), "required_state"),
    (_set_nested(("w1_gate_protected_merge_sha",), "0" * 40), "w1_gate_protected_merge_sha"),
    (_set_nested(("legacy_source_identity", "commit_sha"), "0" * 40), "legacy_source_identity"),
    (_set_nested(("authority",), {"non_authorizing": True, "slot_eligibility": "legacy_provenance_only"}), "authority"),
    (_set_nested(("authority", "non_authorizing"), False), "authority"),
    (_set_nested(("migration_run_context_locator",), _loc(_RUN, "run-1").to_dict()), "migration_run_context_locator"),
    (_set_nested(("readiness_evidence", "run_id"), "run:1"), "run_id"),
    (_set_nested(("readiness_evidence", "state_present"), False), "state_present"),
    (_set_nested(("authorization_record", "path"), "DOCUMENTATION/OTHER.md"), "path"),
    (_set_nested(("wave1_protected_merges", "W1A", "sha"), "0" * 40), "wave1_protected_merges"),
    (_set_nested(("wave1_protected_merges", "W1A", "is_ancestor"), False), "wave1_protected_merges"),
])
def test_activation_rejects_tampered_step2(mutate: Callable[[dict[str, Any]], None], match: str) -> None:
    w = _World()
    act_loc = _activation(w, _step2(w, mutate))
    with pytest.raises(ClosedValidationError, match=match):
        _verify_act(w, act_loc)


def test_activation_rejects_run_clock_missing_and_unsigned_inputs() -> None:
    w = _World()
    step2_loc = _step2(w)
    act_loc = _activation(w, step2_loc)
    with pytest.raises(ClosedValidationError, match="run mismatch"):
        _verify_act(w, act_loc, expected_run_context_locator=_loc(_RUN, "other-run"))
    with pytest.raises(ClosedValidationError, match="upper bound exceeds valid_until_utc"):
        _verify_act(w, act_loc, clock=ClockAttestation(
            "clock:late", "2026-11-12T00:00:01.000000Z", 0, "2026-11-11T23:59:00Z", "2026-11-12T00:05:00Z", 600))
    with pytest.raises(ClosedValidationError, match="uncertainty_ms"):
        _verify_act(w, act_loc, clock=_clock(unc=1500))
    with pytest.raises(ClosedValidationError, match="ClockAttestation"):
        _verify_act(w, act_loc, clock=_clock().to_dict())
    with pytest.raises(ClosedValidationError, match="signature_verifier"):
        _verify_act(w, act_loc, signature_verifier=None)
    missing = _activation(w, _loc(_STEP2, "never-stored"))
    with pytest.raises(ClosedValidationError, match="missing object"):
        _verify_act(w, missing)
    unsigned_loc = w.store.put_json_artifact(
        SmartAdsLiveReadActivationReceipt.SCHEMA,
        {k: v for k, v in w.store.get_json_artifact(act_loc).items() if k != "integrity"},
    )
    with pytest.raises(ClosedValidationError):
        _verify_act(w, unsigned_loc)
    assert _verify_act(w, unsigned_loc, signature_verifier=None, require_signed=False).activation.integrity is None


# --- reservation reconciliation -------------------------------------------------------------------------------


_ACTION, _SLOT = "provider_call_7b_candidate", "candidate_live_call_7b_effect_proof"


def _subject(run: ArtifactLocator, target: str = "provider-target:pipeboard") -> ProviderCallTarget:
    return ProviderCallTarget(
        run, _loc("smart_ads/admitted_collection/v1", "adm"), "candidate", target, _digest("query"),
        _loc("smart_ads/private_registry_snapshot/v1", "reg"), "tenant:ibvi", "binding:meta-primary",
        "account:ibvi-01", "scope:campaigns-active",
    )


def _auth(run: ArtifactLocator, *, auth_id: str, nonce: str, issued: str, preds: tuple[ArtifactLocator, ...] = (),
          subject: ProviderCallTarget | None = None) -> AuthorizationReceipt:
    return AuthorizationReceipt(
        auth_id, run, _ACTION, _SLOT, subject or _subject(run), _digest("params"), preds, "principal:op-01",
        issued, "2026-11-12T00:00:00Z", nonce,
    )


class _ReconWorld(_World):
    def __init__(self, *, status: str = "in_doubt", reason: str | None = "pre_dispatch_freshness_failure",
                 record_reason: str = "pre_dispatch_freshness_failure", record_nonce: str = "nonce-001",
                 record_id: str = "res-001", record_run: ArtifactLocator | None = None) -> None:
        super().__init__()
        self.auth, self.auth_loc = self.put_model(_auth(self.run, auth_id="auth-001", nonce="nonce-001", issued="2026-11-11T00:00:00Z"))
        self.reservation, self.res_loc = self.put_model(AuthorizationReservationRecord(
            "res-001", self.run, self.auth_loc, self.auth_loc.content_digest, "nonce-001", _ACTION, _SLOT,
            _subject(self.run), status, reason, "2026-11-11T00:01:00Z",
        ))
        self.record, self.recon_loc = self.put_model(ReservationReconciliationRecord(
            "recon-001", record_run or self.run, self.res_loc, self.res_loc.content_digest, record_id, record_nonce,
            "in_doubt", record_reason, record_reason != "ambiguous_external_effect", True, "principal:recon-01",
            "2026-11-11T01:00:00Z",
        ))

    def replacement(self, **kw: Any) -> AuthorizationReceipt:
        base: dict[str, Any] = {"auth_id": "auth-002", "nonce": "nonce-002", "issued": "2026-11-11T01:00:00Z", "preds": (self.recon_loc,)}
        return self.put_model(_auth(kw.pop("run", self.run), **{**base, **kw}))[0]

    def verify(self, **kw: Any) -> VerifiedReservationReconciliation:
        base: dict[str, Any] = {"signature_verifier": self.verifier}
        return verify_reservation_reconciliation(store=self.store, reconciliation_locator=self.recon_loc, **{**base, **kw})


def test_reconciliation_happy_path_with_and_without_replacement() -> None:
    w = _ReconWorld()
    out = w.verify()
    assert out.quarantined_reservation == w.reservation and out.replacement_authorization is None
    repl = w.replacement()
    out2 = w.verify(replacement_authorization=repl)
    assert out2.replacement_authorization == repl and out2.reconciliation_locator == w.recon_loc
    assert w.verify(replacement_authorization=w.replacement(issued="2026-11-11T05:00:00Z")).record == w.record


def test_reconciliation_ambiguous_external_effect_binds_non_deterministic_record() -> None:
    w = _ReconWorld(reason="ambiguous_external_effect", record_reason="ambiguous_external_effect")
    assert w.verify().record.deterministic_pre_effect is False


@pytest.mark.parametrize(("kwargs", "match"), [
    ({"record_reason": "pre_mutation_conflict_or_drift"}, "in_doubt_reason"),
    ({"record_nonce": "nonce-999"}, "quarantined_single_use_nonce"),
    ({"record_id": "res-999"}, "quarantined_reservation_id"),
    ({"record_run": _loc(_RUN, "other-run")}, "migration_run_context_locator"),
    ({"status": "consumed", "reason": None}, "reservation_status"),
])
def test_reconciliation_rejects_binding_mismatch(kwargs: dict[str, Any], match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        _ReconWorld(**kwargs).verify()


def test_reconciliation_rejects_bad_replacements() -> None:
    w = _ReconWorld()
    other_run = _loc(_RUN, "other-run")
    cases: list[tuple[AuthorizationReceipt, str]] = [
        (w.replacement(issued="2026-11-11T00:59:59Z"), "issued_at_utc"),
        (w.replacement(nonce="nonce-001"), "single_use_nonce"),
        (w.replacement(subject=_subject(w.run, "provider-target:other")), "subject"),
        (w.replacement(run=other_run, subject=_subject(other_run)), "subject|run"),
        (w.replacement(preds=()), "predecessor_locators"),
        (w.replacement(preds=(w.res_loc,)), "predecessor_locators"),
    ]
    for repl, match in cases:
        with pytest.raises(ClosedValidationError, match=match):
            w.verify(replacement_authorization=repl)
    with pytest.raises(ClosedValidationError, match="AuthorizationReceipt"):
        w.verify(replacement_authorization=w.replacement().to_dict())
    unsigned = _auth(w.run, auth_id="auth-003", nonce="nonce-003", issued="2026-11-11T02:00:00Z", preds=(w.recon_loc,))
    with pytest.raises(ClosedValidationError):
        w.verify(replacement_authorization=unsigned)


def test_reconciliation_rejects_unresolved_or_unsigned_record() -> None:
    w = _ReconWorld()
    with pytest.raises(ClosedValidationError, match="missing object"):
        verify_reservation_reconciliation(
            store=w.store, reconciliation_locator=_loc(ReservationReconciliationRecord.SCHEMA, "missing"),
            signature_verifier=w.verifier,
        )
    with pytest.raises(ClosedValidationError, match="signature_verifier"):
        w.verify(signature_verifier=None)
    with pytest.raises(ClosedValidationError):
        verify_reservation_reconciliation(
            store=w.store, reconciliation_locator=_loc(AuthorizationReceipt.SCHEMA, "wrong-type"),
            signature_verifier=w.verifier,
        )


# --- decomposition fork adjudication --------------------------------------------------------------------------


class _ForkWorld(_World):
    def __init__(self) -> None:
        super().__init__()
        self.g_loc, self.m_loc, self.genesis, self.manifest = _build_real_decomposition_artifacts(self.store, self.key_reg)
        self.t1 = self.tip("m1", self.g_loc, 2)
        self.t2 = self.tip("m2", self.g_loc, 2)

    def tip(self, tag: str, prev: ArtifactLocator, epoch: int, *, scope: str | None = None) -> ArtifactLocator:
        head = {k: v for k, v in self.genesis.items() if k != "integrity"}
        man = _loc(_DM, tag)
        head.update({
            "head_epoch": epoch, "active_manifest_locator": man.to_dict(), "active_manifest_digest": man.content_digest,
            "previous_head_locator": prev.to_dict(), "previous_head_digest": prev.content_digest,
            "update_kind": "correction", "updated_at_utc": "2026-09-07T01:00:00Z",
        })
        if scope is not None:
            head["scope_digest"] = scope
        return self.put_signed(head)

    def adjudicate(self, tips: tuple[ArtifactLocator, ...], selected: ArtifactLocator, *,
                   observed: ArtifactLocator | None = None, adj_id: str = "fork-001") -> ArtifactLocator:
        competing = tuple(sorted(tips, key=lambda loc: canonicalize_jcs(loc.to_dict())))
        obs = observed or self.g_loc
        return self.put_model(DecompositionForkAdjudication(
            adj_id, "mbras-tech/mbras-campaigns", "d26c73d8508c7c3d43161fe36a80c44a46bf0f2d",
            "68ff6d6dbd6d7ecaafa3bca7d5de85a54d705798", str(self.genesis["scope_digest"]), obs, obs.content_digest,
            competing, selected, tuple(t for t in competing if t != selected), "principal:adjudicator-01",
            "concurrent-successors", True, "2026-09-08T00:00:00Z",
        ))[1]

    def rebase(self, *, reason: str = "fork-001", supersedes: ArtifactLocator | None = None,
               generated_at: str = "2026-09-09T00:00:00Z") -> ArtifactLocator:
        man = copy.deepcopy({k: v for k, v in self.manifest.items() if k != "integrity"})
        sup = supersedes or self.m_loc
        man.update({"supersedes_manifest_locator": sup.to_dict(), "supersedes_digest": sup.content_digest,
                    "correction_reason": reason, "generated_at": generated_at})
        man["manifest_digest"] = gov_decomp.manifest_digest(man)
        return self.put_signed(man)

    def verify(self, adj_loc: ArtifactLocator, **kw: Any) -> VerifiedForkAdjudication:
        base: dict[str, Any] = {"signature_verifier": self.verifier}
        return verify_decomposition_fork_adjudication(store=self.store, adjudication_locator=adj_loc, **{**base, **kw})


def test_fork_adjudication_happy_path_with_rebase() -> None:
    w = _ForkWorld()
    adj_loc = w.adjudicate((w.t1, w.t2), w.t1)
    plain = w.verify(adj_loc)
    assert len(plain.competing_tip_heads) == 2 and plain.proposed_rebase_manifest_locator is None
    reb = w.rebase()
    out = w.verify(adj_loc, active_head_locator=w.g_loc, proposed_rebase_manifest_locator=reb)
    assert out.proposed_rebase_manifest_locator == reb and out.adjudication_locator == adj_loc
    assert out.observed_head["update_kind"] == "genesis"
    assert all(h["head_epoch"] == 2 for h in out.competing_tip_heads)


def test_fork_adjudication_rejects_divergent_tips_and_active_head() -> None:
    w = _ForkWorld()
    t3 = w.tip("m3", w.t1, 3)
    with pytest.raises(ClosedValidationError, match="must share"):
        w.verify(w.adjudicate((w.t1, t3), w.t1))
    t_scope = w.tip("m4", w.g_loc, 2, scope=_digest("other-scope"))
    with pytest.raises(ClosedValidationError, match="must share"):
        w.verify(w.adjudicate((w.t1, t_scope), w.t1))
    adj_loc = w.adjudicate((w.t1, w.t2), w.t1)
    with pytest.raises(ClosedValidationError, match="active_head_locator"):
        w.verify(adj_loc, active_head_locator=w.t1)
    observed_rejected = w.adjudicate((w.t1, w.t2), w.t1, observed=w.t2)
    with pytest.raises(ClosedValidationError, match="rejected tip"):
        w.verify(observed_rejected, active_head_locator=w.t2)
    missing = w.adjudicate((w.t1, _loc(_DMH, "never-stored")), w.t1)
    with pytest.raises(ClosedValidationError, match="missing object"):
        w.verify(missing)


def test_fork_adjudication_rejects_bad_rebase_manifests() -> None:
    w = _ForkWorld()
    adj_loc = w.adjudicate((w.t1, w.t2), w.t1)
    kw: dict[str, Any] = {"active_head_locator": w.g_loc}
    with pytest.raises(ClosedValidationError, match="correction_reason"):
        w.verify(adj_loc, proposed_rebase_manifest_locator=w.rebase(reason="other-adjudication"), **kw)
    with pytest.raises(ClosedValidationError, match="supersedes_manifest_locator"):
        w.verify(adj_loc, proposed_rebase_manifest_locator=w.rebase(supersedes=_loc(_DM, "elsewhere")), **kw)
    with pytest.raises(ClosedValidationError, match="generated_at"):
        w.verify(adj_loc, proposed_rebase_manifest_locator=w.rebase(generated_at=str(w.manifest["generated_at"])), **kw)
    with pytest.raises(ClosedValidationError, match="requires active_head_locator"):
        w.verify(adj_loc, proposed_rebase_manifest_locator=w.rebase())
    with pytest.raises(ClosedValidationError, match="missing object"):
        w.verify(adj_loc, proposed_rebase_manifest_locator=_loc(_DM, "never-stored"), **kw)


def test_fork_adjudication_rejects_unsigned_without_opt_out() -> None:
    w = _ForkWorld()
    adj_loc = w.adjudicate((w.t1, w.t2), w.t1)
    with pytest.raises(ClosedValidationError, match="signature_verifier"):
        w.verify(adj_loc, signature_verifier=None)
    with pytest.raises(ClosedValidationError):
        w.verify(_loc(DecompositionForkAdjudication.SCHEMA, "missing"))


# --- structural constraints -----------------------------------------------------------------------------------


def test_verifier_module_structural_constraints() -> None:
    for path in (_SRC, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert len(text.splitlines()) <= 550, path
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert (node.end_lineno or node.lineno) - node.lineno + 1 <= 49, (path, node.name)
    src_tree = ast.parse(_SRC.read_text(encoding="utf-8"))
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(src_tree))
