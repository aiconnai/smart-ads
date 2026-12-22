"""Pinned administrative outcomes cannot be bypassed at executor reentry."""
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_operational_executor import database, env, role_keys, _iso
from tests.readiness_ops.test_publication_closure import case, rig, signed_base
from tools.governance.journal_fs import _exclusive, checkpoint_digest
from tools.readiness_ops import operational_executor as op, publication_closure as closure
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.certification_runner import OfflinePair, Publication


def _request(disposition):
    return dict(disposition=disposition, responsible="principal:operator",
                reason="Synthetic incident", decided_at=_iso("04:18:02"))


@pytest.fixture
def incident(case):
    case.steps.collect.side_effect = TimeoutError()
    assert case.runner.run().status == "collection_in_doubt"
    snapshot = checkpoint_digest(case.journal, case.run)
    contract = SimpleNamespace(journal=case.journal, run_digest=case.run)

    def audit(side, **changes):
        return dict(schema="smart_ads/collection_audit/v1", run=case.run.removeprefix("sha256:"),
                    journal_snapshot=snapshot, side=side, observer="principal:auditor",
                    observed_at=_iso("04:18:01"), history_complete=True,
                    writer_fenced=True, dispatch_observed=False) | changes

    def decide(disposition, *docs, tip=None):
        pins = dict(evidence=[_digest(doc) for doc in docs], tip=tip, journal_snapshot=snapshot)
        return closure.reconcile_collection(case.journal, case.run, case.ledger, _request(disposition),
                                            list(docs), pins)

    def resume(tip):
        with _exclusive(case.journal, case.run) as directory:
            return closure.resume_head(case.ledger, directory, contract, snapshot, tip, 10**18)

    yield SimpleNamespace(audit=audit, decide=decide, resume=resume)
    assert checkpoint_digest(case.journal, case.run) == snapshot
    case.steps.collect.assert_called_once()
    case.steps.publish.assert_not_called()


def test_collection_needs_complete_history_of_both_sides(incident, case):
    candidate = incident.audit("candidate")
    reference = incident.audit("reference")
    assert incident.decide("proven_absent", candidate)["status"] == "BLOCKED"
    first = incident.decide("insufficient", candidate)
    assert first["reentry"]["same_run"] == "administrative_only"
    assert first == incident.decide("insufficient", candidate)
    second = incident.decide("closed_inconclusive", tip=first["entry_digest"])
    assert second["reentry"]["new_ceremony"] == "forbidden"
    final = incident.decide("proven_absent", reference, tip=second["entry_digest"])
    assert final["reentry"]["new_ceremony"] == "requires_new_run_and_authorizations"
    assert final["effect_authorized"] is final["dispatch_available"] is False
    assert closure.review(case.ledger, case.run, trusted_tip_digest=final["entry_digest"]) == final
    assert incident.decide("insufficient", tip=final["entry_digest"])["status"] == "BLOCKED"
    for tip in (None, first["entry_digest"], final["entry_digest"]):
        with pytest.raises(ValueError):
            incident.resume(tip)


@pytest.mark.parametrize("defect", [
    dict(writer_fenced=False), dict(history_complete=False), dict(dispatch_observed=True),
    dict(dispatch_observed=0), dict(observer="principal:operator"), dict(side="other"),
    dict(journal_snapshot="sha256:" + "0" * 64), dict(observed_at=_iso("04:18:03")),
])
def test_collection_uncertain_side_cannot_prove_absence(incident, defect):
    docs = (incident.audit("candidate"), incident.audit("reference") | defect)
    assert incident.decide("proven_absent", *docs)["status"] == "BLOCKED"
    assert incident.decide("confirmed", *docs)["status"] == "BLOCKED"


def test_observed_dispatch_remains_part_of_case(incident):
    first = incident.decide("insufficient", incident.audit("candidate", dispatch_observed=True))
    tip = first["entry_digest"]
    assert incident.decide("proven_absent", incident.audit("candidate"),
                           incident.audit("reference"), tip=tip)["status"] == "BLOCKED"
    assert incident.decide("closed_inconclusive", tip=tip)["reentry"]["same_run"] == "closed"


def test_executor_never_reopens_closed_publication(env):
    env.lose = True
    first = env.executor().execute("run")
    env.lose = False
    assert first.status == "publication_in_doubt" and env.takeover(first.time_floor)
    run, ledger = env.contract.run_digest, env.closure_ledger
    pins = dict(journal_snapshot=env.contract.checkpoint_digest, tip=None, evidence=[])
    opened = closure.reconcile(env.contract.journal, run, ledger, _request("insufficient"), [], pins)
    closed = closure.reconcile(env.contract.journal, run, ledger, _request("closed_inconclusive"), [],
                               pins | {"tip": opened["entry_digest"]})
    assert closed["status"] == "PASS"
    with patch.object(OfflinePair, "collect") as collect, patch.object(Publication, "publish") as publish, \
            patch.object(Publication, "read_head") as read:
        for tip in (None, opened["entry_digest"], closed["entry_digest"]):
            signed = env.admission(action="resume", closure_tip=tip)
            executor = env.executor(admission=signed, clock=env.new_clock("04:18:10"))
            assert executor.execute("resume") == op.Outcome("blocked")
        collect.assert_not_called()
        publish.assert_not_called()
        read.assert_not_called()
    assert checkpoint_digest(env.contract.journal, run) == pins["journal_snapshot"]
    assert len(env.state.seen_requests) == 1


def test_confirmation_cannot_replace_live_readback(env):
    env.lose = True
    first = env.executor().execute("run")
    env.lose = False
    assert first.status == "publication_in_doubt" and env.takeover(first.time_floor)
    run, journal = env.contract.run_digest, env.contract.journal
    record = json.loads(next(journal.glob("*.publish.json")).read_text())["record"]
    doc = dict(schema="smart_ads/publication_evidence/v1", run=run.removeprefix("sha256:"), record=record,
               source="publication_store_readback", observer="principal:auditor", head="a" * 64,
               observed_at=_iso("04:18:01"), history_complete=False, writer_fenced=True)
    pins = dict(journal_snapshot=env.contract.checkpoint_digest, evidence=[_digest(doc)], tip=None)
    result = closure.reconcile(journal, run, env.closure_ledger, _request("confirmed"), [doc], pins)
    admission = env.admission(action="resume", closure_tip=result["entry_digest"])
    assert env.executor(admission=admission).execute("resume").status == "blocked"
    assert checkpoint_digest(journal, run) == pins["journal_snapshot"]
    assert len(env.state.seen_requests) == 1


def test_missing_or_aliased_ledger_fails_before_collection(env):
    for ledger in (env.root / "missing", env.contract.journal):
        assert env.executor(closure_ledger=ledger, clock=env.new_clock()).execute("run") == op.Outcome("blocked")
    assert not env.state.seen_requests


def test_invalid_tip_and_legacy_admission_are_rejected_before_custody(env):
    before = env.connects
    for changes in ({"closure_tip": False}, {"closure_tip": "x"}, {"$schema": "smart_ads/operational_admission/v1"}):
        executor = env.executor(admission=env.admission(**changes))
        assert executor.execute("run") == op.Outcome("blocked")
    assert env.clock.calls == 0 and env.connects == before


def test_replay_rejects_invalid_disposition_even_with_matching_tip(incident, case):
    incident.decide("insufficient")
    path = next(case.ledger.glob("*.closure.1.json"))
    edited = json.loads(path.read_text()) | {"disposition": "proven_absent"}
    path.write_text(json.dumps(edited))
    assert closure.review(case.ledger, case.run, trusted_tip_digest=_digest(edited))["status"] == "BLOCKED"


def test_collection_cli_and_review(incident, case, capsys):
    docs = [incident.audit(side) for side in ("candidate", "reference")]
    inputs, pins = case.root / "input.json", case.root / "pins.json"
    inputs.write_text(json.dumps(dict(request=_request("proven_absent"), evidence=docs)))
    pins.write_text(json.dumps(dict(journal_snapshot=checkpoint_digest(case.journal, case.run), tip=None,
                                    evidence=[_digest(doc) for doc in docs])))
    common = ["--ledger", str(case.ledger), "--run-digest", case.run]
    assert closure.main(["reconcile-collection", *common, "--journal", str(case.journal),
                         "--inputs", str(inputs), "--pins", str(pins)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert closure.main(["review", *common, "--tip", result["entry_digest"]]) == 0
    assert json.loads(capsys.readouterr().out) == result


def test_conflicting_heads_block_resume_even_after_empty_followup(env):
    env.lose = True
    first = env.executor().execute("run")
    env.lose = False
    assert first.status == "publication_in_doubt" and env.takeover(first.time_floor)
    run, journal = env.contract.run_digest, env.contract.journal
    record = json.loads(next(journal.glob("*.publish.json")).read_text())["record"]
    docs = [dict(schema="smart_ads/publication_evidence/v1", run=run.removeprefix("sha256:"), record=record,
                 source="publication_store_readback", observer="principal:auditor", head=h * 64,
                 observed_at=_iso("04:18:01"), history_complete=False, writer_fenced=True) for h in ("a", "b")]
    pins = dict(journal_snapshot=env.contract.checkpoint_digest, evidence=[_digest(doc) for doc in docs], tip=None)
    with patch.object(Publication, "read_head", return_value="a" * 64) as read:
        for evidence in (docs, []):
            result = closure.reconcile(journal, run, env.closure_ledger, _request("insufficient"), evidence, pins)
            assert result["reentry"]["same_run"] == "administrative_only"
            tip = result["entry_digest"]
            assert closure.review(env.closure_ledger, run, trusted_tip_digest=tip) == result
            admission = env.admission(action="resume", closure_tip=tip)
            assert env.executor(admission=admission, clock=env.new_clock("04:18:10")).execute("resume") == op.Outcome("blocked")
            assert checkpoint_digest(journal, run) == pins["journal_snapshot"]
            pins.update(tip=tip, evidence=[])
        read.assert_not_called()
    assert len(env.state.seen_requests) == 1
