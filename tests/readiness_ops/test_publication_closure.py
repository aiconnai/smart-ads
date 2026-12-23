"""Administrative closure of publication_in_doubt. No collection or head write is ever repeated."""
import json
from types import SimpleNamespace

import pytest

from tests.readiness_ops.test_certification_runner import rig, role_keys, signed_base
from tools.readiness_ops import publication_closure as closure
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.certification_runner import CertificationRunner
from tools.readiness_ops.operational_host import checkpoint_digest

HEAD = "1" * 64
DECIDED = "2026-11-11T06:00:00Z"


@pytest.fixture
def case(tmp_path, rig):
    root = tmp_path.resolve()
    journal, ledger = root / "journal", root / "ledger"
    for directory in (journal, ledger):
        directory.mkdir(mode=0o700)
    run = "sha256:" + rig.run_digest
    (journal / "executor.lock").write_text(run)
    (journal / "executor.lock").chmod(0o600)
    subject = rig.steps.collect.return_value
    record = subject.record_locator.content_digest.removeprefix("sha256:")

    def evidence(head=None, *, second=0, fenced=False, **changes):
        return dict(dict(schema="smart_ads/publication_evidence/v2", run=rig.run_digest, record=record,
                         journal_snapshot=checkpoint_digest(journal, run),
                         source="publication_store_readback", observer="principal:auditor",
                         observed_at=f"2026-11-11T05:00:{second:02d}Z", head=head,
                         history_complete=fenced, writer_fenced=fenced), **changes)

    def decide(disposition, *documents, tip=None, pins=None, **changes):
        request = dict(disposition=disposition, responsible="principal:operator", reason="case review",
                       decided_at=DECIDED)
        anchors = dict(journal_snapshot=checkpoint_digest(journal, run),
                       evidence=[_digest(doc) for doc in documents], tip=tip)
        return closure.reconcile(journal, run, ledger, request | changes, list(documents), anchors | (pins or {}))

    return SimpleNamespace(journal=journal, ledger=ledger, run=run, root=root, steps=rig.steps,
                           runner=CertificationRunner(journal, run, rig.steps), evidence=evidence, decide=decide)


def _doubt(case):
    case.steps.publish.side_effect = TimeoutError()
    assert case.runner.run().status == "publication_in_doubt"


def _no_repeat(case):
    assert case.runner.run().status == case.runner.resume().status
    case.steps.collect.assert_called_once()
    case.steps.publish.assert_called_once()


def test_insufficient_inconclusive_then_proven_absent(case):
    _doubt(case)
    empty = case.evidence()
    assert case.decide("proven_absent", empty)["status"] == "BLOCKED"
    assert case.decide("closed_inconclusive", empty)["status"] == "BLOCKED"
    first = case.decide("insufficient", empty)
    assert first["status"] == "PASS" and first["reentry"]["reconciliation"] == "open"
    assert first["effect_authorized"] is first["dispatch_available"] is False
    second = case.decide("closed_inconclusive", tip=first["entry_digest"])
    assert second["reentry"]["new_ceremony"] == "forbidden" and second["reentry"]["publish"] == "never"
    assert case.decide("insufficient", tip=second["entry_digest"])["status"] == "BLOCKED"
    third = case.decide("proven_absent", case.evidence(second=1, fenced=True), tip=second["entry_digest"])
    assert (third["status"], third["sequence"], third["head"]) == ("PASS", 3, None)
    assert third["reentry"]["new_ceremony"] == "requires_new_run_and_authorizations"
    later = case.evidence(HEAD, second=2)
    assert case.decide("confirmed", later, tip=third["entry_digest"])["status"] == "BLOCKED"
    assert closure.review(case.ledger, case.run, trusted_tip_digest=third["entry_digest"]) == third
    assert closure.review(case.ledger, case.run, trusted_tip_digest=second["entry_digest"])["status"] == "BLOCKED"
    _no_repeat(case)


def test_confirmed_then_readback_only_completion(case):
    _doubt(case)
    before = sorted(path.name for path in case.journal.iterdir())
    result = case.decide("confirmed", case.evidence(HEAD))
    assert (result["status"], result["head"]) == ("PASS", HEAD)
    assert sorted(path.name for path in case.journal.iterdir()) == before
    case.steps.read_head.side_effect = None
    case.steps.read_head.return_value = HEAD
    assert case.runner.resume().status == "complete"
    _no_repeat(case)


def test_open_case_can_confirm_after_the_runner_recorded(case):
    _doubt(case)
    first = case.decide("insufficient")
    case.steps.read_head.side_effect = None
    case.steps.read_head.return_value = HEAD
    assert case.runner.resume().status == "complete"
    tip = first["entry_digest"]
    assert case.decide("proven_absent", case.evidence(fenced=True), tip=tip)["status"] == "BLOCKED"
    assert case.decide("confirmed", case.evidence("2" * 64), tip=tip)["status"] == "BLOCKED"
    assert case.decide("confirmed", case.evidence(HEAD), tip=tip)["status"] == "PASS"
    _no_repeat(case)


def test_recorded_without_open_case_has_nothing_to_close(case):
    assert case.runner.run().status == "complete"
    assert case.decide("confirmed", case.evidence(HEAD))["status"] == "BLOCKED"
    assert not list(case.ledger.iterdir())


def test_acknowledged_head_cannot_be_proven_absent(case):
    case.steps.read_head.side_effect = None
    case.steps.read_head.return_value = None
    assert case.runner.run().status == "publication_in_doubt"
    absent = case.evidence(fenced=True)
    assert case.decide("proven_absent", absent)["status"] == "BLOCKED"
    assert case.decide("confirmed", case.evidence("2" * 64))["status"] == "BLOCKED"
    assert case.decide("insufficient", absent)["status"] == "PASS"


@pytest.mark.parametrize("conflict", ["vanished", "two_heads"])
def test_conflicting_observations_cannot_be_dropped(case, conflict):
    _doubt(case)
    other = case.evidence(second=1, fenced=True) if conflict == "vanished" else case.evidence("2" * 64, second=1)
    documents = (case.evidence(HEAD), other)
    assert case.decide("confirmed", *documents)["status"] == "BLOCKED"
    first = case.decide("insufficient", *documents)
    assert first["status"] == "PASS"
    for disposition, head in (("confirmed", HEAD), ("proven_absent", None)):
        fresh = case.evidence(head, second=2, fenced=True)
        assert case.decide(disposition, fresh, tip=first["entry_digest"])["status"] == "BLOCKED"


@pytest.mark.parametrize("change", ["self_review", "record", "run", "digest", "snapshot", "tip", "extra",
                                    "future", "source", "responsible", "reason", "unfenced_flag"])
def test_rejected_inputs_leave_no_entry(case, change):
    _doubt(case)
    document, changes = case.evidence(HEAD), {}
    edits = dict(self_review=dict(observer="principal:operator"), record=dict(record="3" * 64),
                 run=dict(run="3" * 64), extra=dict(note="x"), future=dict(observed_at="2026-11-12T05:00:00Z"),
                 source=dict(source="executor_memory"), unfenced_flag=dict(writer_fenced=1))
    document.update(edits.get(change, {}))
    if change == "digest":
        changes["pins"] = dict(evidence=["sha256:" + "0" * 64])
    if change == "snapshot":
        changes["pins"] = dict(journal_snapshot="sha256:" + "0" * 64)
    if change == "tip":
        changes["tip"] = "sha256:" + "0" * 64
    if change == "responsible":
        changes["responsible"] = ""
    if change == "reason":
        changes["reason"] = "  "
    assert case.decide("confirmed", document, **changes)["status"] == "BLOCKED"
    assert not list(case.ledger.iterdir())
    assert case.decide("confirmed", case.evidence(HEAD))["status"] == "PASS"


@pytest.mark.parametrize("state", ["new", "collection_in_doubt", "sealed"])
def test_earlier_states_are_not_closable(case, state):
    if state == "collection_in_doubt":
        case.steps.collect.side_effect = TimeoutError()
        case.steps.recover.return_value = None
    if state == "sealed":
        case.steps.preflight.side_effect = [True, False]
    if state != "new":
        case.runner.run()
    assert case.runner.status().status == state
    assert case.decide("insufficient")["status"] == "BLOCKED"
    assert not list(case.ledger.iterdir())
    if state == "sealed":
        case.steps.preflight.side_effect = None
        assert case.runner.resume().status == "complete"
        case.steps.publish.assert_called_once()


@pytest.mark.parametrize("committed", [False, True])
def test_interrupted_append_is_retried_once(case, monkeypatch, committed):
    _doubt(case)
    write = closure.atomic_write_b2_json_out

    def interrupted(*args, **kwargs):
        if committed:
            write(*args, **kwargs)
        raise OSError("interrupted")

    monkeypatch.setattr(closure, "atomic_write_b2_json_out", interrupted)
    assert case.decide("confirmed", case.evidence(HEAD))["status"] == "BLOCKED"
    monkeypatch.setattr(closure, "atomic_write_b2_json_out", write)
    (case.ledger / ".b2-out.leftover").touch(mode=0o600)
    if committed:
        assert case.decide("confirmed", case.evidence(HEAD), reason="changed")["status"] == "BLOCKED"
    first = case.decide("confirmed", case.evidence(HEAD))
    assert first == case.decide("confirmed", case.evidence(HEAD))
    assert first["sequence"] == 1 and len(list(case.ledger.glob("*.closure.*.json"))) == 1
    _no_repeat(case)


def test_tampered_or_unsafe_ledger(case):
    _doubt(case)
    first = case.decide("insufficient")
    tip = first["entry_digest"]
    case.ledger.chmod(0o755)
    assert closure.review(case.ledger, case.run, trusted_tip_digest=tip)["status"] == "BLOCKED"
    case.ledger.chmod(0o700)
    path = next(case.ledger.glob("*.closure.1.json"))
    path.write_text(json.dumps(dict(json.loads(path.read_text()), reason="edited")))
    assert closure.review(case.ledger, case.run, trusted_tip_digest=tip)["status"] == "BLOCKED"
    path.unlink()
    assert closure.review(case.ledger, case.run, trusted_tip_digest=tip)["status"] == "BLOCKED"
    assert case.decide("confirmed", case.evidence(HEAD), tip=tip)["status"] == "BLOCKED"


def test_command_line(case, capsys):
    _doubt(case)
    document = case.evidence(HEAD)
    request = dict(disposition="confirmed", responsible="principal:operator", reason="case review",
                   decided_at=DECIDED)
    inputs, pins = case.root / "inputs.json", case.root / "anchors.json"
    inputs.write_text(json.dumps(dict(request=request, evidence=[document])))
    pins.write_text(json.dumps(dict(journal_snapshot=checkpoint_digest(case.journal, case.run),
                                    evidence=[_digest(document)], tip=None)))
    common = ["--ledger", str(case.ledger), "--run-digest", case.run]
    assert closure.main(["reconcile", *common, "--journal", str(case.journal), "--inputs", str(inputs),
                         "--pins", str(pins)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert closure.main(["review", *common, "--tip", result["entry_digest"]]) == 0
    assert json.loads(capsys.readouterr().out)["disposition"] == "confirmed"
    assert closure.main(["review", *common]) == 1
    assert str(case.root) not in capsys.readouterr().out


def test_relative_alias_cannot_write_into_journal(case, monkeypatch):
    _doubt(case)
    monkeypatch.chdir(case.root)
    before = checkpoint_digest(case.journal, case.run)
    request = dict(disposition="insufficient", responsible="principal:operator", reason="review", decided_at=DECIDED)
    pins = dict(journal_snapshot=before, evidence=[], tip=None)
    result = closure.reconcile(case.journal, case.run, case.journal.relative_to(case.root), request, [], pins)
    assert result["status"] == "BLOCKED"
    assert checkpoint_digest(case.journal, case.run) == before


def test_retry_requires_durable_directory(case, monkeypatch):
    import os
    import stat
    _doubt(case)
    sync = os.fsync

    def fail(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory unavailable")
        sync(fd)

    with monkeypatch.context() as ctx:
        ctx.setattr(os, "fsync", fail)
        assert case.decide("insufficient")["status"] == "BLOCKED"
        assert len(list(case.ledger.glob("*.closure.*.json"))) == 1
        assert case.decide("insufficient")["status"] == "BLOCKED"
    assert case.decide("insufficient")["status"] == "PASS"


def test_no_inherited_observations_on_record_change(case, monkeypatch):
    _doubt(case)
    prior = case.decide("insufficient", case.evidence())
    facts = closure._journal(case.journal, case.run)
    monkeypatch.setattr(closure, "_journal", lambda *_: dict(facts, record="a"*64))
    assert case.decide("closed_inconclusive", tip=prior["entry_digest"])["status"] == "BLOCKED"
