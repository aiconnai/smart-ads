import pytest
from tests.readiness_ops._h2 import enrolled, receipt, sample
from tools.readiness_ops import private_reconciliation as rec


def test_external_witness(tmp_path):
    store, _, record = enrolled(tmp_path)
    signed = receipt(store, record, "anchor", "supervisor", dict(sequence=record.sequence, record=record.record_digest))
    digest = store.verify_bound_receipt(signed, sample(3)).receipt_digest
    args = sample(3), "challenge_0000000000000003"
    assert rec.anchor(store, record, lambda _: (signed, digest), *args) == digest
    with pytest.raises(ValueError):
        rec.anchor(store, record, lambda _: (signed, "stale"), *args)
    assert rec.reconcile(None, store, latest=lambda _: None, record=record, clock=args[0], challenge=args[1]) == dict(
        state="QUARANTINED", operational="BLOCKED", retry=False, release=False)


@pytest.mark.parametrize("consumed,effect,row,state", [
    (True, None, None, "REVIEW"), (False, None, None, "NO_COMMIT"), (False, 1, 1, "CRITICAL"),
    (True, 1, None, "CRITICAL"), (True, None, 1, "CRITICAL"), (True, 2, 1, "CRITICAL")])
def test_split_state(consumed, effect, row, state):
    assert rec.classify(consumed, effect, row, (), 1, {"expected_previous": None}) == state


def test_unchanged_predecessor_is_not_a_lost_head():
    from types import SimpleNamespace
    previous = SimpleNamespace(content_digest="prior")
    candidate = dict(expected_previous=previous, identity="key")
    row = SimpleNamespace(identity="key", head_locator=previous, row_digest="row")
    history = [SimpleNamespace(head_digest="prior", row_digest="row")]
    assert rec.classify(False, None, row, history, 1, candidate) == "NO_COMMIT"
    assert rec.classify(True, None, row, history, 1, candidate) == "REVIEW"
    assert rec.classify(True, None, None, (), 1, candidate) == "CRITICAL"
