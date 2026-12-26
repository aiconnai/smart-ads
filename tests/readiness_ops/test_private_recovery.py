import pytest

from tests.readiness_ops._h2 import enrolled, receipt, sample
from tools.readiness_ops.private_recovery import inventory, reconcile, recovery_plan


def rehearsal(tmp_path):
    store, world, record = enrolled(tmp_path)
    restored = dict(database=b"pg", volume=b"journal", ledger=b"events",
                    objects={"key": ("version1", b"snapshot")}, required={"key": "version1"})
    backup = inventory(**restored)
    plan = recovery_plan("original", "copy", 1, world.subject["checkpoint_digest"], backup)
    isolation = receipt(store, record, "isolation", "supervisor", plan)
    proof = store.verify_bound_receipt(isolation, sample(8))
    grant = receipt(store, record, "recovery", "custodian", dict(plan, isolation_digest=proof.receipt_digest), 4)
    return dict(store=store, record=record, subject=world.subject, isolation=isolation, approval=grant,
                isolation_clock=sample(5), isolation_challenge="challenge_0000000000000005",
                clock=sample(6), challenge="challenge_0000000000000006", source="original", target="copy",
                generation=1, backup=backup, restored=restored)


def test_reconciliation_is_one_shot_and_never_activates(tmp_path):
    args = rehearsal(tmp_path)
    result = reconcile(**args)
    assert result["state"] == "RECONCILED" and result["quarantine"] and not result["effect_authorized"]
    assert reconcile(**args)["state"] == "QUARANTINED"


@pytest.mark.parametrize("field", ["isolation", "approval", "target", "generation", "database", "volume", "ledger",
                                   "objects", "required", "content", "challenge"])
def test_quarantine_on_drift(tmp_path, field):
    args = rehearsal(tmp_path)
    if field == "content":
        args["restored"]["objects"]["key"] = ("version1", b"other")
    elif field in args["restored"]:
        args["restored"][field] = {} if field in ("objects", "required") else b"other"
    else:
        args[field] = {"target": "original", "generation": 2}.get(field)
    assert reconcile(**args)["state"] == "QUARANTINED"


def test_invalid_grant_preserves_isolation_proof(tmp_path):
    args = rehearsal(tmp_path)
    bad = reconcile(**dict(args, approval=None))
    assert bad["quarantine"]
    assert reconcile(**args)["state"] == "RECONCILED"
    assert args["store"].is_receipt_consumed(nonce=args["isolation"]["nonce"])
