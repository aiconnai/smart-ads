"""Synthetic integration under one custody record. Only v3 is stubbed here, tested separately on real files."""
from functools import partial

from tests.readiness_ops._h2 import IDS, enrolled, receipt, sample
from tests.readiness_ops._private_contract import CREDENTIAL_REFS, private_world
from tests.readiness_ops.test_private_composition import _case
from tests.readiness_ops.test_private_roles import cycle, db, heads, packet, private, role_keys, setup
from tools.readiness_ops import postgres_fence, private_admission, private_composition, private_contract
from tools.readiness_ops import private_publication, private_recovery


def test_admit_publish_isolate_reconcile(tmp_path, private, monkeypatch):
    case = _case()
    decision = case["decision_report"]
    decision.update(ceremony_digest=private.ceremony, checkpoint_digest=private.first)
    monkeypatch.setattr("tools.readiness_ops.decision.assess", lambda: decision)
    subject = private_contract.bind(decision, case["evidence"], case["environment_ref"])
    world = private_world(lambda c: c.update(subject=subject))
    world.subject.update(subject)
    store, _, rec = enrolled(tmp_path, world)
    case.update(contract=world.contract, registered_digest=private_composition.composition_digest(
        subject, case["descriptors"], CREDENTIAL_REFS))
    config = dict(case=case, image="sha256:" + "e" * 64, clock_key=IDS["clock"])
    issue = partial(receipt, store, rec)
    admission = issue("admission", "reviewer", private_admission.manifest(**config))
    result = private_admission.admit(store, admission, sample(3), challenge="challenge_0000000000000003",
                                     record=rec, decision_inputs=(), **config)
    assert result["state"] == "ADMITTED" and not result["effect_authorized"]
    head = heads._advance()
    payload = private_publication.payload_for(private.lease, heads._IDENT, head, None, private.installation)
    row = private_publication.publish(
        private.owner, store, issue("publication", "approver", payload, 4), sample(5),
        record=rec, subject=subject, challenge="challenge_0000000000000005", lease=private.lease,
        identity=heads._IDENT, head=head, expected_previous=None, installation=private.installation)
    assert private.head.read_head(heads._IDENT) == row
    postgres_fence.PostgresFence(private.supervisor).revoke(private.ceremony, expected_generation=1)
    # Only a synthetic export of the published identifier. No claim of a physical cluster restore.
    exported = dict(database=row.head_locator.content_digest.encode(), volume=b"journal", ledger=b"ledger",
                    objects={"manifest": ("1", b"versioned")}, required={"manifest": "1"})
    snapshot = private_recovery.inventory(**exported)
    plan = private_recovery.recovery_plan("source", "target", 1, private.first, snapshot)
    isolation = issue("isolation", "supervisor", plan, 6)
    proof = store.verify_bound_receipt(isolation, sample(7))
    grant = issue("recovery", "custodian", dict(plan, isolation_digest=proof.receipt_digest), 8)
    result = private_recovery.reconcile(
        store, isolation, grant, sample(10), record=rec, subject=subject, source="source", target="target",
        generation=1, backup=snapshot, restored=exported, challenge="challenge_0000000000000010",
        isolation_clock=sample(9), isolation_challenge="challenge_0000000000000009")
    assert result["state"] == "RECONCILED" and result["quarantine"] and not result["dispatch_available"]
