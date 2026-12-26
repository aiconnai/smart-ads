from functools import partial

import pytest

from tests.readiness_ops._h2 import enrolled, receipt, sample
from tests.readiness_ops.test_private_roles import (
    _custodian, _publication_denied, cycle, db, heads, packet, private, role_keys, setup,
)
from tools.readiness_ops import postgres_fence as fence, private_publication as pub
from tools.readiness_ops.live_certification_db import LiveCertHeadConflictError
from tools.readiness_ops.private_custody import PrivateCustodyError


def prepare(tmp_path, private, *, previous=None, role="approver"):
    store, world, record = enrolled(tmp_path, _custodian(private))
    head = heads._advance()
    payload = pub.payload_for(private.lease, heads._IDENT, head, previous, private.installation)
    grant = receipt(store, record, "publication", role, payload)
    return partial(pub.publish, private.owner, store, grant, sample(3), record=record, subject=world.subject,
                   challenge="challenge_0000000000000003", lease=private.lease, identity=heads._IDENT,
                   head=head, expected_previous=previous, installation=private.installation)


def test_scoped_publication(private, tmp_path):
    _publication_denied(private, private.executor, private.lease)
    run = prepare(tmp_path, private)
    with pytest.raises(ValueError):
        run(head=heads._advance("e"))
    row = run()
    assert private.head.read_head(heads._IDENT) == row
    store, grant = run.args[1:3]
    parsed = store.verify_bound_receipt(grant, sample(5))
    assert store.is_receipt_consumed(receipt_digest=parsed.receipt_digest)
    assert fence.PostgresFence(private.owner).reconcile_effect(private.ceremony, "publication:" + parsed.receipt_digest)
    with pytest.raises(PrivateCustodyError):
        run()
    _publication_denied(private, private.executor, private.lease)


def test_wrong_role(private, tmp_path):
    with pytest.raises(PrivateCustodyError):
        prepare(tmp_path, private, role="reviewer")()
    assert private.head.read_head(heads._IDENT) is None


def test_cas_loss_rolls_back_effect(private, tmp_path):
    run = prepare(tmp_path, private, previous=heads._advance("e").head_locator)
    store, grant = run.args[1:3]
    parsed = store.verify_bound_receipt(grant, sample(5))
    with pytest.raises(LiveCertHeadConflictError):
        run()
    assert not store.is_receipt_consumed(receipt_digest=parsed.receipt_digest)
    assert private.head.read_head(heads._IDENT) is None
    assert fence.PostgresFence(private.owner).reconcile_effect(private.ceremony, "publication:" + parsed.receipt_digest) is None


def test_approval_cannot_change_result(tmp_path):
    from types import SimpleNamespace
    from tests.readiness_ops._private_contract import SUBJECT
    fake = SimpleNamespace(ceremony=SUBJECT["ceremony_digest"], first=SUBJECT["checkpoint_digest"],
                           installation="synthetic", owner=lambda: pytest.fail("database opened before verification"))
    fake.lease = fence.WriterLease(fake.ceremony, 1, "synthetic")
    run = prepare(tmp_path, fake)
    with pytest.raises(ValueError, match="approval"):
        run(head=heads._advance("e"))
