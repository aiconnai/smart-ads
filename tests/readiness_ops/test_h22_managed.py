from types import SimpleNamespace

import pytest

from tests.readiness_ops._h2 import enrolled, receipt, sample
from tests.readiness_ops.test_private_roles import (
    _custodian, _denied, _sessions, _sql, cycle, db, heads, packet, private, role_keys, setup,
)
from tools.readiness_ops import postgres_fence as fence, private_managed as managed
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.private_publication import payload_for


@pytest.fixture
def broker(private):
    names = managed.role_names(private.schema)

    def install(cur):
        for statement in managed.migration(private.schema):
            cur.execute(statement)

    fence._run_tx(private.owner, install)
    try:
        yield SimpleNamespace(connect=_sessions(private.owner, names).broker,
                              installation=managed.installation(private.owner), names=names)
    finally:
        for name in names.values():
            _sql(private.owner, f"DROP OWNED BY {name}")
            _sql(private.owner, f"DROP ROLE {name}")


def test_migration_requires_disposable_schema():
    with pytest.raises(fence.FenceError):
        managed.migration("public")


def test_broker_has_no_direct_grants(private, broker):
    _denied(broker.connect, f"SELECT * FROM {private.schema}.live_certification_head")
    _denied(private.executor, f"SET ROLE {broker.names['publisher']}")
    _sql(private.owner, f"GRANT DELETE ON live_certification_head TO {broker.names['publisher']}")
    with pytest.raises(managed.PrivateManagedError):
        managed.audit(private.owner)
    managed.quarantine(private.owner)
    managed.audit(private.owner, quarantined=True)
    assert managed.installation(private.owner, quarantined=True) == broker.installation


def test_preinstalled_publisher(private, broker, tmp_path):
    store, world, rec = enrolled(tmp_path, _custodian(private))
    profile = dict(contract=rec.contract_digest, composition="sha256:" + "e"*64, clock_key=sample(1)["integrity"]["key_id"],
                   schema="smart_ads/offline_admission/v1", image="sha256:" + "d"*64)
    admission = receipt(store, rec, "admission", "reviewer", profile)
    proof = store.verify_bound_receipt(admission, sample(3))
    head = heads._advance()
    payload = payload_for(private.lease, heads._IDENT, head, None, broker.installation)
    grant = receipt(store, rec, "publication", "approver",
                    dict(payload, manifest=_digest(profile), admission=proof.receipt_digest), 4)
    args = dict(record=rec, subject=world.subject, challenge="challenge_0000000000000005", lease=private.lease,
                identity=heads._IDENT, head=head, expected_previous=None, installation=broker.installation,
                admission=admission, authority=private.owner)
    with pytest.raises(ValueError, match="not consumed"):
        managed.publish(broker.connect, store, grant, sample(5), **args)
    store.consume_receipt(admission, sample(3))
    row = managed.publish(broker.connect, store, grant, sample(5), **args)
    assert row == private.head.read_head(heads._IDENT)
    assert broker.installation == managed.installation(private.owner)
    managed.quarantine(private.owner)
    assert fence.PostgresFence(private.owner).status(private.ceremony).lease_state == "revoked"


def test_ambiguous_schema_path(private, broker):
    def ambiguous(cur):
        cur.execute(f"SET LOCAL search_path TO {private.schema}, public")
        managed._broker_target(cur)

    with pytest.raises(managed.private_roles.PrivateRolesError):
        fence._run_tx(broker.connect, ambiguous)
