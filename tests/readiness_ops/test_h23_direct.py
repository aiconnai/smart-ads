"""Direct login only on the CI disposable trust socket. No external database."""
import os
import time
from functools import partial

import pytest

from tests.readiness_ops.test_h22_integration import (
    cycle, enrolled, flags, setup, role_keys, packet, db, private, broker, scenario, heads, receipt, sample,
    private_rehearsal, private_managed, private_reconciliation,
)
from tests.readiness_ops.test_private_roles import _sql, _denied


def direct(private, broker):
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    dsn = os.environ["SMART_ADS_TEST_POSTGRES_DSN"]
    params = conninfo_to_dict(dsn)
    socket = os.environ["PG18_SOCK_A"]
    assert socket.startswith("/") and "," not in socket and params["host"] == socket
    assert not set(params).intersection({"password", "passfile", "hostaddr", "service"})
    assert not any(os.getenv(k) for k in ("PGPASSWORD", "PGPASSFILE", "PGHOSTADDR", "PGSERVICE"))
    assert private.schema.startswith("provider_test_") and broker.names == private_managed.role_names(private.schema)
    assert params["dbname"] == os.environ["SMART_ADS_TEST_PG_CONFIRM_DB"]
    role = broker.names["broker"]
    conn = None
    _sql(private.owner, f"ALTER ROLE {role} LOGIN")
    try:
        conn = psycopg.connect(host=socket, user=role, dbname=params["dbname"], connect_timeout=5,
                               autocommit=True, options=f"-c search_path={private.schema}")
    finally:
        try:
            _sql(private.owner, f"ALTER ROLE {role} NOLOGIN")
        except BaseException:
            if conn is not None:
                conn.close()
            raise
    try:
        conn.execute("RESET SESSION AUTHORIZATION")
        assert conn.execute("SELECT current_user::text, session_user::text").fetchone() == (role, role)
        assert conn.execute("SELECT rolsuper, rolcreaterole FROM pg_catalog.pg_roles WHERE rolname=current_user").fetchone() == (False, False)
        return conn
    except BaseException:
        conn.close()
        raise


@pytest.mark.parametrize("loss", ["none", "before", "after"])
def test_direct_session(tmp_path, flags, enrolled, private, broker, loss, monkeypatch):
    args = scenario(tmp_path, flags, enrolled)
    adm, store = args["admission"], args["store"]
    subject = adm["case"]["contract"]["subject"]
    proposal = dict(lease=private.lease, identity=heads._IDENT, head=heads._advance(),
                    expected_previous=None, installation=broker.installation)
    grants = []

    def sign(payload):
        grants.append(receipt(store, adm["record"], "publication", "approver", payload, 4))
        return grants[0]

    connect = partial(direct, private, broker)
    _denied(connect, f"SELECT * FROM {private.schema}.live_certification_head", "SET ROLE postgres")
    original = store.consume_receipt

    def consume(envelope, *a, **kw):
        if envelope["receipt_kind"] == "publication":
            items = kw["check_revocation_items"]
            assert adm["image"] in items and adm["approval"]["payload"]["composition"] in items
        if envelope["receipt_kind"] != "publication" or loss == "none":
            return original(envelope, *a, **kw)
        if loss == "after":
            original(envelope, *a, **kw)
        connection.close()
        raise ConnectionError("synthetic interruption")

    monkeypatch.setattr(store, "consume_receipt", consume)
    with connect() as connection:
        pid = connection.info.backend_pid
        args.update(simulate=lambda _: proposal, approve=lambda: (sample(5), "challenge_0000000000000005", sign),
                    publish=partial(private_managed.publish, lambda: connection, authority=private.owner))
        report = private_rehearsal.run(**args)
    assert report["state"] == ("PUBLISHED" if loss == "none" else "QUARANTINED")
    assert private_rehearsal.run(**args)["state"] == "BLOCKED"
    deadline = time.monotonic() + 5
    while _sql(private.owner, "SELECT 1 FROM pg_stat_activity WHERE pid=%s", (pid,)):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    private_managed.quarantine(private.owner)
    result = private_reconciliation.reconcile(private.owner, store, latest=args["latest"], record=adm["record"],
                                             clock=sample(7), challenge="challenge_0000000000000007", subject=subject,
                                             admission=adm["approval"], approval=grants[0], candidate=proposal)
    assert result["state"] == {"none": "CONFIRMED", "before": "NO_COMMIT", "after": "REVIEW"}[loss]
    assert not result["retry"] and not result["release"]


def test_set_role_alone_cannot_publish(private, broker):
    import psycopg
    with direct(private, broker) as conn:
        conn.execute(f"SET ROLE {broker.names['publisher']}")
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            with conn.transaction():
                private.head._cas_in_cursor(conn.cursor(), heads._IDENT, None, lambda *_: heads._advance())
    assert private.head.read_head(heads._IDENT) is None
    row = private.head.compare_and_set(heads._IDENT, expected_previous=None, build=lambda *_: heads._advance())
    with direct(private, broker) as conn:
        conn.execute(f"SET ROLE {broker.names['publisher']}")
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            with conn.transaction():
                private.head._cas_in_cursor(conn.cursor(), heads._IDENT, row.head_locator, lambda *_: heads._advance("a"))
    assert private.head.read_head(heads._IDENT) == row


def test_quarantine_disables_actual_login(private, broker):
    _sql(private.owner, f"ALTER ROLE {broker.names['broker']} LOGIN")
    private_managed.quarantine(private.owner)
    assert _sql(private.owner, "SELECT rolcanlogin FROM pg_roles WHERE rolname=%s", (broker.names["broker"],)) == [(False,)]


def test_failed_role_admin_keeps_lease_revoked(private, broker, monkeypatch):
    def denied(*_):
        raise PermissionError

    monkeypatch.setattr(private_managed, "_disable_login", denied)
    with pytest.raises(private_managed.PrivateManagedError):
        private_managed.quarantine(private.owner)
    assert _sql(private.owner, "SELECT lease_state FROM ceremony_writer_fence") == [("revoked",)]
    private_managed.audit(private.owner, quarantined=True)


def test_open_broker_cannot_produce_successful_containment(private, broker):
    with direct(private, broker) as session:
        session.execute("BEGIN")
        with pytest.raises(private_managed.PrivateManagedError):
            private_managed.quarantine(private.owner)
        assert _sql(private.owner, "SELECT lease_state FROM ceremony_writer_fence") == [("revoked",)]
        session.execute("ROLLBACK")
    private_managed.quarantine(private.owner)


def test_uncommitted_replacement_blocks_containment(private, broker):
    private_managed.quarantine(private.owner)
    with private.owner() as conn:
        conn.execute("BEGIN")
        conn.execute("UPDATE ceremony_writer_fence SET generation=generation+1, lease_state='active', lease_hash=%s",
                     ("sha256:" + "a" * 64,))
        with pytest.raises(private_managed.PrivateManagedError):
            private_managed.quarantine(private.owner)
        conn.execute("COMMIT")
    private_managed.quarantine(private.owner)
    assert _sql(private.owner, "SELECT generation, lease_state FROM ceremony_writer_fence") == [(2, "revoked")]


def test_permissive_policy_fails_audit(private, broker):
    _sql(private.owner, "CREATE POLICY drift ON live_certification_head FOR UPDATE USING (true) WITH CHECK (true)")
    with pytest.raises(private_managed.PrivateManagedError):
        private_managed.audit(private.owner)
