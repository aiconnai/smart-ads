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
                    publish=partial(private_managed.publish, lambda: connection))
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
