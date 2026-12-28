"""Tests for H3.1 one-shot supervisor permit issuer and Pipe IPC boundary."""
import json
import multiprocessing
import os
import pickle
import threading

import pytest

from tests.readiness_ops._h2 import enrolled, receipt, sample
from tests.readiness_ops.test_h22_managed import broker
from tests.readiness_ops.test_h23_direct import direct
from tests.readiness_ops.test_private_roles import (
    _custodian, _sql, cycle, db, heads, packet, private, role_keys, setup,
)
from tools.readiness_ops import private_managed
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.private_publication import payload_for
from tools.runtime_host import h31_permit as permit

_SCHEMA = "provider_test_" + "a" * 32
_DIGEST = "sha256:" + "b" * 64


def _payload():
    return {
        "installation": "sha256:" + "1" * 64, "ceremony": "sha256:" + "2" * 64, "generation": 1,
        "identity": "sha256:" + "3" * 64, "previous": None,
        "result": {"content_digest": "sha256:" + "4" * 64}, "transition": {"content_digest": "sha256:" + "5" * 64},
        "certificate": {"content_digest": "sha256:" + "6" * 64}, "fingerprint": "sha256:" + "7" * 64,
        "published": "2026-12-28T13:42:00Z", "admission": "sha256:" + "8" * 64, "manifest": "sha256:" + "9" * 64,
    }


def _live_case(private, broker, tmp_path):
    store, world, rec = enrolled(tmp_path, _custodian(private))
    profile = dict(contract=rec.contract_digest, composition="sha256:" + "e" * 64,
                   clock_key=sample(1)["integrity"]["key_id"], schema="smart_ads/offline_admission/v1",
                   image="sha256:" + "d" * 64)
    admission = receipt(store, rec, "admission", "reviewer", profile)
    proof = store.verify_bound_receipt(admission, sample(3))
    store.consume_receipt(admission, sample(3))
    head = heads._advance()
    payload = dict(payload_for(private.lease, heads._IDENT, head, None, broker.installation),
                   manifest=_digest(profile), admission=proof.receipt_digest)
    grant = receipt(store, rec, "publication", "approver", payload, 4)
    verified = store.verify_bound_receipt(grant, sample(5))
    pub_kwargs = dict(record=rec, subject=world.subject, challenge="challenge_0000000000000005", lease=private.lease,
                      identity=heads._IDENT, head=head, expected_previous=None, installation=broker.installation,
                      admission=admission)
    return store, grant, verified.receipt_digest, payload, pub_kwargs


def _supervise(pipe, schema, pid, digest, payload):
    # Spawned by the disposable CI harness. No live connections are inherited.
    import psycopg
    private_managed.role_names(schema)

    def owner():
        return psycopg.connect(os.environ["SMART_ADS_TEST_POSTGRES_DSN"], autocommit=True,
                               connect_timeout=5, options=f"-c search_path={schema}")

    with pipe:
        issuer = permit.PermitIssuer(owner=owner, schema=schema, broker_pid=pid,
                                     receipt_digest=digest, expected_payload=payload, timeout_s=10)
        issuer.serve_once(pipe)
        assert issuer.consumed
        with pytest.raises(permit.PermitError, match="replay"):
            issuer.issue("999", schema, digest, payload)


def test_publish_via_pipe_without_owner_in_publisher(private, broker, tmp_path):
    store, grant, digest, payload, pub_kwargs = _live_case(private, broker, tmp_path)
    ctx = multiprocessing.get_context("spawn")
    srv, cli = ctx.Pipe(duplex=True)
    with srv, cli, direct(private, broker) as conn:
        child = ctx.Process(target=_supervise, args=(srv, private.schema, conn.info.backend_pid, digest, payload))
        child.start()
        srv.close()
        try:
            row = private_managed.publish(
                lambda: conn, store, grant, sample(5), issue=permit.pipe_issuer(cli, timeout_s=12), **pub_kwargs,
            )
        finally:
            cli.close()
            child.join(timeout=15)
            if child.is_alive():
                child.kill()
                child.join(timeout=5)
    assert child.exitcode == 0
    assert row == private.head.read_head(heads._IDENT)
    assert _sql(private.owner, f"SELECT receipt FROM {private.schema}.publication_permit") == [(digest,)]


def test_direct_rejects_tamper_wrong_pid_tx_and_replay(private, broker, tmp_path):
    _, _, digest, payload, _ = _live_case(private, broker, tmp_path)
    with direct(private, broker) as conn:
        pid = conn.info.backend_pid
        with conn.transaction():
            tx = conn.execute("SELECT pg_catalog.pg_current_xact_id()::text").fetchone()[0]
            tamper_issuer = permit.PermitIssuer(
                owner=private.owner, schema=private.schema, broker_pid=pid,
                receipt_digest=digest, expected_payload=payload,
            )
            with pytest.raises(permit.PermitError) as exc:
                tamper_issuer.issue(tx, private.schema, digest, dict(payload, fingerprint="sha256:" + "0" * 64))
            assert exc.value.code == "tamper"
            with pytest.raises(permit.PermitError) as exc:
                tamper_issuer.issue(tx, private.schema, digest, payload)
            assert exc.value.code == "replay"
            for bad_pid, bad_tx in ((pid + 100000, tx), (pid, str(int(tx) + 1))):
                issuer = permit.PermitIssuer(
                    owner=private.owner, schema=private.schema, broker_pid=bad_pid,
                    receipt_digest=digest, expected_payload=payload,
                )
                with pytest.raises(permit.PermitError) as exc:
                    issuer.issue(bad_tx, private.schema, digest, payload)
                assert exc.value.code == "session"
            count = f"SELECT count(*) FROM {private.schema}.publication_permit"
            assert _sql(private.owner, count) == [(0,)]
            control = permit.PermitIssuer(
                owner=private.owner, schema=private.schema, broker_pid=pid,
                receipt_digest=digest, expected_payload=payload,
            )
            control.issue(tx, private.schema, digest, payload)
            assert control.consumed and _sql(private.owner, count) == [(1,)]
            with pytest.raises(permit.PermitError, match="replay"):
                control.issue(tx, private.schema, digest, payload)
        stale_issuer = permit.PermitIssuer(
            owner=private.owner, schema=private.schema, broker_pid=pid,
            receipt_digest=digest, expected_payload=payload,
        )
        with pytest.raises(permit.PermitError) as exc:
            stale_issuer.issue(tx, private.schema, digest, payload)
        assert exc.value.code == "session"
    assert _sql(private.owner, count) == [(1,)]


class _FakeCursor:
    def __init__(self, schema=_SCHEMA, row=(18, "idle in transaction", "742", "in progress"), fail_insert=False):
        self.schema, self.row, self.fail_insert, self.inserts = schema, row, fail_insert, []

    def execute(self, sql, params=()):
        if sql.startswith("INSERT INTO "):
            if self.fail_insert:
                raise RuntimeError("SECRET_DSN_LEAK")
            self.inserts.append((sql, params))

    def fetchall(self):
        return [] if self.row is None else [self.row]


def _patch_db(monkeypatch, cur):
    monkeypatch.setattr(permit.fence, "_run_tx", lambda owner, fn: fn(owner()))
    monkeypatch.setattr(permit.private_roles, "_target", lambda c: c.schema)
    return lambda: cur


def _send_bg(conn, raw):
    def run():
        try:
            conn.send_bytes(raw)
        except OSError:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def test_ipc_strict_json_bounds_and_no_leaks(monkeypatch):
    payload = _payload()
    cur = _FakeCursor()
    owner = _patch_db(monkeypatch, cur)
    bad_frames = [
        pickle.dumps({"v": 1, "tx": "742"}),
        json.dumps({"v": 1, "tx": "742", "schema": _SCHEMA, "receipt_digest": _DIGEST,
                    "payload": payload, "dsn": "postgres://SECRET_DSN"}).encode(),
        b'{"v":1,"v":1,"tx":"742"}',
        b'{"v":1,"tx":NaN}',
        b" " * (permit.MAX_FRAME_BYTES + 1),
    ]
    for raw in bad_frames:
        srv, cli = multiprocessing.Pipe(duplex=True)
        with srv, cli:
            issuer = permit.PermitIssuer(owner=owner, schema=_SCHEMA, broker_pid=42, receipt_digest=_DIGEST, expected_payload=payload)
            sender = _send_bg(cli, raw)
            try:
                with pytest.raises(permit.PermitError) as exc:
                    issuer.serve_once(srv)
                assert exc.value.code == "invalid" and "SECRET_DSN" not in str(exc.value)
                if len(raw) <= permit.MAX_FRAME_BYTES:
                    assert cli.poll(1.0)
                    reply = cli.recv_bytes(permit.MAX_REPLY_BYTES)
                    assert json.loads(reply) == {"v": 1, "ok": False, "code": "invalid"}
            finally:
                # The size limit can reject the header before the sender writes the body.
                # Release a blocked write, then join before closing the sender's handle.
                srv.close()
                sender.join(timeout=2.0)
                assert not sender.is_alive()
    assert cur.inserts == []
    leak_cur = _FakeCursor(fail_insert=True)
    srv, cli = multiprocessing.Pipe(duplex=True)
    with srv, cli:
        issuer = permit.PermitIssuer(owner=_patch_db(monkeypatch, leak_cur), schema=_SCHEMA, broker_pid=42, receipt_digest=_DIGEST, expected_payload=payload)
        t = threading.Thread(target=lambda: pytest.raises(permit.PermitError, issuer.serve_once, srv), daemon=True)
        t.start()
        with pytest.raises(permit.PermitError) as exc:
            permit.pipe_issuer(cli, timeout_s=2.0)("742", _SCHEMA, _DIGEST, payload)
        t.join(timeout=2.0)
        assert not t.is_alive()
        assert exc.value.code == "denied" and "SECRET_DSN_LEAK" not in str(exc.value) and "SECRET_DSN_LEAK" not in repr(issuer)


def test_fail_closed_guards_timeouts_and_client_replay(monkeypatch):
    payload = _payload()
    with pytest.raises(permit.PermitError) as exc:
        permit.PermitIssuer(owner=lambda: None, schema="public", broker_pid=42, receipt_digest=_DIGEST, expected_payload=payload)
    assert exc.value.code == "invalid"
    for row in ((17, "idle in transaction", "742", "in progress"), (18, "idle in transaction (aborted)", "742", "in progress"), None):
        issuer = permit.PermitIssuer(owner=_patch_db(monkeypatch, _FakeCursor(row=row)), schema=_SCHEMA, broker_pid=42, receipt_digest=_DIGEST, expected_payload=payload)
        with pytest.raises(permit.PermitError) as exc:
            issuer.issue("742", _SCHEMA, _DIGEST, payload)
        assert exc.value.code == "session"
    mutated = dict(payload)
    issuer = permit.PermitIssuer(owner=_patch_db(monkeypatch, _FakeCursor()), schema=_SCHEMA, broker_pid=42, receipt_digest=_DIGEST, expected_payload=mutated)
    mutated["generation"] = True
    with pytest.raises(permit.PermitError) as exc:
        issuer.issue("742", _SCHEMA, _DIGEST, mutated)
    assert exc.value.code == "tamper"
    srv, cli = multiprocessing.Pipe(duplex=True)
    with srv, cli:
        slow = permit.PermitIssuer(owner=_patch_db(monkeypatch, _FakeCursor()), schema=_SCHEMA, broker_pid=42, receipt_digest=_DIGEST, expected_payload=payload, timeout_s=0.02)
        with pytest.raises(permit.PermitError) as exc:
            slow.serve_once(srv)
        assert exc.value.code == "timeout" and slow.consumed
    srv, cli = multiprocessing.Pipe(duplex=True)
    with srv, cli:
        client = permit.pipe_issuer(cli, timeout_s=0.02)
        with pytest.raises(permit.PermitError) as exc:
            client("742", _SCHEMA, _DIGEST, payload)
        assert exc.value.code == "timeout" and not cli.poll()
        with pytest.raises(permit.PermitError) as exc:
            client("742", _SCHEMA, _DIGEST, payload)
        assert exc.value.code == "replay"


def test_ack_loss_keeps_issuer_consumed(monkeypatch):
    payload = _payload()
    cur = _FakeCursor()
    issuer = permit.PermitIssuer(owner=_patch_db(monkeypatch, cur), schema=_SCHEMA, broker_pid=42,
                                 receipt_digest=_DIGEST, expected_payload=payload)

    def lose(*args):
        raise OSError("not for logs")

    monkeypatch.setattr(permit, "_send_reply", lose)
    srv, cli = multiprocessing.Pipe()
    with srv, cli:
        cli.send_bytes(json.dumps(dict(v=1, tx="742", schema=_SCHEMA, receipt_digest=_DIGEST, payload=payload)).encode())
        with pytest.raises(permit.PermitError) as exc:
            issuer.serve_once(srv)
    assert exc.value.code == "unconfirmed" and issuer.consumed and len(cur.inserts) == 1


def test_channel_failure_burns_approval_without_head(private, broker, tmp_path):
    store, grant, digest, _, kwargs = _live_case(private, broker, tmp_path)

    def fail(*args):
        assert store.is_receipt_consumed(receipt_digest=digest)
        raise permit.PermitError("timeout")

    for channels in ({}, dict(authority=private.owner, issue=fail)):
        with pytest.raises(private_managed.PrivateManagedError, match="exactly one"):
            private_managed.publish(broker.connect, store, grant, sample(5), **kwargs, **channels)
    assert not store.is_receipt_consumed(receipt_digest=digest)
    with direct(private, broker) as conn:
        with pytest.raises(permit.PermitError, match="timeout"):
            private_managed.publish(lambda: conn, store, grant, sample(5), issue=fail, **kwargs)
    assert store.is_receipt_consumed(receipt_digest=digest)
    assert private.head.read_head(heads._IDENT) is None
    assert _sql(private.owner, f"SELECT count(*) FROM {private.schema}.publication_permit") == [(0,)]
