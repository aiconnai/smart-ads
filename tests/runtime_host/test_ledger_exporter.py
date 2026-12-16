from __future__ import annotations

from dataclasses import asdict, replace
from types import SimpleNamespace
import sys

import pytest

from tests.runtime_host.test_tigris_store import AnchorVerifier, _anchor, tigris
from tools.runtime_host import ledger_exporter
from tools.runtime_host.ledger_exporter import (
    AnchorHeads, BackupReceipt, ExportError, LedgerExporter, LogicalBackup, TigrisLedgerArchive,
)
from tools.runtime_host.tigris_store import S3Credentials, TigrisExternalAnchorStore
from tools.runtime_ops.external_anchor import ExternalAnchorRecord
from tools.runtime_ops.ledger_events import LedgerEventRecord, compute_ledger_event_digest


def _event(previous: LedgerEventRecord | None, entity: str) -> LedgerEventRecord:
    fields = {
        "event_seq": 1 if previous is None else previous.event_seq + 1,
        "runtime_kind": "catalog", "event_type": "catalog_cut_committed", "entity_ref": entity,
        "recorded_at_utc": "2026-12-15T12:00:00Z", "nonce": None,
        "prev_event_digest": None if previous is None else previous.event_digest,
    }
    return LedgerEventRecord(**fields, event_digest=compute_ledger_event_digest(**fields))


def test_incremental_export_retries_after_immutable_rows_uploaded(tigris, monkeypatch) -> None:
    mock, _, build = tigris
    archive = TigrisLedgerArchive(build())
    verifier = AnchorVerifier()
    anchors = TigrisExternalAnchorStore(build(), verifier=verifier)
    first = _event(None, "cut:first")
    second = _event(first, "cut:second")
    rows = [first]
    queries = []
    closed = False

    class Pg18:
        info = SimpleNamespace(server_version=180006)
        autocommit = True

        def close(self):
            nonlocal closed
            closed = True

    def read(connect, *, after_seq):
        nonlocal closed
        closed = False
        conn = connect()
        queries.append(after_seq)
        conn.close()
        return tuple(rows[after_seq:])

    class InterruptedAnchorStore:
        blocked = True

        def publish_anchor(self, anchor):
            assert closed
            if self.blocked:
                raise RuntimeError("synthetic private publish diagnostic")
            anchors.publish_anchor(anchor)

        def latest_anchor(self):
            return anchors.latest_anchor()

    pointer = InterruptedAnchorStore()
    monkeypatch.setattr(ledger_exporter, "export_ledger_events", read)
    exporter = LedgerExporter(
        connect=Pg18, archive=archive, anchors=pointer, verifier=verifier,
        read_heads=lambda _prev: AnchorHeads(1, "sha256:" + "a" * 64, 0, None),
        sign_anchor=lambda claims: ExternalAnchorRecord(**asdict(claims), signature_digest="sha256:" + "b" * 64),
        utc_now=lambda: "2026-12-15T12:00:00Z", anchor_id="fixture",
    )
    with pytest.raises(ExportError, match="^ledger_export: incremental export failed$"):
        exporter.export_once()
    assert anchors.latest_anchor() is None
    assert archive.read_through(1) == (first,)
    pointer.blocked = False
    first_anchor = exporter.export_once()
    assert first_anchor.ledger_event_digest == first.event_digest
    assert exporter.export_once() == first_anchor
    rows.append(second)
    second_anchor = exporter.export_once()
    assert second_anchor.ledger_event_digest == second.event_digest
    assert second_anchor.ledger_event_seq == second_anchor.anchor_seq == 2
    assert archive.read_through(2) == (first, second)
    assert exporter.export_once() == second_anchor
    assert queries == [0, 0, 0, 0, 1]
    rows[1] = _event(first, "cut:fork")
    with pytest.raises(ExportError):
        exporter.export_once()
    assert anchors.latest_anchor() == second_anchor
    assert sum("/ledger-events/" in path and method == "PUT" for method, path, _ in mock.requests) == 3


def test_pg_dump_custom_backup_independent_destination_and_no_secret_in_argv(tigris, tmp_path) -> None:
    _, config, build = tigris
    primary = build()
    backup = build(replace(config, bucket="backup-bucket", credentials=S3Credentials("backup_access", "backup_signing_key")))
    fake_dump = tmp_path / "pg_dump"
    fake_dump.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print('pg_dump (PostgreSQL) 18.6')\n"
        "else:\n"
        "    assert sys.argv[1:] == ['--format=custom', '--no-password']\n"
        "    assert os.environ['PGPASSWORD'] == 'test-pg-password'\n"
        "    assert os.environ['PGSSLMODE'] == 'require'\n"
        "    assert os.environ['PGCHANNELBINDING'] == 'require'\n"
        "    assert os.environ['PGTARGETSESSIONATTRS'] == 'primary'\n"
        "    assert 'PGSERVICE' not in os.environ\n"
        "    sys.stdout.buffer.write(b'PGDMPsynthetic-custom-format')\n",
        encoding="utf-8",
    )
    fake_dump.chmod(0o700)
    params = {
        "dsn": "postgresql://demo:test-pg-password@pg.example/db?sslmode=require&channel_binding=require",
        "primary_store": primary, "pg_dump": str(fake_dump),
    }
    with pytest.raises(ExportError, match="invalid independent backup"):
        LogicalBackup(**params, backup_store=primary)
    receipt = LogicalBackup(**params, backup_store=backup).export_once()
    assert not primary.has_object(receipt.object_ref)
    assert backup.get_bytes(receipt.object_ref, expected_size_bytes=receipt.size_bytes) == b"PGDMPsynthetic-custom-format"
    fake_dump.write_text(f"#!{sys.executable}\nraise RuntimeError('synthetic-secret')\n", encoding="utf-8")
    with pytest.raises(ExportError, match="^ledger_export: logical backup failed$") as exc:
        LogicalBackup(**params, backup_store=backup).export_once()
    assert exc.value.__context__ is None


def test_scheduled_backup_returns_last_archived_receipt_and_distinguishes_failures(monkeypatch) -> None:
    waits, failures, delivered = [], [], []
    monotonic = iter([0, 1, 11, 21])
    monkeypatch.setattr(ledger_exporter, "time", SimpleNamespace(monotonic=lambda: next(monotonic)))
    first = BackupReceipt("first", 50)
    latest = BackupReceipt("latest", 70)

    def export_once():
        if len(waits) == 2:
            raise RuntimeError("private archive error")
        return first if not waits else latest

    def on_success(receipt):
        if receipt is latest:
            raise RuntimeError("private callback error")
        delivered.append(receipt)

    backup = SimpleNamespace(export_once=export_once)
    stop = SimpleNamespace(is_set=lambda: len(waits) == 3, wait=waits.append)
    result = LogicalBackup.run(backup, stop, interval_seconds=10, on_failure=failures.append, on_success=on_success)
    assert result is latest
    assert delivered == [first]
    assert failures == ["logical_backup_callback_failed", "logical_backup_failed"]


def test_large_backup_archives_and_verifies_manifest_and_parts(tigris, monkeypatch) -> None:
    mock, config, build = tigris
    backup = build(replace(config, bucket="backup-bucket", credentials=S3Credentials("backup_access", "backup_signing_key"),
                           max_object_bytes=512))
    archive = b"PGDMP" + b"a" * 700 + b"b" * 678
    monkeypatch.setattr(LogicalBackup, "_dump", lambda self, file: file.write(archive))
    task = LogicalBackup(dsn="host=db.example", primary_store=build(), backup_store=backup, pg_dump="/bin/false")
    receipt = task.export_once()
    assert receipt.chunked is True and receipt.size_bytes == len(archive)
    parts = tuple(receipt.read_chunks(backup))
    assert [len(part) for part in parts] == [512, 512, len(archive) - 1024]
    assert b"".join(parts) == archive
    part_key = next(key for key, body in mock.objects.items() if body == parts[1])
    mock.objects[part_key] = b"z" * 512
    with pytest.raises(ExportError, match="unavailable backup parts"):
        tuple(receipt.read_chunks(backup))


@pytest.mark.parametrize("with_callback", [False, True])
def test_incremental_schedule_reports_anchor_and_redacted_failures(monkeypatch, with_callback) -> None:
    waits = []
    failures = []
    delivered = []
    anchor = _anchor(1, 1)
    monotonic = iter([0, 2, 61])
    monkeypatch.setattr(ledger_exporter, "time", SimpleNamespace(monotonic=lambda: next(monotonic)))

    def export_once():
        if not waits:
            raise RuntimeError("synthetic diagnostic containing password=demo")
        return anchor

    exporter = SimpleNamespace(export_once=export_once)
    stop = SimpleNamespace(is_set=lambda: len(waits) == 2, wait=waits.append)
    kwargs = {"on_success": delivered.append} if with_callback else {}
    assert LedgerExporter.run(exporter, stop, on_failure=failures.append, **kwargs) is anchor
    assert delivered == ([anchor] if with_callback else [])
    assert waits == [58, 59]
    assert failures == ["ledger_export_failed"]
