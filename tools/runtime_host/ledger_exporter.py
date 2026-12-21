"""NON-PRODUCTION incremental ledger export and logical backup, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import asdict, dataclass
import os
import re
import subprocess
import tempfile
import threading
import time
from typing import Any, BinaryIO, TypeVar

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs, loads_strict_json
from tools.runtime_host.pg_direct import _validated_settings
from tools.runtime_host.tigris_store import TigrisS3CellObjectStore
from tools.runtime_ops.external_anchor import ExternalAnchorPort, ExternalAnchorRecord, ExternalAnchorVerifierPort
from tools.runtime_ops.ledger_events import LedgerEventRecord, export_ledger_events, verify_ledger_event_chain

EXPORT_INTERVAL_SECONDS = 60
_BACKUP_SCHEMA = "smart_ads/runtime_host/logical_backup/v1"
_Result = TypeVar("_Result")


class ExportError(ValueError):
    """Redacted ledger or backup export failure."""


class TigrisLedgerArchive:
    """Write each canonical row once under its sequence number for resumable exports."""

    def __init__(self, store: TigrisS3CellObjectStore, *, namespace: str = "default") -> None:
        if type(namespace) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", namespace):
            raise ExportError("ledger_export: invalid archive namespace")
        self._store = store
        self._prefix = f"ledger-events/{namespace}/"

    def _key(self, seq: int) -> str:
        return f"{self._prefix}{seq:016d}.json"

    def append(self, events: Sequence[LedgerEventRecord]) -> None:
        for row in events:
            self._store._append(self._key(row.event_seq), row.canonical_json())

    def read_through(self, sequence: int) -> tuple[LedgerEventRecord, ...]:
        """Read the immutable chain through a caller-supplied verified anchor sequence."""
        if type(sequence) is not int or not 0 <= sequence <= MAX_JCS_SAFE_INT:
            raise ExportError("ledger_export: invalid archive sequence")
        try:
            events: list[LedgerEventRecord] = []
            for seq in range(1, sequence + 1):
                raw = self._store._get(self._key(seq))
                if raw is None:
                    raise ValueError
                record = LedgerEventRecord(**loads_strict_json(raw))
                if record.canonical_json() != raw:
                    raise ValueError
                events.append(record)
            verify_ledger_event_chain(events)
            return tuple(events)
        except Exception:
            pass
        raise ExportError("ledger_export: archive chain unavailable or invalid")


@dataclass(frozen=True, slots=True)
class AnchorHeads:
    catalog_epoch: int
    catalog_digest: str
    d4_epoch: int
    d4_digest: str | None
    catalog_ancestor_digest: str | None = None
    d4_floor_lineage_verified: bool = False


@dataclass(frozen=True, slots=True)
class AnchorClaims:
    anchor_id: str
    anchor_seq: int
    catalog_head_epoch: int
    catalog_head_digest: str
    d4_floor_epoch: int
    d4_floor_head_digest: str | None
    ledger_event_seq: int
    ledger_event_digest: str | None
    anchored_at_utc: str


class LedgerExporter:
    def __init__(
        self, *, connect: Callable[[], Any], archive: TigrisLedgerArchive,
        anchors: ExternalAnchorPort, verifier: ExternalAnchorVerifierPort,
        read_heads: Callable[[ExternalAnchorRecord | None], AnchorHeads],
        sign_anchor: Callable[[AnchorClaims], ExternalAnchorRecord],
        utc_now: Callable[[], str], anchor_id: str,
    ) -> None:
        self._connect, self._archive, self._anchors, self._verifier = connect, archive, anchors, verifier
        self._read_heads, self._sign_anchor, self._utc_now, self._anchor_id = read_heads, sign_anchor, utc_now, anchor_id

    def _connect_pg18(self) -> Any:
        conn = self._connect()
        try:
            if 180000 <= conn.info.server_version < 190000 and conn.autocommit is True:
                return conn
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
        raise ExportError("ledger_export: PostgreSQL 18 ledger connection required")

    def _events(self, previous: ExternalAnchorRecord | None) -> tuple[LedgerEventRecord, ...]:
        seq = previous.ledger_event_seq if previous is not None else 0
        prev_digest = previous.ledger_event_digest if previous is not None else None
        # Include the external checkpoint row even when there are no new rows.
        rows = export_ledger_events(self._connect_pg18, after_seq=max(0, seq - 1))
        if seq:
            if not rows or rows[0].event_seq != seq or rows[0].event_digest != prev_digest:
                raise ExportError("ledger_export: PostgreSQL regressed or forked behind external anchor")
            rows = rows[1:]
        verify_ledger_event_chain(rows, expected_start_seq=seq + 1, expected_prev_digest=prev_digest)
        return rows

    def _publish_next(self, previous: ExternalAnchorRecord | None) -> ExternalAnchorRecord:
        rows = self._events(previous)
        heads = self._read_heads(previous)
        if previous is not None:
            _verify_head_lineage(heads, previous)
            if not rows and heads.catalog_epoch == previous.catalog_head_epoch and heads.d4_epoch == previous.d4_floor_epoch:
                return previous
        claims = AnchorClaims(
            self._anchor_id, previous.anchor_seq + 1 if previous is not None else 1,
            heads.catalog_epoch, heads.catalog_digest, heads.d4_epoch, heads.d4_digest,
            rows[-1].event_seq if rows else (previous.ledger_event_seq if previous else 0),
            rows[-1].event_digest if rows else (previous.ledger_event_digest if previous else None),
            self._utc_now(),
        )
        anchor = self._sign_anchor(claims)
        if type(anchor) is not ExternalAnchorRecord or anchor != ExternalAnchorRecord(
            **asdict(claims), signature_digest=anchor.signature_digest,
        ) or self._verifier.verify_anchor(anchor) is not True:
            raise ExportError("ledger_export: unverified anchor")
        # export_ledger_events has closed the read-only transaction before any upload.
        self._archive.append(rows)
        self._anchors.publish_anchor(anchor)
        return anchor

    def export_once(self) -> ExternalAnchorRecord:
        try:
            previous = self._anchors.latest_anchor()
            if previous is not None and (
                type(previous) is not ExternalAnchorRecord or self._verifier.verify_anchor(previous) is not True
            ):
                raise ValueError
            return self._publish_next(previous)
        except Exception:
            pass
        raise ExportError("ledger_export: incremental export failed")

    def run(
        self, stop: threading.Event, *, on_failure: Callable[[str], None],
        on_success: Callable[[ExternalAnchorRecord], Any] | None = None,
    ) -> ExternalAnchorRecord | None:
        """Report each successful export and return the latest anchor when stopped."""
        return run_periodic(
            self.export_once, EXPORT_INTERVAL_SECONDS, stop, on_failure, "ledger_export_failed",
            on_success=on_success, callback_failure_code="ledger_export_callback_failed",
        )


def _verify_head_lineage(heads: AnchorHeads, previous: ExternalAnchorRecord) -> None:
    if heads.catalog_epoch < previous.catalog_head_epoch or heads.d4_epoch < previous.d4_floor_epoch:
        raise ExportError("ledger_export: runtime heads regressed")
    if heads.catalog_epoch == previous.catalog_head_epoch:
        catalog_ok = heads.catalog_digest == previous.catalog_head_digest
    else:
        catalog_ok = heads.catalog_ancestor_digest == previous.catalog_head_digest
    if heads.d4_epoch == previous.d4_floor_epoch:
        d4_ok = heads.d4_digest == previous.d4_floor_head_digest
    else:
        d4_ok = heads.d4_floor_lineage_verified is True
    if not catalog_ok or not d4_ok:
        raise ExportError("ledger_export: runtime head lineage unverified")


_PG_VARIABLES = {
    "host": "PGHOST", "hostaddr": "PGHOSTADDR", "port": "PGPORT", "user": "PGUSER",
    "password": "PGPASSWORD", "dbname": "PGDATABASE", "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY",
    "passfile": "PGPASSFILE", "application_name": "PGAPPNAME", "connect_timeout": "PGCONNECT_TIMEOUT",
    "target_session_attrs": "PGTARGETSESSIONATTRS", "options": "PGOPTIONS", "gssencmode": "PGGSSENCMODE",
    "channel_binding": "PGCHANNELBINDING",
}


@dataclass(frozen=True, slots=True)
class BackupReceipt:
    object_ref: str
    size_bytes: int
    chunked: bool = False

    def read_chunks(self, store: TigrisS3CellObjectStore) -> Iterator[bytes]:
        """Yield verified archive bytes in order from the receipt's destination."""
        if not self.chunked:
            yield store.get_bytes(self.object_ref, expected_size_bytes=self.size_bytes)
            return
        try:
            raw = store.get_bytes(self.object_ref)
            manifest = loads_strict_json(raw)
            size = manifest["size_bytes"]
            part_size = manifest["part_size_bytes"]
            parts = manifest["parts"]
            if (
                set(manifest) != {"$schema", "size_bytes", "part_size_bytes", "parts"}
                or manifest["$schema"] != _BACKUP_SCHEMA or canonicalize_jcs(manifest) != raw
                or type(size) is not int or size != self.size_bytes
                or type(part_size) is not int or not 1 <= part_size <= store.max_object_bytes
                or size <= part_size or type(parts) is not list
                or len(parts) != (size + part_size - 1) // part_size
            ):
                raise ValueError
            for index, ref in enumerate(parts):
                yield store.get_bytes(ref, expected_size_bytes=min(part_size, size - index * part_size))
        except Exception:
            raise ExportError("ledger_export: invalid or unavailable backup parts") from None


class LogicalBackup:
    """Run PostgreSQL 18 pg_dump and write a verified custom archive on demand or on a timer."""

    def __init__(
        self, *, dsn: str, primary_store: TigrisS3CellObjectStore,
        backup_store: TigrisS3CellObjectStore, pg_dump: str, timeout_seconds: int = 900,
        allow_insecure_loopback_for_tests: bool = False,
    ) -> None:
        if (
            not backup_store.independent_destination(primary_store)
            or type(pg_dump) is not str or not os.path.isabs(pg_dump)
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600
        ):
            raise ExportError("ledger_export: invalid independent backup configuration")
        self._pg_dump, self._destination, self._timeout = pg_dump, backup_store, timeout_seconds
        params = _validated_settings(dsn, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests)
        params["target_session_attrs"] = "primary"
        self._pg_env = {_PG_VARIABLES[key]: str(value) for key, value in params.items() if key in _PG_VARIABLES}

    def _dump(self, output: BinaryIO) -> None:
        version = subprocess.run(
            [self._pg_dump, "--version"], env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=min(self._timeout, 10), check=True,
        )
        if not re.match(rb"^pg_dump \(PostgreSQL\) 18(?:\.|\s|$)", version.stdout):
            raise ValueError
        subprocess.run(
            [self._pg_dump, "--format=custom", "--no-password"], env={**self._pg_env, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, timeout=self._timeout, check=True,
        )

    def _archive(self, output: BinaryIO) -> BackupReceipt:
        size = output.seek(0, os.SEEK_END)
        output.seek(0)
        if not 5 < size <= MAX_JCS_SAFE_INT or output.read(5) != b"PGDMP":
            raise ValueError
        output.seek(0)
        limit = self._destination.max_object_bytes
        if size <= limit:
            return BackupReceipt(self._destination.put_bytes(output.read(size)), size)
        parts = []
        manifest = {"$schema": _BACKUP_SCHEMA, "size_bytes": size, "part_size_bytes": limit, "parts": parts}
        part_count = (size + limit - 1) // limit
        # Every content reference has the same serialized length. Check the manifest before uploading.
        ref_size = len(canonicalize_jcs("cell-object:sha256:" + "0" * 64))
        if len(canonicalize_jcs(manifest)) + part_count * (ref_size + 1) - 1 > limit:
            raise ValueError
        for _ in range(part_count):
            parts.append(self._destination.put_bytes(output.read(limit)))
        return BackupReceipt(self._destination.put_bytes(canonicalize_jcs(manifest)), size, chunked=True)

    def export_once(self) -> BackupReceipt:
        try:
            with tempfile.TemporaryFile() as output:
                self._dump(output)
                return self._archive(output)
        except Exception:
            pass
        raise ExportError("ledger_export: logical backup failed")

    def run(
        self, stop: threading.Event, *, interval_seconds: int, on_failure: Callable[[str], None],
        on_success: Callable[[BackupReceipt], None] | None = None,
    ) -> BackupReceipt | None:
        """Report each archived backup and return the latest receipt when stopped."""
        return run_periodic(
            self.export_once, interval_seconds, stop, on_failure, "logical_backup_failed",
            on_success=on_success, callback_failure_code="logical_backup_callback_failed",
        )


def run_periodic(
    action: Callable[[], _Result], interval: int, stop: threading.Event, on_failure: Callable[[str], None],
    export_failure_code: str, *, on_success: Callable[[_Result], Any] | None, callback_failure_code: str,
) -> _Result | None:
    if type(interval) is not int or interval <= 0:
        raise ExportError("ledger_export: invalid schedule")
    next_run = time.monotonic()
    latest = None
    while not stop.is_set():
        failure_code = None
        try:
            latest = action()
        except Exception:
            failure_code = export_failure_code
        else:
            if on_success is not None:
                try:
                    on_success(latest)
                except Exception:
                    failure_code = callback_failure_code
        if failure_code is not None:
            on_failure(failure_code)
        next_run += interval
        now = time.monotonic()
        if next_run < now:
            next_run += ((now - next_run) // interval + 1) * interval
        stop.wait(max(0, next_run - now))
    return latest
