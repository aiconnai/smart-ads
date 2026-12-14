"""Typed unconfirmed publication and its read-only observation by ``cut_id``."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import pickle
from typing import Any

import pytest

from smart_ads.adapters.storage import FilesystemCellObjectStore
from smart_ads.contracts import ClosedValidationError
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.domain.catalog import DatasetSnapshot
from tests.catalog_runtime._support import build_ledger, cut_kwargs, exec_raw
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime.ledger import (
    AmbiguousCutPending, CatalogLedger, LedgerError, LedgerTamperError, LedgerTx, PublicationPending,
)
from tools.catalog_runtime.service import CutResult, PublicationObservation, PublicationState
from tools.runtime_readback import ReadbackOutcome

_CUT = "cut:readback"
_SNAPSHOT_ID = "snapshot:readback"
_CREATED_AT = "2026-12-02T03:10:00Z"
_PIN_MESSAGE = r"^catalog_ledger: publication pin unconfirmed \(OSError\); check by cut_id$"
_OBJECT_MESSAGE = r"^catalog_ledger: publication unconfirmed \(OSError\); resume by cut_id$"
_TABLES = (
    "catalog_cell", "catalog_cut", "catalog_genesis_consumption", "catalog_schema_meta", "catalog_snapshot_publication",
)


def _commit(env: DurableEnv) -> CutResult:
    return env.service().commit_partition_cut(**cut_kwargs(env.genesis_args("readback")))


def _expected(cut: CutResult) -> DatasetSnapshot:
    catalog, catalog_ref, _, receipt = cut
    return DatasetSnapshot(_SNAPSHOT_ID, catalog.catalog_epoch, catalog_ref, receipt, _CREATED_AT, catalog.partition_heads)


def _publish(env: DurableEnv, hook: Callable[[str], None] | None = None) -> tuple[DatasetSnapshot, ArtifactLocator]:
    return env.service(hook=hook).publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)


def _fail_at(point: str) -> Callable[[str], None]:
    def hook(reached: str) -> None:
        if reached == point:
            raise OSError("private storage path")

    return hook


def _lose_pin(monkeypatch: pytest.MonkeyPatch, *, pinned: bool) -> None:
    pin = CatalogLedger.pin_publication

    def fail(ledger: CatalogLedger, *args: Any) -> None:
        if pinned:
            pin(ledger, *args)
        raise OSError("private database details")

    monkeypatch.setattr(CatalogLedger, "pin_publication", fail)


def _verified(expected: DatasetSnapshot) -> PublicationObservation:
    return PublicationObservation(_CUT, PublicationState.PUBLISHED_VERIFIED, expected.locator())


def _snapshot_path(env: DurableEnv, loc: ArtifactLocator) -> Any:
    return env.store_root / "sha256" / loc.content_digest.removeprefix("sha256:")


def test_publication_pending_is_a_closed_immutable_ledger_error() -> None:
    message = "catalog_ledger: publication unconfirmed (OSError); resume by cut_id"
    exc = PublicationPending(message, cut_id=_CUT, stage="object")
    assert isinstance(exc, LedgerError) and str(exc) == message
    with pytest.raises(AttributeError, match="cut_id"):
        exc.cut_id = "cut:other"  # type: ignore[misc]
    with pytest.raises(AttributeError, match="stage"):
        exc.stage = "pin"  # type: ignore[misc]
    with pytest.raises(ClosedValidationError, match="stage: expected 'pin' or 'object'"):
        PublicationPending(message, cut_id=_CUT, stage="write")  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError, match="cut_id: expected a non-empty string"):
        PublicationPending(message, cut_id="", stage="pin")
    clone = pickle.loads(pickle.dumps(exc))
    assert (type(clone), str(clone), clone.cut_id, clone.stage) == (PublicationPending, message, _CUT, "object")


@pytest.mark.parametrize(
    ("pinned", "state"),
    [(False, PublicationState.NOT_PINNED), (True, PublicationState.PINNED_OBJECT_ABSENT)],
    ids=["request-lost", "ack-lost"],
)
def test_unconfirmed_pin_is_typed_and_observed_before_recovery(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch, pinned: bool, state: PublicationState,
) -> None:
    expected = _expected(_commit(env))
    with monkeypatch.context() as patch:
        _lose_pin(patch, pinned=pinned)
        with pytest.raises(PublicationPending, match=_PIN_MESSAGE) as exc:
            _publish(env)
    assert (exc.value.cut_id, exc.value.stage) == (_CUT, "pin")
    assert not env.world.store.has_object(expected.locator().object_ref)

    observed = env.service().observe_publication(cut_id=exc.value.cut_id)
    assert observed == PublicationObservation(_CUT, state, expected.locator() if pinned else None)
    assert not env.world.store.has_object(expected.locator().object_ref)
    if pinned:
        assert env.service().resume_dataset_snapshot(cut_id=_CUT) == (expected, expected.locator())
    else:
        assert _publish(env) == (expected, expected.locator())
    assert env.service().observe_publication(cut_id=_CUT) == _verified(expected)


@pytest.mark.parametrize("written", [False, True], ids=["before-put", "after-put"])
def test_unconfirmed_object_is_typed_and_observed_before_recovery(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch, written: bool,
) -> None:
    expected = _expected(_commit(env))

    def refuse_put(*_: Any) -> ArtifactLocator:
        raise OSError("private storage path")

    with monkeypatch.context() as patch:
        if not written:
            patch.setattr(FilesystemCellObjectStore, "put_json_artifact", refuse_put)
        with pytest.raises(PublicationPending, match=_OBJECT_MESSAGE) as exc:
            _publish(env, _fail_at("after_snapshot_put") if written else None)
    assert (exc.value.cut_id, exc.value.stage) == (_CUT, "object")
    assert env.world.store.has_object(expected.locator().object_ref) is written

    observed = env.service().observe_publication(cut_id=exc.value.cut_id)
    if written:
        assert observed == _verified(expected)
        return
    assert observed == PublicationObservation(_CUT, PublicationState.PINNED_OBJECT_ABSENT, expected.locator())
    with pytest.raises(PublicationPending, match=_OBJECT_MESSAGE) as resumed:
        env.service(hook=_fail_at("after_snapshot_put")).resume_dataset_snapshot(cut_id=_CUT)
    assert (resumed.value.cut_id, resumed.value.stage) == (_CUT, "object")
    assert env.service().observe_publication(cut_id=_CUT) == _verified(expected)
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == (expected, expected.locator())


def _ledger_rows(env: DurableEnv) -> dict[str, list[tuple[str, ...]]]:
    conn = build_ledger(env.spec).raw_connection()
    try:
        cur = conn.cursor()
        rows = {}
        for table in _TABLES:
            cur.execute(f"SELECT * FROM {table}")  # noqa: S608 - fixed table names
            rows[table] = sorted(tuple(map(str, row)) for row in cur.fetchall())
        cur.close()
        return rows
    finally:
        conn.close()


def _store_files(env: DurableEnv) -> list[tuple[str, int, int]]:
    return sorted(
        (str(path.relative_to(env.store_root)), path.stat().st_size, path.stat().st_mtime_ns)
        for path in env.store_root.rglob("*") if path.is_file()
    )


@contextmanager
def _watch_writes(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, list[Any]]]:
    seen: dict[str, list[Any]] = {"write_tx": [], "statements": [], "puts": []}
    transaction, execute = CatalogLedger.transaction, LedgerTx.execute
    put_bytes, put_json = FilesystemCellObjectStore.put_bytes, FilesystemCellObjectStore.put_json_artifact

    def spy_transaction(ledger: CatalogLedger, *, write: bool) -> Any:
        seen["write_tx"].append(write)
        return transaction(ledger, write=write)

    def spy_execute(tx: LedgerTx, sql: str, params: Any = ()) -> int:
        seen["statements"].append(sql.split(maxsplit=1)[0].upper())
        return execute(tx, sql, params)

    def spy_put_bytes(store: FilesystemCellObjectStore, raw: bytes) -> str:
        seen["puts"].append(raw)
        return put_bytes(store, raw)

    def spy_put_json(store: FilesystemCellObjectStore, schema: str, payload: Any) -> ArtifactLocator:
        seen["puts"].append(payload)
        return put_json(store, schema, payload)

    with monkeypatch.context() as patch:
        patch.setattr(CatalogLedger, "transaction", spy_transaction)
        patch.setattr(LedgerTx, "execute", spy_execute)
        patch.setattr(FilesystemCellObjectStore, "put_bytes", spy_put_bytes)
        patch.setattr(FilesystemCellObjectStore, "put_json_artifact", spy_put_json)
        yield seen


@pytest.mark.parametrize("state", list(PublicationState), ids=lambda s: s.name)
def test_observation_never_writes_to_the_ledger_or_the_store(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch, state: PublicationState,
) -> None:
    _commit(env)
    if state is PublicationState.PINNED_OBJECT_ABSENT:
        with monkeypatch.context() as patch:
            _lose_pin(patch, pinned=True)
            with pytest.raises(PublicationPending, match=_PIN_MESSAGE):
                _publish(env)
    elif state is PublicationState.PUBLISHED_VERIFIED:
        _publish(env)
    service = env.service()
    rows, files = _ledger_rows(env), _store_files(env)

    with _watch_writes(monkeypatch) as seen:
        observations = [service.observe_publication(cut_id=_CUT) for _ in range(2)]

    assert {o.state for o in observations} == {state}
    expected_outcome = {
        PublicationState.NOT_PINNED: ReadbackOutcome.NOT_APPLIED,
        PublicationState.PINNED_OBJECT_ABSENT: ReadbackOutcome.PENDING,
        PublicationState.PUBLISHED_VERIFIED: ReadbackOutcome.APPLIED,
    }[state]
    assert {o.outcome for o in observations} == {expected_outcome}
    assert seen["write_tx"] and not any(seen["write_tx"])
    assert set(seen["statements"]) <= {"BEGIN", "COMMIT", "SET"}
    assert seen["puts"] == []
    assert (_ledger_rows(env), _store_files(env)) == (rows, files)


@pytest.mark.parametrize("published", [False, True], ids=["object-absent", "object-present"])
def test_pinned_request_incoherent_with_the_cut_fails_closed(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch, published: bool,
) -> None:
    _commit(env)
    if published:
        _publish(env)
    else:
        with monkeypatch.context() as patch:
            _lose_pin(patch, pinned=True)
            with pytest.raises(PublicationPending, match=_PIN_MESSAGE):
                _publish(env)
    exec_raw(env.spec, "UPDATE catalog_snapshot_publication SET object_digest = ?", ("sha256:" + "f" * 64,))
    with pytest.raises(LedgerTamperError, match="pinned snapshot does not match the verified cut"):
        env.service().observe_publication(cut_id=_CUT)


def test_tampered_snapshot_object_fails_closed_and_is_preserved(env: DurableEnv) -> None:
    _commit(env)
    _, loc = _publish(env)
    path = _snapshot_path(env, loc)
    path.chmod(0o644)
    path.write_bytes(b"{}")
    with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
        env.service().observe_publication(cut_id=_CUT)
    assert path.read_bytes() == b"{}"


def test_observation_requires_a_committed_cut(env: DurableEnv) -> None:
    with pytest.raises(AmbiguousCutPending, match="is pending"):
        env.service(hook=_fail_at("before_tx2")).commit_partition_cut(**cut_kwargs(env.genesis_args("readback")))
    with pytest.raises(LedgerError, match="snapshot publication requires a committed cut"):
        env.service().observe_publication(cut_id=_CUT)
    assert env.service().reconcile().status == "intent_pending"
