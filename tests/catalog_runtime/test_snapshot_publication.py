"""Restart-safe publication at the boundary between the cut ledger and the immutable object store."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import multiprocessing
import os
from pathlib import Path
from threading import Barrier
from typing import Any

import pytest

from smart_ads.adapters.storage import FilesystemCellObjectStore
from smart_ads.application.curation_pipeline import publish_dataset_snapshot, verify_dataset_snapshot
from smart_ads.contracts import ClosedValidationError
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, p1_content_digest
from smart_ads.domain.catalog import DatasetSnapshot
from tests.catalog_runtime._support import (
    CRASH_EXIT_CODE, BackendSpec, build_ledger, cut_kwargs, exec_raw, incremental_cut_args, make_service,
    second_generation,
)
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime import (
    AmbiguousCutPending, CasConflict, CatalogLedger, LedgerError, LedgerNotInstalled, LedgerTamperError,
)
from tools.catalog_runtime.service import CutResult

_CUT = "cut:publication"
_SNAPSHOT_ID = "snapshot:publication"
_CREATED_AT = "2026-12-02T03:10:00Z"
_LATER_CREATED_AT = "2026-12-02T03:10:01Z"


def _commit(env: DurableEnv) -> CutResult:
    return env.service().commit_partition_cut(**cut_kwargs(env.genesis_args("publication")))


def _expected(cut: CutResult) -> DatasetSnapshot:
    catalog, catalog_ref, _, receipt = cut
    return DatasetSnapshot(_SNAPSHOT_ID, catalog.catalog_epoch, catalog_ref, receipt, _CREATED_AT, catalog.partition_heads)


@pytest.mark.parametrize("after_write", [False, True], ids=["before-write", "lost-ack"])
def test_restart_reuses_exact_request_without_another_cut(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch, after_write: bool,
) -> None:
    expected = _expected(_commit(env))
    original = FilesystemCellObjectStore.put_json_artifact
    writes = []

    def interrupt(store: FilesystemCellObjectStore, schema: str, payload: Any) -> ArtifactLocator:
        assert schema == DatasetSnapshot.SCHEMA
        writes.append(payload)
        if len(writes) == 1:
            if after_write:
                original(store, schema, payload)
            raise OSError("sensitive driver message")
        return original(store, schema, payload)

    monkeypatch.setattr(FilesystemCellObjectStore, "put_json_artifact", interrupt)
    with pytest.raises(LedgerError, match="unconfirmed") as exc:
        env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    assert "sensitive" not in str(exc.value)
    assert env.world.store.has_object(expected.locator().object_ref) is after_write
    assert env.service().reconcile().status == "clean"  # this diagnoses cuts, not publication

    with pytest.raises(CasConflict):
        env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_LATER_CREATED_AT)
    assert len(writes) == 1
    result = env.service().resume_dataset_snapshot(cut_id=_CUT)
    assert result == (expected, expected.locator())
    assert env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT) == result
    assert writes == [expected.to_dict()] * (1 if after_write else 2)
    verify_dataset_snapshot(result[0], store=env.world.store, parquet_codec=env.codec)
    assert env.service().verify_ledger() == 1
    assert env.service().current_head()[0] == expected.dataset_catalog_locator


def test_publication_requires_a_committed_cut_even_if_the_receipt_exists(env: DurableEnv) -> None:
    def fail_before_commit(point: str) -> None:
        if point == "before_tx2":
            raise OSError

    with pytest.raises(AmbiguousCutPending):
        env.service(hook=fail_before_commit).commit_partition_cut(**cut_kwargs(env.genesis_args("publication")))
    assert env.service().reconcile().objects_present
    with pytest.raises(LedgerError, match="committed"):
        env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    _commit(env)
    with pytest.raises(LedgerError, match="no pinned"):
        env.service().resume_dataset_snapshot(cut_id=_CUT)


def test_changed_identity_and_corrupt_objects_are_not_silently_replaced(env: DurableEnv) -> None:
    _commit(env)
    _, loc = env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    with pytest.raises(CasConflict):
        env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id="snapshot:other", created_at=_CREATED_AT)
    path = env.store_root / "sha256" / loc.content_digest.removeprefix("sha256:")
    path.chmod(0o644)
    path.write_bytes(b"{}")
    with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
        env.service().resume_dataset_snapshot(cut_id=_CUT)
    assert path.read_bytes() == b"{}"


def test_concurrent_conflicting_requests_pin_one_snapshot(env: DurableEnv) -> None:
    _commit(env)
    barrier = Barrier(2)

    def publish(at: str) -> tuple[DatasetSnapshot, ArtifactLocator] | None:
        service = env.service()
        barrier.wait(timeout=30)
        try:
            return service.publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=at)
        except CasConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(publish, [_CREATED_AT, _LATER_CREATED_AT]))
    assert results.count(None) == 1
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) in results
    assert env.service().verify_ledger() == 1


def test_recovery_uses_the_pinned_cut_after_the_head_advances(env: DurableEnv) -> None:
    _, cat, _, receipt = _commit(env)
    expected = env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    generation = second_generation(env.world, cat, receipt, tag="next")
    args = incremental_cut_args(cat, 1, generation, "next")
    env.service().commit_partition_cut(**cut_kwargs(args))
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == expected
    assert env.service().current_head()[1].catalog_epoch == 2


def test_damaged_publication_or_cut_fails_closed(env: DurableEnv) -> None:
    _commit(env)
    _, loc = env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    exec_raw(env.spec, "UPDATE catalog_snapshot_publication SET object_digest = ?", ("sha256:" + "f" * 64,))
    with pytest.raises(LedgerTamperError):
        env.service().resume_dataset_snapshot(cut_id=_CUT)
    exec_raw(env.spec, "UPDATE catalog_snapshot_publication SET object_digest = ?", (loc.content_digest,))
    exec_raw(env.spec, "DELETE FROM catalog_genesis_consumption")
    with pytest.raises(LedgerTamperError):
        env.service().resume_dataset_snapshot(cut_id=_CUT)


def test_upgrade_from_v1_preserves_cuts_and_reinstall_preserves_publications(env: DurableEnv) -> None:
    _, _, _, receipt = _commit(env)
    ledger = build_ledger(env.spec)
    exec_raw(env.spec, "DROP TABLE catalog_snapshot_publication")
    exec_raw(env.spec, "UPDATE catalog_schema_meta SET meta_value = '1' WHERE meta_key = 'schema_version'")
    assert not ledger.schema_installed()
    ledger.install_schema()
    assert ledger.schema_installed()
    result = env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    assert result == publish_dataset_snapshot(
        snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT, cut_receipt_locator=receipt, store=env.world.store,
    )
    ledger.install_schema()
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == result
    assert env.service().verify_ledger() == 1


def _publish_until_crash(spec: BackendSpec, root: Path, genesis: str, point: str) -> None:
    service = make_service(spec, root, genesis, fault_point=point)
    service.publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)


@pytest.mark.parametrize("point", ["after_publication_pin", "after_snapshot_put"])
def test_process_exit_leaves_a_recoverable_publication(env: DurableEnv, point: str) -> None:
    expected = _expected(_commit(env))
    process = multiprocessing.get_context("spawn").Process(
        target=_publish_until_crash, args=(env.spec, env.store_root, env.initial_digest, point),
    )
    process.start()
    process.join(timeout=60)
    if process.is_alive():
        process.kill()
        process.join()
        pytest.fail("publication worker timed out")
    assert process.exitcode == CRASH_EXIT_CODE
    assert env.world.store.has_object(expected.locator().object_ref) == (point == "after_snapshot_put")
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == (expected, expected.locator())
    assert env.service().verify_ledger() == 1


def test_resume_preserves_the_entire_integrity_envelope(env: DurableEnv) -> None:
    unsigned = _expected(_commit(env))
    base = P1Integrity(
        key_id="key:ed25519:" + "9" * 64,
        key_registry_snapshot_locator=ArtifactLocator.from_digest(
            "smart_ads/key_authorization_registry/v1", "sha256:" + "8" * 64,
        ),
    )
    integrity = P1Integrity(
        key_id=base.key_id, key_registry_snapshot_locator=base.key_registry_snapshot_locator,
        content_digest=p1_content_digest({**unsigned.to_dict(), "integrity": base.to_dict()}),
        signature_base64="A" * 86 + "==",  # test envelope only
    )
    result = env.service().publish_dataset_snapshot(
        cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT, integrity=integrity,
    )
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == result
    assert result[0].integrity == integrity and result[1] != unsigned.locator()
    with pytest.raises(CasConflict):
        env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)


def test_reinstall_does_not_recreate_lost_publications_in_v2(env: DurableEnv) -> None:
    ledger = build_ledger(env.spec)
    exec_raw(env.spec, "DROP TABLE catalog_snapshot_publication")
    assert not ledger.schema_installed()
    with pytest.raises(LedgerNotInstalled, match="catalog_snapshot_publication"):
        ledger.install_schema()


def test_lost_pin_ack_never_writes_before_confirmation(env: DurableEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    expected = _expected(_commit(env))
    pin = CatalogLedger.pin_publication

    def lose_ack(ledger: CatalogLedger, *args: Any) -> None:
        pin(ledger, *args)
        raise OSError("private database details")

    monkeypatch.setattr(CatalogLedger, "pin_publication", lose_ack)
    with pytest.raises(LedgerError, match="pin unconfirmed") as exc:
        env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    assert "private" not in str(exc.value)
    assert not env.world.store.has_object(expected.locator().object_ref)
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == (expected, expected.locator())


@pytest.mark.parametrize("lose_meta_table", [False, True], ids=["missing-version", "missing-meta"])
def test_missing_version_and_publication_table_do_not_look_like_a_fresh_install(
    env: DurableEnv, lose_meta_table: bool,
) -> None:
    _commit(env)
    env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    exec_raw(env.spec, "DROP TABLE catalog_snapshot_publication")
    exec_raw(env.spec, "DROP TABLE catalog_schema_meta" if lose_meta_table else "DELETE FROM catalog_schema_meta")
    ledger = build_ledger(env.spec)
    with pytest.raises(LedgerNotInstalled, match="unversioned"):
        ledger.install_schema()
    assert not ledger.schema_installed()
    assert env.service().verify_ledger() == 1


def test_real_store_error_after_link_is_unconfirmed_and_redacted(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = _expected(_commit(env))
    unlink = os.unlink

    def fail_cleanup(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path).name.startswith(".tmp-cas-"):
            raise OSError("private storage path")
        unlink(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", fail_cleanup)
        with pytest.raises(LedgerError, match="unconfirmed") as exc:
            env.service().publish_dataset_snapshot(cut_id=_CUT, snapshot_id=_SNAPSHOT_ID, created_at=_CREATED_AT)
    assert "private" not in str(exc.value) and str(env.store_root) not in str(exc.value)
    assert env.world.store.has_object(expected.locator().object_ref)

    def reject_put(*args: Any, **kwargs: Any) -> None:
        pytest.fail("a linked snapshot must not be rewritten")

    monkeypatch.setattr(FilesystemCellObjectStore, "put_json_artifact", reject_put)
    assert env.service().resume_dataset_snapshot(cut_id=_CUT) == (expected, expected.locator())
