"""A tampered ledger or object store fails closed; the head always resolves to digest-verified objects."""
from __future__ import annotations

from pathlib import Path

import pytest

from smart_ads.contracts import ClosedValidationError
from tests.catalog_runtime._support import CRASH_EXIT_CODE, cut_kwargs, exec_raw
from tests.catalog_runtime._workers import run_workers
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime import LedgerError, LedgerTamperError

_BOGUS = "sha256:" + "f" * 64
_ROW_TAMPERS = [
    ("UPDATE catalog_cell SET head_digest = ?", (_BOGUS,)),
    ("UPDATE catalog_cell SET chain_digest = ?", (_BOGUS,)),
    ("UPDATE catalog_cell SET head_epoch = 5", ()),
    ("UPDATE catalog_cell SET head_version = 9", ()),
    ("UPDATE catalog_cut SET chain_digest = ? WHERE state = 'committed'", (_BOGUS,)),
    ("UPDATE catalog_cut SET state = 'abandoned' WHERE state = 'committed'", ()),
    ("UPDATE catalog_cut SET new_digest = ? WHERE state = 'committed'", (_BOGUS,)),
    ("DELETE FROM catalog_cut", ()),
]


def _hex_path(env: DurableEnv, digest: str) -> Path:
    return env.store_root / "sha256" / digest.removeprefix("sha256:")


@pytest.mark.parametrize(("sql", "params"), _ROW_TAMPERS)
def test_tampered_cell_or_cut_rows_fail_closed_everywhere(env: DurableEnv, sql: str, params: tuple[str, ...]) -> None:
    service = env.service()
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("victim")))
    assert service.verify_ledger() == 1

    exec_raw(env.spec, sql, params)

    restarted = env.service()
    with pytest.raises(LedgerTamperError):
        restarted.commit_partition_cut(**cut_kwargs(env.genesis_args("victim")))
    for operation in (restarted.current_head, restarted.verify_ledger, restarted.reconcile):
        with pytest.raises(LedgerTamperError):
            operation()
    with pytest.raises(LedgerTamperError):
        restarted.commit_partition_cut(**cut_kwargs(env.genesis_args("after-tamper")))


def test_missing_or_forged_genesis_consumption_fails_closed(env: DurableEnv) -> None:
    service = env.service()
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("victim")))

    exec_raw(env.spec, "DELETE FROM catalog_genesis_consumption")
    for operation in (service.verify_ledger, service.reconcile):
        with pytest.raises(LedgerTamperError, match="genesis consumption"):
            operation()

    exec_raw(
        env.spec, "INSERT INTO catalog_genesis_consumption (genesis_digest, cell_ref, cut_id) VALUES (?, ?, ?)",
        (env.world.genesis_loc.content_digest, service.cell_ref, "cut:victim"),
    )
    assert service.verify_ledger() == 1  # restored exactly: consistent again
    exec_raw(
        env.spec, "INSERT INTO catalog_genesis_consumption (genesis_digest, cell_ref, cut_id) VALUES (?, ?, ?)",
        (_BOGUS, service.cell_ref, "cut:ghost"),
    )
    with pytest.raises(LedgerTamperError, match="genesis consumption"):
        service.verify_ledger()


def test_head_resolves_to_digest_verified_objects_or_fails_closed(env: DurableEnv) -> None:
    service = env.service()
    catalog, cat_loc, receipt, receipt_loc = service.commit_partition_cut(**cut_kwargs(env.genesis_args("objects")))
    assert service.current_head() == (cat_loc, catalog) and service.verify_ledger() == 1

    receipt_file = _hex_path(env, receipt_loc.content_digest)
    saved = receipt_file.read_bytes()
    receipt_file.unlink()  # missing receipt object
    with pytest.raises(ClosedValidationError, match="missing"):
        service.verify_ledger()
    receipt_file.write_bytes(saved)
    receipt_file.chmod(0o444)
    assert service.verify_ledger() == 1

    head_file = _hex_path(env, cat_loc.content_digest)
    original = head_file.read_bytes()
    head_file.chmod(0o644)
    head_file.write_bytes(original[:-1] + (b"x" if original[-1:] != b"x" else b"y"))  # flipped byte
    with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
        service.current_head()
    with pytest.raises(ClosedValidationError):
        service.reconcile()
    head_file.write_bytes(original)
    head_file.chmod(0o444)
    assert service.current_head() == (cat_loc, catalog) and receipt.cut_id == "cut:objects"


def test_tampered_pinned_intent_cannot_be_completed_by_a_retry(env: DurableEnv) -> None:
    args = env.genesis_args("pinned")
    _, codes = run_workers(env.spec, env.store_root, env.initial_digest, [args], fault_point="after_intent", expect_crash=True)
    assert codes == [CRASH_EXIT_CODE]

    exec_raw(env.spec, "UPDATE catalog_cut SET generation_digest = ? WHERE state = 'intent'", (_BOGUS,))

    service = env.service()
    assert service.reconcile().status == "intent_pending"  # head and chain are untouched
    with pytest.raises(LedgerError, match="duplicate"):
        service.commit_partition_cut(**cut_kwargs(args))
    assert service.current_head()[1].catalog_epoch == 0
