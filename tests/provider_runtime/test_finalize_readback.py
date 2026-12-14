"""Lost finalization acknowledgement: one read-only check of the stored chain, never a second write.

``finalize_consumed`` is wrapped on the executor's own ledger instance. The wrapper counts calls and
either runs the real transaction or fails around it; ``get_consumption`` is wrapped the same way.
A fresh ``ReservationLedger`` over the same file inspects the durable outcome.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from smart_ads.contracts.effects import AuthorizationConsumptionRecord
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs

from tests.provider_runtime._support import ProviderBackendSpec, open_ledger
from tests.provider_runtime._world import T_FIN, World, build_world, ts6, us
from tools.provider_runtime.executor import FinalizedConsumption, execute_live_call
from tools.provider_runtime.ports import FinalizationError
from tools.provider_runtime.reservation_ledger import StoredConsumption
from tools.runtime_readback import ReadbackObservation, ReadbackOutcome

AMB = "ambiguous_external_effect"
OTHER_RESULT = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "7" * 64)


@dataclass
class LedgerSpy:
    """Call counters for the wrapped ledger methods of one world."""

    finalize: int = 0
    readback: int = 0
    submitted: tuple[bytes, bytes] | None = None
    committed: tuple[bytes, bytes] | None = None


def _fail_at(point: str):
    def hook(reached: str) -> None:
        if reached == point:
            raise OSError("ledger storage error")

    return hook


def _spy(
    monkeypatch: pytest.MonkeyPatch,
    world: World,
    *,
    finalize_mode: str = "pass",
    readback_error: BaseException | None = None,
) -> LedgerSpy:
    """``finalize_mode``: ``pass`` (real call only), ``commit_then_raise``, ``raise_without_commit``,
    or ``diverge:<how>`` (another valid chain is committed, then it raises; see ``_divergent``)."""
    spy = LedgerSpy()
    ledger = world.ledger
    real_finalize, real_readback = ledger.finalize_consumed, ledger.get_consumption

    def finalize(key, *, execution_json: bytes, consumption_json: bytes) -> None:
        spy.finalize += 1
        spy.submitted = (execution_json, consumption_json)
        if finalize_mode == "raise_without_commit":
            raise OSError("ledger storage error")
        if finalize_mode.startswith("diverge:"):
            execution_json, consumption_json = _divergent(
                world, ledger.get_by_key(key), finalize_mode.split(":", 1)[1], execution_json, consumption_json,
            )
        real_finalize(key, execution_json=execution_json, consumption_json=consumption_json)
        spy.committed = (execution_json, consumption_json)
        if finalize_mode != "pass":
            raise OSError("acknowledgement lost after commit")

    def readback(key) -> StoredConsumption | None:
        spy.readback += 1
        if readback_error is not None:
            raise readback_error
        return real_readback(key)

    monkeypatch.setattr(ledger, "finalize_consumed", finalize)
    monkeypatch.setattr(ledger, "get_consumption", readback)
    return spy


def _divergent(world: World, row, how: str, execution_json: bytes, consumption_json: bytes) -> tuple[bytes, bytes]:
    """A different but chain-valid pair: another result, or the same execution consumed 1 us later."""
    if how == "other_result":
        execution, consumption = world.executor._build_records(row, OTHER_RESULT, ts6(T_FIN))
        return execution[2], consumption[2]
    consumption = AuthorizationConsumptionRecord.from_dict(json.loads(consumption_json))
    later = replace(consumption, consumed_at_utc=ts6(us(consumption.consumed_at_utc) + 1))
    return execution_json, canonicalize_jcs(later.to_dict())


def _execute(world: World, loc: ArtifactLocator):
    return execute_live_call(
        executor=world.executor, bundle=world.bundle, call_side=world.call_side,
        reservation_locator=loc, inventory_port=world.inventory(),
    )


def _assert_single_dispatch(world: World, spy: LedgerSpy, *, readbacks: int) -> None:
    transport = world.transport
    assert (transport.builds, transport.fetches, transport.closes) == (1, 1, 1)
    assert world.credentials.lookups == 1
    assert (spy.finalize, spy.readback) == (1, readbacks)


def _normal_finalization(tmp_path: Path) -> tuple[FinalizedConsumption, StoredConsumption]:
    control = build_world(tmp_path / "control.db")
    loc = control.reserve()
    _, finalized = _execute(control, loc)
    return finalized, control.ledger.get_consumption(control.ledger.get(loc).key)


# ------------------------------------------------------------------ commit happened


@pytest.mark.parametrize(("finalize_mode", "fault"), [
    ("commit_then_raise", None),
    ("pass", "ledger.finalize.after_commit"),
])
def test_lost_acknowledgement_after_commit_is_confirmed_by_one_readback(
    backend_spec: ProviderBackendSpec, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    finalize_mode: str, fault: str | None,
) -> None:
    expected, expected_stored = _normal_finalization(tmp_path)
    world = build_world(backend_spec, fault_hook=None if fault is None else _fail_at(fault))
    loc = world.reserve()
    spy = _spy(monkeypatch, world, finalize_mode=finalize_mode)
    outcome, finalized = _execute(world, loc)
    assert outcome.completeness.status == "complete"
    assert finalized == expected
    _assert_single_dispatch(world, spy, readbacks=1)
    ledger = open_ledger(backend_spec)
    row = ledger.get(loc)
    assert (row.state, row.phase, row.in_doubt_reason, row.failure_code) == ("consumed", 3, None, None)
    assert ledger.get_consumption(row.key) == expected_stored


def test_normal_finalization_does_not_read_back(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = build_world(backend_spec)
    loc = world.reserve()
    spy = _spy(monkeypatch, world)
    _execute(world, loc)
    _assert_single_dispatch(world, spy, readbacks=0)
    assert open_ledger(backend_spec).get(loc).state == "consumed"


# ------------------------------------------------------------- commit did not happen


@pytest.mark.parametrize(("finalize_mode", "fault"), [
    ("raise_without_commit", None),
    ("pass", "ledger.finalize.before_commit"),
])
def test_failure_without_commit_still_settles_in_doubt(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch, finalize_mode: str, fault: str | None,
) -> None:
    world = build_world(backend_spec, fault_hook=None if fault is None else _fail_at(fault))
    loc = world.reserve()
    spy = _spy(monkeypatch, world, finalize_mode=finalize_mode)
    with pytest.raises(FinalizationError, match="finalization_failed") as err:
        _execute(world, loc)
    assert err.value.reason_code == "finalization_failed" and err.value.__cause__ is None
    _assert_single_dispatch(world, spy, readbacks=1)
    ledger = open_ledger(backend_spec)
    row = ledger.get(loc)
    assert (row.state, row.phase, row.in_doubt_reason, row.failure_code) == (
        "in_doubt", 3, AMB, "finalization_failed",
    )
    assert ledger.get_consumption(row.key) is None


def test_failed_readback_does_not_leak_and_settles_in_doubt(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = build_world(backend_spec)
    loc = world.reserve()
    spy = _spy(monkeypatch, world, finalize_mode="raise_without_commit",
               readback_error=OSError("readback storage error"))
    with pytest.raises(FinalizationError, match="finalization_failed") as err:
        _execute(world, loc)
    assert "readback" not in str(err.value) and err.value.__cause__ is None
    _assert_single_dispatch(world, spy, readbacks=1)
    row = open_ledger(backend_spec).get(loc)
    assert (row.state, row.in_doubt_reason, row.failure_code) == ("in_doubt", AMB, "finalization_failed")


def test_failure_before_any_write_settles_in_doubt_without_readback(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = build_world(backend_spec)
    loc = world.reserve()
    spy = _spy(monkeypatch, world)

    def refuse_to_seal(*_args, **_kwargs):
        raise RuntimeError("signer unavailable")

    monkeypatch.setattr(world.executor, "_build_records", refuse_to_seal)
    with pytest.raises(FinalizationError, match="finalization_failed") as err:
        _execute(world, loc)
    assert err.value.__cause__ is None and "signer" not in str(err.value)
    assert (spy.finalize, spy.readback) == (0, 0)
    row = open_ledger(backend_spec).get(loc)
    assert (row.state, row.in_doubt_reason, row.failure_code) == ("in_doubt", AMB, "finalization_failed")


def test_cancelled_readback_still_settles_in_doubt(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = build_world(backend_spec)
    loc = world.reserve()
    spy = _spy(monkeypatch, world, finalize_mode="raise_without_commit",
               readback_error=asyncio.CancelledError("readback cancelled"))
    with pytest.raises(asyncio.CancelledError, match="readback cancelled"):
        _execute(world, loc)
    _assert_single_dispatch(world, spy, readbacks=1)
    row = open_ledger(backend_spec).get(loc)
    assert (row.state, row.in_doubt_reason, row.failure_code) == ("in_doubt", AMB, "finalization_failed")


# ------------------------------------------------------------ divergent stored chain


@pytest.mark.parametrize(("how", "same_execution"), [("other_result", False), ("later_consumption", True)])
def test_divergent_stored_chain_is_not_reported_as_this_calls_success(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch, how: str, same_execution: bool,
) -> None:
    world = build_world(backend_spec)
    loc = world.reserve()
    spy = _spy(monkeypatch, world, finalize_mode=f"diverge:{how}")
    with pytest.raises(FinalizationError, match="finalization_failed"):
        _execute(world, loc)
    _assert_single_dispatch(world, spy, readbacks=1)
    assert (spy.committed[0] == spy.submitted[0]) is same_execution
    assert spy.committed[1] != spy.submitted[1]
    ledger = open_ledger(backend_spec)
    row = ledger.get(loc)
    assert (row.state, row.in_doubt_reason) == ("consumed", None)
    stored = ledger.get_consumption(row.key)
    assert (stored.execution_json, stored.consumption_json) == spy.committed


def test_observe_consumption_uses_shared_read_only_contract(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = build_world(backend_spec)
    loc = world.reserve()
    row = world.ledger.get(loc)
    assert world.executor.observe_consumption(
        row.key, execution_json=b"{}", consumption_json=b"{}",
    ) == ReadbackObservation(ReadbackOutcome.NOT_APPLIED, None)

    spy = _spy(monkeypatch, world)
    _execute(world, loc)
    assert spy.submitted is not None
    stored = world.ledger.get_consumption(row.key)
    assert world.executor.observe_consumption(
        row.key, execution_json=spy.submitted[0], consumption_json=spy.submitted[1],
    ) == ReadbackObservation(ReadbackOutcome.APPLIED, stored)
    assert world.executor.observe_consumption(
        row.key, execution_json=spy.submitted[0], consumption_json=b"{}",
    ) == ReadbackObservation(ReadbackOutcome.DIVERGENT, stored)

    def fail_read(_key):
        raise OSError("storage read failure")

    monkeypatch.setattr(world.ledger, "get_consumption", fail_read)
    with pytest.raises(OSError, match="storage read failure"):
        world.executor.observe_consumption(row.key, execution_json=spy.submitted[0], consumption_json=spy.submitted[1])
