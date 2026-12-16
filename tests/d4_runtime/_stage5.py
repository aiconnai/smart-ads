"""Shared helpers for the Stage-5 decomposition-head CAS tests (synthetic locators and keys)."""
from __future__ import annotations

from collections.abc import Callable
import traceback
from typing import Any

import pytest

from tests.d4_runtime._harness import Harness, constant_clock
from tools.d4_runtime import PostgresProtectedRuntime
from tools.governance.decomposition_d4_builders import DECOMPOSITION_HEAD_SCHEMA
from tools.governance.decomposition_runtime import ClockInterval, Floor
from tools.governance.locator import make_locator

GENESIS = Floor(0, None, "v:1")
HEAD_1, HEAD_2, HEAD_3 = (make_locator(DECOMPOSITION_HEAD_SCHEMA, f"stage5-head-{n}".encode()) for n in (1, 2, 3))
FORK_1 = make_locator(DECOMPOSITION_HEAD_SCHEMA, b"stage5-fork-of-head-1")


def at(second: int) -> ClockInterval:
    stamp = f"2026-09-07T10:00:{second:02d}Z"
    return ClockInterval(stamp, stamp)


def swap(
    h: Harness, runtime: Any, *, floor: Floor = GENESIS, old: dict[str, Any] | None = None,
    old_epoch: int = 0, new: dict[str, Any] = HEAD_1, new_epoch: int | None = None,
    key_head: dict[str, Any] | None = None, **callbacks: Callable[..., None],
) -> dict[str, Any]:
    """One Stage-5 CAS with genesis defaults; override only what the test is about."""
    return runtime.compare_and_swap_decomposition_head(
        expected_floor=floor, expected_key_head_locator=h.head_locator if key_head is None else key_head,
        expected_decomposition_head_locator=old, expected_decomposition_floor_epoch=old_epoch,
        new_decomposition_head_locator=new,
        new_decomposition_floor_epoch=old_epoch + 1 if new_epoch is None else new_epoch, **callbacks,
    )


def state(h: Harness) -> tuple[Floor, tuple[dict[str, Any] | None, int]]:
    """(floor, (Stage-5 head, epoch)) as a fresh runtime reads them."""
    runtime = h.runtime()
    return (
        runtime.read_checkpoint(h.pins.checkpoint_register)[1],
        runtime.read_decomposition_head(h.pins.decomposition_head_register),
    )


def recording_runtime(h: Harness, recorder: Any, clock: ClockInterval | None = None) -> PostgresProtectedRuntime:
    provider = constant_clock() if clock is None else constant_clock(clock)
    return PostgresProtectedRuntime(h.connect_runtime, h.pins, clock_provider=provider, tx_event_recorder=recorder)


def rendered(exc: BaseException) -> str:
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


def raised_while_handling(
    outer: str, expected: type[BaseException], operation: Callable[[], Any],
) -> BaseException:
    """The error of `operation()` when its caller is already handling `RuntimeError(outer)`."""
    try:
        raise RuntimeError(outer)
    except RuntimeError:
        with pytest.raises(expected) as info:
            operation()
    return info.value
