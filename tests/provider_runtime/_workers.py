"""Spawn-safe worker entry points for the crash/race tests (module level, importable by children).

Each worker rebuilds its own world from scratch against the shared ledger file, so nothing is
shared in memory. A fault hook that matches ``point`` kills the process with ``os._exit(17)``
without unwinding (no ``finally``, no rollback code runs) — a real crash, not an exception.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from smart_ads.ports.provider import AdmittedProviderCall

from tests.provider_runtime._support import ProviderBackendSpec
from tests.provider_runtime._world import T_EXEC, T_FIN, build_world, make_clock
from tools.provider_runtime.executor import execute_live_call
from tools.provider_runtime.ports import LiveCallError

CRASH_EXIT_CODE = 17


def exec_clocks() -> tuple[Any, ...]:
    """Clocks for a process that does NOT reserve: second check, then finalization."""
    return (make_clock(T_EXEC, att_id="clock:exec-1"), make_clock(T_FIN, att_id="clock:fin-1"))


def _kill_at(point: str | None):
    def hook(reached: str) -> None:
        if point is not None and reached == point:
            os._exit(CRASH_EXIT_CODE)

    return hook


def worker(
    db_path: Path | str | ProviderBackendSpec,
    log_path: str,
    mode: str,
    call_json: str | None,
    point: str | None,
    queue: Any,
    nonce: str = "nonce-0001",
) -> None:
    """Run one lifecycle step (``reserve`` | ``fetch`` | ``execute``); report via ``queue``."""
    clocks = None if mode == "reserve" else exec_clocks()
    world = build_world(db_path, log_path=log_path, clocks=clocks, nonce=nonce, fault_hook=_kill_at(point))
    try:
        if mode == "reserve":
            result = ("reserved", world.reserve().content_digest)
        else:
            call = AdmittedProviderCall.from_dict(json.loads(call_json or "{}"))
            if mode == "fetch":
                world.executor.fetch_observations(call)
            else:
                execute_live_call(
                    executor=world.executor,
                    bundle=world.bundle,
                    call_side=world.call_side,
                    reservation_locator=call.reservation_locator,
                    inventory_port=world.inventory(),
                )
            result = ("ok", "")
    except LiveCallError as exc:
        result = (type(exc).__name__, exc.reason_code)
    except Exception as exc:  # noqa: BLE001 - report type only, never message text
        result = ("unexpected", type(exc).__name__)
    if queue is not None:
        queue.put(result)  # normal return (not os._exit) lets the queue feeder thread flush
