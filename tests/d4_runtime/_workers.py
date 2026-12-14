"""Spawned OS-process workers for D4 PostgreSQL 18 concurrency tests (ADR-0002 A-13)."""
from __future__ import annotations

import multiprocessing
import os
from queue import Empty
import time
from typing import Any

from tools.d4_runtime import PostgresProtectedRuntime
from tools.governance.decomposition_d4_builders import B2InstallationPins
from tools.governance.decomposition_runtime import ClockInterval, Floor

_ALLOWED_ROLES = ("smart_ads_d4_runtime", "smart_ads_d4_admin", "smart_ads_d4_owner")


def cas_race_worker(
    dsn: str, role: str, pins: B2InstallationPins, expected: Floor, proposed: Floor,
    head_locator: dict[str, Any], clock: ClockInterval, barrier: Any, out: Any,
) -> None:
    """Connect in a fresh OS process, align on ``barrier``, and race one D4 CAS."""
    import psycopg  # noqa: PLC0415 - imported inside worker so non-PG collection never requires psycopg

    if role not in _ALLOWED_ROLES:
        raise ValueError("unknown role")

    def connect() -> Any:
        conn = psycopg.connect(dsn)
        try:
            with conn.cursor() as cur:
                cur.execute(f"SET ROLE {role}")
            conn.commit()
        except BaseException:
            conn.close()
            raise
        return conn

    try:
        runtime = PostgresProtectedRuntime(connect, pins, clock_provider=lambda: clock)
        # Warm up connection & read before the barrier so the post-barrier race hits CAS together.
        runtime.read_checkpoint(pins.checkpoint_register)
        barrier.wait(timeout=60)
        won = runtime.compare_and_swap(
            pins.checkpoint_register, expected, proposed, pins.head_register, head_locator,
        )
        out.put(("ok", os.getpid(), won))
    except BaseException as exc:  # noqa: BLE001 - report redacted failure across process boundary
        try:
            barrier.abort()
        except Exception:  # noqa: BLE001
            pass
        out.put(("err", os.getpid(), type(exc).__name__))


def run_cas_race(
    *, dsn: str, role: str, pins: B2InstallationPins, expected: Floor, proposed: Floor,
    head_locator: dict[str, Any], clock: ClockInterval, workers: int = 8, timeout: float = 60.0,
) -> tuple[list[int], list[tuple[Any, ...]]]:
    """Spawn ``workers`` independent OS processes and collect their PIDs, outcomes and exit codes."""
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(workers)
    out = ctx.Queue()
    args = (dsn, role, pins, expected, proposed, head_locator, clock, barrier, out)
    procs = [ctx.Process(target=cas_race_worker, args=args) for _ in range(workers)]
    for proc in procs:
        proc.start()

    results: list[tuple[Any, ...]] = []
    deadline = time.monotonic() + timeout
    try:
        for _ in range(workers):
            remaining = max(0.05, deadline - time.monotonic())
            try:
                results.append(out.get(timeout=remaining))
            except Empty:
                break
        for proc in procs:
            remaining = max(0.05, deadline - time.monotonic())
            proc.join(timeout=remaining)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=5)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=5)
    finally:
        out.close()
        out.join_thread()

    exit_codes = [(-1 if proc.exitcode is None else proc.exitcode) for proc in procs]
    for proc in procs:
        proc.close()
    return exit_codes, results
