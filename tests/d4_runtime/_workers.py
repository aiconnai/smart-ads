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
    head_locator: dict[str, Any], clock: ClockInterval, barrier: Any, out: Any, timeout: float = 60.0,
) -> None:
    """Connect in a fresh OS process, align on ``barrier``, and race one D4 CAS."""
    try:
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

        runtime = PostgresProtectedRuntime(connect, pins, clock_provider=lambda: clock)
        # Warm up connection & read before the barrier so the post-barrier race hits CAS together.
        runtime.read_checkpoint(pins.checkpoint_register)
        barrier.wait(timeout=timeout)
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


def _abort_barrier(barrier: Any) -> None:
    try:
        barrier.abort()
    except Exception:  # noqa: BLE001
        pass


def _reap_processes(started: list[Any], deadline: float) -> tuple[list[int], bool]:
    killed = False
    for proc in started:
        proc.join(timeout=max(0.05, deadline - time.monotonic()))
        if proc.is_alive():
            killed = True
            proc.terminate()
            proc.join(timeout=5)
            if proc.is_alive():
                proc.kill()
                proc.join(timeout=5)
    exit_codes = [(-1 if proc.exitcode is None else proc.exitcode) for proc in started]
    for proc in started:
        if not proc.is_alive():
            proc.close()
    return exit_codes, killed


def run_cas_race(
    *, dsn: str, role: str, pins: B2InstallationPins, expected: Floor, proposed: Floor,
    head_locator: dict[str, Any], clock: ClockInterval, workers: int = 8, timeout: float = 60.0,
) -> tuple[list[int], list[tuple[Any, ...]]]:
    """Spawn ``workers`` independent OS processes and collect their PIDs, outcomes and exit codes."""
    if role not in _ALLOWED_ROLES:
        raise ValueError("unknown role")
    if workers < 1 or timeout <= 0:
        raise ValueError("workers must be >= 1 and timeout > 0")
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(workers)
    out = ctx.Queue()
    args = (dsn, role, pins, expected, proposed, head_locator, clock, barrier, out, timeout)
    procs = [ctx.Process(target=cas_race_worker, args=args) for _ in range(workers)]
    started: list[Any] = []
    results: list[tuple[Any, ...]] = []
    deadline = time.monotonic() + timeout
    abnormal = False
    exit_codes: list[int] = []
    try:
        for proc in procs:
            proc.start()
            started.append(proc)
        for _ in range(workers):
            try:
                results.append(out.get(timeout=max(0.05, deadline - time.monotonic())))
            except Empty:
                break
    except BaseException:
        abnormal = True
        raise
    finally:
        if abnormal or len(results) < workers:
            _abort_barrier(barrier)
        exit_codes, killed = _reap_processes(started, deadline)
        if abnormal or killed:
            out.cancel_join_thread()
            out.close()
        else:
            out.close()
            out.join_thread()
    return exit_codes, results
