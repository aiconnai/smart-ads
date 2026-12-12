"""Spawn-safe worker entry points for the concurrent-process and crash tests (NON-PRODUCTION)."""
from __future__ import annotations

import multiprocessing
from pathlib import Path
from typing import Any

from tests.catalog_runtime._support import BackendSpec, cut_kwargs, make_service


def commit_worker(
    spec: BackendSpec, store_root: str, initial_digest: str, args: dict[str, Any],
    fault_point: str | None, barrier: Any, out: Any,
) -> None:
    """Open a brand-new service (new ledger connection, new store handle) and commit one cut."""
    try:
        service = make_service(spec, store_root, initial_digest, fault_point=fault_point)
        if barrier is not None:
            barrier.wait(timeout=300)
        _, _, _, receipt_loc = service.commit_partition_cut(**cut_kwargs(args))
        out.put(("ok", args["cut_id"], receipt_loc.content_digest))
    except BaseException as exc:  # noqa: BLE001 - report every outcome to the parent
        out.put(("err", args["cut_id"], type(exc).__name__, str(exc)[:400]))


def run_workers(
    spec: BackendSpec, store_root: Path | str, initial_digest: str, args_list: list[dict[str, Any]],
    *, fault_point: str | None = None, expect_crash: bool = False,
) -> tuple[list[tuple[Any, ...]], list[int | None]]:
    """Start one spawned process per entry of ``args_list``; return their reports and exit codes."""
    ctx = multiprocessing.get_context("spawn")
    out = ctx.Queue()
    barrier = ctx.Barrier(len(args_list)) if len(args_list) > 1 else None
    procs = [
        ctx.Process(target=commit_worker, args=(spec, str(store_root), initial_digest, a, fault_point, barrier, out))
        for a in args_list
    ]
    for proc in procs:
        proc.start()
    results = [] if expect_crash else [out.get(timeout=600) for _ in procs]
    for proc in procs:
        proc.join(timeout=600)
    return results, [proc.exitcode for proc in procs]
