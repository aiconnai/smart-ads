"""Offline fixture projection. Kept independent of the wheel and checked for parity."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import datetime
from typing import Any

from tools.governance.locator import timestamp

# The historical corpus is immutable. Only this signed snapshot profile opts
# into run-relative simulation. Any change to the template needs explicit review.
RUN_SNAPSHOT_ID = "registry-snapshot:7a-run-v1"
TEMPLATE_SHA256 = "sha256:9a958c40bb6ccbe7ad2d65fabf812f307ffe88c153912ade14ef7361e55674d0"


def fixture_day(issued_at: str) -> str:
    # The pinned template has a single Sao Paulo transition (UTC-03).
    local = datetime.datetime.fromisoformat(issued_at) - datetime.timedelta(hours=3)
    return (local.date() - datetime.timedelta(days=1)).isoformat()


def replay_case(case: Mapping[str, Any], snapshot: Mapping[str, Any], started_at: str, corpus_digest: str) -> dict[str, Any]:
    """Render only synthetic clock and date fields. The GO second is bound by the case digest."""
    if snapshot["snapshot_id"] != RUN_SNAPSHOT_ID:
        return dict(case)
    if corpus_digest != TEMPLATE_SHA256:
        raise ValueError("7A run clock requires the pinned v1 template")
    issued = snapshot["issued_at_utc"]
    if timestamp(started_at) <= timestamp(issued):
        raise ValueError("7A dispatch must follow the simulated admission interval")
    clock = case["clock_reading"]
    att = clock["attestation"]
    # Preserve the four subsecond positions and uncertainty. Each interval
    # fits entirely in the snapshot's first second, including at midnight.
    until = datetime.datetime.fromisoformat(issued) + datetime.timedelta(seconds=20)
    shifted = {
        **att, "issued_at_utc": issued, "now_utc": issued[:-1] + att["now_utc"][19:],
        "valid_until_utc": until.isoformat().replace("+00:00", "Z"),
    }
    response = case["http_response"]
    body = response["body_utf8"].replace("2026-09-06", fixture_day(issued))
    retrieval = {**case["retrieval_context"], "retrieved_at_utc": started_at[:-1] + ".000000Z"}
    return {
        **case, "clock_reading": {**clock, "attestation": shifted}, "retrieval_context": retrieval,
        "http_response": {**response, "body_utf8": body},
    }


def _checked_end(run: Mapping[str, Any], floor: str) -> str:
    # Whole-second UTC loses less than one second of the elapsed duration.
    start, end = run["started_at_utc"], run["ended_at_utc"]
    minimum = datetime.timedelta(seconds=run["termination"]["watchdog_elapsed_ms"] // 1000)
    if start < floor or timestamp(end) - timestamp(start) < minimum:
        raise ValueError("7A subrun clock moved backwards")
    return end


def verify_run_order(
    snapshot: Mapping[str, Any], negative: Mapping[str, Any], cases: Sequence[Mapping[str, Any]],
) -> None:
    """Only run-v1 records sequential supervisor windows across both suites."""
    if snapshot["snapshot_id"] != RUN_SNAPSHOT_ID:
        return
    floor = snapshot["issued_at_utc"]
    for group in negative["cases"]:
        for run in group["runs"]:
            floor = _checked_end(run, floor)
    floor = negative["executed_at_utc"]
    for case in cases:
        floor = _checked_end(case, floor)
