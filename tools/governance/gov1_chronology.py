"""Read-only 7A chronology check. Never authorizes issuance or updates D4."""
from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tools.governance import decomposition_governance as governance
from tools.governance.decomposition_scope import run_git_offline
from tools.governance.gov1_fixture_time import RUN_SNAPSHOT_ID, TEMPLATE_SHA256, fixture_day, replay_case
from tools.governance.gov1_7a_certification import (
    CORPUS_GIT_PATH, PIPEBOARD_7A_CORPUS_SCHEMA, PIPEBOARD_CONTRACT_SCHEMA, resolve_7a_smart_ads_git_blobs,
)
from tools.governance.gov1_7a_negative import _PINNED_INT_LIMITS
from tools.governance.gov1_7a_replay_helpers import _verify_clock_and_compute_day, parse_utc6_micros
from tools.governance.gov1_7a_runner import EXPECTED_RESOURCE_INVENTORY_SCHEMA, PRIVATE_REGISTRY_SNAPSHOT_SCHEMA
from tools.governance.gov1_d4_helpers import _D4_SCHEMA_ROLE_ACTION_SPECS
from tools.governance.gov1_sandbox import SANDBOX_PROFILE_SCHEMA
from tools.governance.gov1_wheel import WHEEL_BUILD_PROVENANCE_SCHEMA
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, timestamp


# Even an otherwise instantaneous run must exercise the wall-clock ceiling
# before the positive cases. Actual execution and D4 admission may take longer.
_MINIMUM_RUN = timedelta(seconds=dict(_PINNED_INT_LIMITS)["wall_clock_timeout_seconds"])


def _deadlines(corpus: dict[str, Any]) -> dict[str, int]:
    """Latest possible issue second, even before considering actual execution evidence."""
    if corpus.get("$schema") != PIPEBOARD_7A_CORPUS_SCHEMA or not corpus.get("cases"):
        raise ValueError("missing 7A corpus or cases")
    lower_bounds, retrievals = [], []
    for case in corpus["cases"]:
        clock = case["clock_reading"]
        _, _, _, lower, _ = _verify_clock_and_compute_day(
            clock["attestation"], clock["configured_max_uncertainty_ms"], corpus["timezone_snapshot"],
        )
        lower_bounds.append(lower)
        retrievals.append(parse_utc6_micros(case["retrieval_context"]["retrieved_at_utc"], "retrieval"))
    # The registry must cover admission. Build and sandbox must precede
    # the start of every case, which in turn cannot be later than retrieval.
    # D4 also verifies the contract and inventory at the earliest case start
    # using each leaf, including the inventory of the first retrieved case.
    first_retrieval = min(retrievals) // 1_000_000
    return {
        PRIVATE_REGISTRY_SNAPSHOT_SCHEMA: min(lower_bounds) // 1_000_000,
        WHEEL_BUILD_PROVENANCE_SCHEMA: first_retrieval,
        SANDBOX_PROFILE_SCHEMA: first_retrieval,
        PIPEBOARD_CONTRACT_SCHEMA: first_retrieval,
        EXPECTED_RESOURCE_INVENTORY_SCHEMA: first_retrieval,
    }


def _blocked_roles(
    registry: dict[str, Any], tenant: str, deadlines: dict[str, int], *, at: datetime | None = None,
) -> list[str]:
    issued = timestamp(registry["issued_at_utc"])
    blocked = []
    for schema, deadline in deadlines.items():
        _, role, action = _D4_SCHEMA_ROLE_ACTION_SPECS[schema]
        for entry in registry["entries"]:
            if (entry["role"] != role or entry["tenant"] != tenant or entry["lifecycle_state"] != "active"
                    or {"schema": schema, "action": action} not in entry["allowed_actions"]):
                continue
            start = max(issued, timestamp(entry["validity"]["from"]))
            end = timestamp(entry["validity"]["until"])
            if start < end and start.timestamp() <= deadline and (at is None or start <= at and at + _MINIMUM_RUN < end):
                break
        else:
            blocked.append(role)
    return sorted(blocked)


def _run_deadlines(raw: bytes, at: datetime) -> dict[str, int]:
    """Dry run only. The actual supervisor clock is never set from a preflight."""
    if digest(raw) != TEMPLATE_SHA256:
        raise ValueError("unrecognized 7A time template")
    snap = {"snapshot_id": RUN_SNAPSHOT_ID, "issued_at_utc": at.strftime("%Y-%m-%dT%H:%M:%SZ")}
    start = (at + _MINIMUM_RUN).strftime("%Y-%m-%dT%H:%M:%SZ")
    corpus = loads_strict(raw.decode("utf-8"))
    corpus["cases"] = [replay_case(c, snap, start, TEMPLATE_SHA256) for c in corpus["cases"]]
    return {**dict.fromkeys(_D4_SCHEMA_ROLE_ACTION_SPECS, int(at.timestamp())), **_deadlines(corpus)}


def _has_run_clock(root: Path, sha: str) -> bool:
    # Inspect the selected commit, never infer support from an uncommitted checkout.
    rel = "tools/governance/gov1_fixture_time.py"
    if not run_git_offline(root, "ls-tree", sha, "--", rel).stdout:
        return False
    support = (
        rel, "tools/governance/gov1_chronology.py", "tools/governance/gov1_7a_replay_helpers.py",
        "tools/governance/gov1_7a_negative.py",
        "tools/governance/gov1_d4_helpers.py", "tools/governance/gov1_cli_oci.py", "tools/governance/gov1_oci_supervisor.py",
        "tools/governance/gov1_oci_container_runner.py", "tools/governance/gov1_7a_certification.py",
        "src/smart_ads/reconciliation/certification_7a.py",
    )
    for path in support:
        selected = run_git_offline(root, "cat-file", "blob", f"{sha}:{path}").stdout
        if selected != (Path(__file__).resolve().parents[2] / path).read_bytes():
            raise ValueError(f"run the chronology check from the selected revision (mismatch in {path})")
    return True


def check_chronology(
    *, repo_root: Path, source_commit_sha: str, registry_locator: dict[str, Any], tenant: str,
    run_at_utc: str | None = None, historical: bool = False,
) -> dict[str, Any]:
    """Check necessary time bounds only, using signed registry bytes and a Git-pinned corpus."""
    registry = governance._registry(Store(repo_root / "docs/governance/cell-objects"), registry_locator)
    raw = resolve_7a_smart_ads_git_blobs(repo_root, source_commit_sha)[CORPUS_GIT_PATH[1]]
    relative = not historical and _has_run_clock(repo_root, source_commit_sha)
    if run_at_utc is not None and not relative:
        raise ValueError("cannot override historical corpus time")
    at = None
    if relative:
        at = timestamp(run_at_utc) if run_at_utc is not None else datetime.now(UTC).replace(microsecond=0)
        deadlines = _run_deadlines(raw, at)
    else:
        deadlines = _deadlines(loads_strict(raw.decode("utf-8")))
    blocked = _blocked_roles(registry, tenant, deadlines, at=at)
    return {
        "clock_profile": "run-v1" if relative else "historical",
        "checked_at_utc": at.strftime("%Y-%m-%dT%H:%M:%SZ") if at is not None else None,
        "metric_date": fixture_day(at.isoformat()) if at is not None else None,
        "status": "BLOCKED" if blocked else "NO_TIME_CONFLICT_DETECTED",
        "source_commit_sha": source_commit_sha, "corpus_digest": digest(raw),
        "registry_digest": registry_locator["content_digest"], "registry_epoch": registry["epoch"],
        "tenant": tenant, "blocked_roles": blocked, "authority": "none", "effect_authorized": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="Full Git commit SHA")
    parser.add_argument("--registry-locator", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--historical", action="store_true", help="Inspect the unshifted September evidence")
    mode.add_argument("--run-at-utc", help="UTC instant for offline planning only, defaults to now")
    args = parser.parse_args()
    report = check_chronology(
        run_at_utc=args.run_at_utc, historical=args.historical,
        repo_root=governance.REPO_ROOT, source_commit_sha=args.commit, tenant=args.tenant,
        registry_locator=loads_strict(args.registry_locator.read_text(encoding="utf-8")),
    )
    print(canonicalize(report).decode("utf-8"))
    return 1 if report["blocked_roles"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
