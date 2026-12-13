"""Pre-issuance time bounds are necessary, never a grant of authority."""
import base64
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from tools.governance import decomposition_governance as governance
from tools.governance.decomposition_scope import run_git_offline
from tools.governance.gov1_7a_certification import CORPUS_GIT_PATH
from tools.governance.gov1_chronology import _blocked_roles, _deadlines, check_chronology
from tools.governance.gov1_7a_runner import PRIVATE_REGISTRY_SNAPSHOT_SCHEMA
from tools.governance.gov1_wheel import WHEEL_BUILD_PROVENANCE_SCHEMA
from tools.governance.jcs import loads_strict
from tools.governance.locator import Store

ROOT = Path(__file__).resolve().parents[2]
GOV = ROOT / "docs/governance"
REGISTRY = loads_strict((GOV / "stage4-5/params/registry_epoch5_store_put.out").read_text())


def test_epoch5_cannot_authorize_september_corpus():
    registry = governance._registry(Store(GOV / "cell-objects"), REGISTRY)
    corpus = loads_strict((ROOT / CORPUS_GIT_PATH[1]).read_text())
    deadlines = _deadlines(corpus)
    assert _blocked_roles(registry, "mbras", deadlines) == [
        "build_provenance_verifier", "private_registry_publisher", "provider_port_policy_owner",
        "registry_publisher", "security_owner",
    ]
    assert deadlines[PRIVATE_REGISTRY_SNAPSHOT_SCHEMA] < deadlines[WHEEL_BUILD_PROVENANCE_SCHEMA]
    corpus["cases"].reverse()
    assert _deadlines(corpus) == deadlines


def test_registry_and_role_must_overlap_before_deadline():
    registry = governance._registry(Store(GOV / "cell-objects"), REGISTRY)
    entry = next(e for e in registry["entries"] if e["role"] == "build_provenance_verifier")
    start = max(registry["issued_at_utc"], entry["validity"]["from"])
    second = int(datetime.fromisoformat(start).timestamp())
    deadlines = {WHEEL_BUILD_PROVENANCE_SCHEMA: second}
    assert _blocked_roles(registry, "mbras", deadlines) == []
    assert _blocked_roles(registry, "mbras", {WHEEL_BUILD_PROVENANCE_SCHEMA: second - 1})
    assert _blocked_roles(registry, "another-tenant", deadlines)
    for change in ({"allowed_actions": []}, {"lifecycle_state": "revoked"},
                   {"validity": {"from": "2026-01-01T00:00:00Z", "until": start}}):
        altered = deepcopy(registry)
        altered["entries"] = [{**entry, **change}]
        assert _blocked_roles(altered, "mbras", deadlines) == ["build_provenance_verifier"]


def test_missing_signed_registry_cannot_return_a_time_report():
    with pytest.raises(ValueError):
        check_chronology(repo_root=ROOT, source_commit_sha="0" * 40, tenant="mbras", registry_locator={})


@pytest.mark.parametrize(("instant", "count"), [
    ("2026-12-08T02:15:50Z", 11),
    ("2026-12-08T02:15:51Z", 0),
    ("2026-12-12T13:00:00Z", 0),
    ("2027-09-03T00:00:00Z", 11),
])
def test_run_clock_checks_all_epoch5_roles_at_issue(instant, count):
    from tools.governance.gov1_chronology import _run_deadlines

    registry = governance._registry(Store(GOV / "cell-objects"), REGISTRY)
    at = datetime.fromisoformat(instant)
    raw = (ROOT / CORPUS_GIT_PATH[1]).read_bytes()
    deadlines = _run_deadlines(raw, at)
    assert len(deadlines) == 11
    assert len(_blocked_roles(registry, "mbras", deadlines, at=at)) == count
    with pytest.raises(ValueError, match="unrecognized"):
        _run_deadlines(raw + b" ", at)


@pytest.mark.parametrize(("issued", "previous"), [
    ("2026-12-12T02:59:59Z", "2026-12-10"),
    ("2026-12-12T03:00:00Z", "2026-12-11"),
    ("2027-01-01T03:00:00Z", "2026-12-31"),
])
def test_run_projection_matches_wheel_and_preserves_historical_cases(issued, previous):
    from smart_ads.reconciliation import certification_7a as wheel
    from tools.governance import gov1_fixture_time as host
    from tools.governance.gov1_7a_replay_helpers import _verify_clock_and_compute_day
    from tools.governance.locator import digest

    raw = (ROOT / CORPUS_GIT_PATH[1]).read_bytes()
    corpus = loads_strict(raw.decode())
    snap = {"snapshot_id": host.RUN_SNAPSHOT_ID, "issued_at_utc": issued}
    started = issued[:10] + "T03:00:01Z"
    for case in corpus["cases"]:
        projected = host.replay_case(case, snap, started, digest(raw))
        assert projected == wheel.replay_case(case, snap, started, digest(raw))
        clock = projected["clock_reading"]
        _, _, day, lower, upper = _verify_clock_and_compute_day(
            clock["attestation"], clock["configured_max_uncertainty_ms"], corpus["timezone_snapshot"],
        )
        assert day == previous == host.fixture_day(issued)
        assert upper - lower == 200_000
        assert projected["http_response"]["body_utf8"] == case["http_response"]["body_utf8"].replace("2026-09-06", previous)
        assert projected["retrieval_context"]["retrieved_at_utc"] == started[:-1] + ".000000Z"
        for project in (host.replay_case, wheel.replay_case):
            assert project(case, {"snapshot_id": "registry-snapshot:2026-09-07-001"}, issued, digest(raw)) == case
            with pytest.raises(ValueError, match="pinned"):
                project(case, snap, started, digest(raw + b" "))
            with pytest.raises(ValueError, match="dispatch"):
                project(case, snap, issued, digest(raw))
    assert corpus == loads_strict(raw.decode())


def run_portable_case(bundle: Path, frame: bytes) -> subprocess.CompletedProcess:
    # A fresh interpreter prevents sys.modules or the checkout from masking
    # a missing projection helper in the wheel built from committed sources.
    script = """
import sys
from pathlib import Path
bundle = Path(sys.argv[1])
site = bundle / "app/venv/lib/python3.12/site-packages"
sys.path[:0] = [str(site), sys.argv[2]]
from tests.governance.test_gov1_oci_seccomp_and_bundle import _run_embedded_source
source = (bundle / "app/runner.py").read_text(encoding="utf-8")
data, status, _ = _run_embedded_source(source, sys.stdin.buffer.read(), root_dir=bundle)
cert = sys.modules["smart_ads.reconciliation.certification_7a"]
if not Path(cert.__file__).is_relative_to(site):
    raise RuntimeError("portable runner did not use the installed wheel")
sys.stdout.buffer.write(data)
sys.exit(status)
"""
    return subprocess.run(
        [sys.executable, "-I", "-B", "-c", script, str(bundle), str(ROOT)],
        input=frame, capture_output=True, timeout=30,
    )


def verify_portable_wheel_replay(out_dir: Path, d26_blobs):
    """Recheck the actual portable pipeline envelopes with the independent wheel verifier."""
    from smart_ads.reconciliation import certification_7a as wheel
    from tools.governance.gov1_7a_certification import resolve_7a_smart_ads_git_blobs

    store = Store(out_dir / "ephemeral-store")
    docs = (loads_strict(p.read_text()) for p in (out_dir / "ephemeral-store/sha256").glob("*.json"))
    record, = (wheel.Certification7ARecord.from_dict(d) for d in docs if d.get("$schema") == wheel.Certification7ARecord.SCHEMA)
    git_blobs = resolve_7a_smart_ads_git_blobs(ROOT, record.source_commit_sha)
    wheel.verify_certification_7a_record(
        record, object_resolver=lambda loc: store.get(loc.to_dict()),
        wheel_bytes=next((out_dir / "wheel").glob("*.whl")).read_bytes(),
        corpus_bytes=git_blobs[CORPUS_GIT_PATH[1]], resolved_git_blobs=git_blobs, resolved_d26_blobs=d26_blobs,
    )


def test_execution_clock_cannot_be_advanced_to_meet_an_evidence_floor():
    from tools.governance.gov1_cli_oci import _observed_utc

    with pytest.raises(ValueError, match="clock moved backwards"):
        _observed_utc("9999-12-31T23:59:59Z")

def test_tampered_signature_with_valid_store_locator_is_rejected(tmp_path):
    registry = Store(GOV / "cell-objects").get(REGISTRY)
    registry["integrity"]["signature_base64"] = base64.b64encode(bytes(64)).decode()
    locator = Store(tmp_path / "docs/governance/cell-objects").put(registry)
    with pytest.raises(ValueError, match="signature verification failed"):
        check_chronology(repo_root=tmp_path, source_commit_sha="0" * 40, tenant="mbras", registry_locator=locator)


def test_committed_chronology_preserves_history_and_never_grants_authority():
    from tools.governance.gov1_fixture_time import TEMPLATE_SHA256

    sha = run_git_offline(ROOT, "rev-parse", "HEAD").stdout.decode().strip()
    args = dict(repo_root=ROOT, source_commit_sha=sha, tenant="mbras", registry_locator=REGISTRY)
    at = "2026-12-12T13:00:00Z"
    historical = check_chronology(**args, historical=True)
    assert historical["clock_profile"] == "historical" and historical["status"] == "BLOCKED"
    assert historical["checked_at_utc"] is None and historical["metric_date"] is None
    with pytest.raises(ValueError, match="cannot override historical"):
        check_chronology(**args, historical=True, run_at_utc=at)
    run = check_chronology(**args, run_at_utc=at)
    assert run["clock_profile"] == "run-v1" and run["status"] == "NO_TIME_CONFLICT_DETECTED"
    assert run["checked_at_utc"] == at and run["metric_date"] == "2026-12-11"
    for report in (historical, run):
        assert report["authority"] == "none" and report["effect_authorized"] is False
        assert report["source_commit_sha"] == sha and report["corpus_digest"] == TEMPLATE_SHA256
        assert report["registry_digest"] == REGISTRY["content_digest"] and report["registry_epoch"] == 5


@pytest.mark.parametrize("regression", ["negative", "between_suites", "positive", None])
def test_cross_run_regression_is_rejected_only_for_run_v1(regression):
    from smart_ads.reconciliation import certification_7a as wheel
    from tools.governance import gov1_fixture_time as host

    def window(start, end):
        return {"started_at_utc": f"2026-12-12T13:00:0{start}Z", "ended_at_utc": f"2026-12-12T13:00:0{end}Z"}

    snap = {"snapshot_id": host.RUN_SNAPSHOT_ID, "issued_at_utc": "2026-12-12T13:00:00Z"}
    neg = {"executed_at_utc": "2026-12-12T13:00:04Z", "cases": [
        {"runs": [window(1, 2), window(1 if regression == "negative" else 2, 3)]},
    ]}
    cases = [window(3 if regression == "between_suites" else 4, 5), window(4 if regression == "positive" else 5, 6)]

    def check_wheel():
        runs = [SimpleNamespace(**r) for r in neg["cases"][0]["runs"]]
        wheel._verify_run_order(
            SimpleNamespace(**snap), SimpleNamespace(executed_at_utc=neg["executed_at_utc"], cases=[SimpleNamespace(runs=runs)]),
            SimpleNamespace(cases=[SimpleNamespace(**c) for c in cases]),
        )

    for verify in (lambda: host.verify_run_order(snap, neg, cases), check_wheel):
        if regression:
            with pytest.raises(ValueError, match="clock moved backwards"):
                verify()
        else:
            verify()
    snap["snapshot_id"] = "registry-snapshot:2026-09-07-001"
    host.verify_run_order(snap, neg, cases)
    check_wheel()
