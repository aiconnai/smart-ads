"""Portable OCI tests only. Keep fixture clocks and wheel imports out of the host process."""
from __future__ import annotations

import datetime
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from tools.governance import gov1_cli_oci, gov1_oci_supervisor

ROOT = Path(__file__).resolve().parents[2]


def mirror_watchdog_time(monkeypatch, clock_ns):
    """Drive both local UTC samples from the portable simulator's monotonic time."""
    anchor = datetime.datetime.now(datetime.UTC)
    origin = clock_ns[0]

    class SimulatedDateTime(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return (anchor + datetime.timedelta(microseconds=(clock_ns[0] - origin) // 1000)).astimezone(tz)

    fake = SimpleNamespace(datetime=SimulatedDateTime, UTC=datetime.UTC, timedelta=datetime.timedelta)
    for module in (gov1_cli_oci, gov1_oci_supervisor):
        monkeypatch.setattr(module, "datetime", fake)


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


def verify_portable_wheel_replay(out_dir: Path):
    """Load the verifier from the built archive in an isolated Python process."""
    wheel_path, = (out_dir / "wheel").glob("*.whl")
    script = """
import sys
from pathlib import Path
wheel_path, repo_root = map(Path, sys.argv[1:])
sys.path[:0] = [str(wheel_path), str(repo_root)]
from smart_ads.reconciliation import certification_7a as wheel
if not Path(wheel.__file__).is_relative_to(wheel_path):
    raise RuntimeError("verifier did not load from the built wheel")
from tools.governance.gov1_7a_certification import CORPUS_GIT_PATH, resolve_7a_smart_ads_git_blobs
from tools.governance.jcs import loads_strict
from tools.governance.locator import Store
from tests.governance.test_gov1_oci_seccomp_and_bundle import _decode_d26_fixture

store = Store(wheel_path.parents[1] / "ephemeral-store")
docs = (loads_strict(p.read_text()) for p in (store.root / "sha256").glob("*.json"))
record, = (wheel.Certification7ARecord.from_dict(d) for d in docs if d.get("$schema") == wheel.Certification7ARecord.SCHEMA)
git_blobs = resolve_7a_smart_ads_git_blobs(repo_root, record.source_commit_sha)
wheel.verify_certification_7a_record(
    record, object_resolver=lambda loc: store.get(loc.to_dict()), wheel_bytes=wheel_path.read_bytes(),
    corpus_bytes=git_blobs[CORPUS_GIT_PATH[1]], resolved_git_blobs=git_blobs, resolved_d26_blobs=_decode_d26_fixture(),
)
"""
    subprocess.run([sys.executable, "-I", "-B", "-c", script, str(wheel_path), str(ROOT)], check=True, timeout=60)
