"""Produce a synthetic test receipt only after the PostgreSQL suite succeeds."""
import hashlib
import importlib.metadata
import platform
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from xml.etree import ElementTree

GROUPS = {
    "identity": "test_ceremony_identity",
    "gate3_window": "test_gate3_window",
    "provider_equivalence": "test_provider_equivalence",
    "recovery": "test_joint_recovery",
    "integration": "test_integrated_rehearsal",
}


def matrix():
    raw = Path(__file__).with_name("acceptance_cases.txt").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != "a4c1d9232464b4939c4990400af28bb39bb77f4424a168e2e569a0358fc39c29":
        raise ValueError("mandatory acceptance baseline changed")
    lines = raw.decode("utf-8").splitlines()
    cases = set()
    for line in lines:
        path, name = line.split("::", 1)
        if not path.startswith("tests/") or not path.endswith(".py") or not name:
            raise ValueError("invalid test identifier")
        cases.add((path[:-3].replace("/", "."), name))
    if not cases or len(cases) != len(lines):
        raise ValueError("invalid acceptance matrix")
    return cases, "sha256:" + digest


def required():
    return matrix()[0]


def coverage(count, digest):
    return dict(matrix_digest=digest, required_cases=count, passed_cases=count, skipped_cases=0,
                python_version=platform.python_version(), pytest_version=importlib.metadata.version("pytest"))


def receipt(root, env, sha):
    expected, digest = matrix()
    private_prefix = ("tests.readiness_ops.test_private_", "tests.readiness_ops.test_h22_", "tests.runtime_host.test_h22_", "tests.readiness_ops.test_h23_", "tests.runtime_host.test_h23_",
                      "tests.readiness_ops.test_h31_", "tests.runtime_host.test_h31_", "tests.contract.test_h31_")
    for suite in root.iter("testsuite"):
        if any(suite.get(key, "0") != "0" for key in ("errors", "failures")):
            raise ValueError("unsuccessful test suite")
    seen = set()
    for case in root.iter("testcase"):
        key = case.get("classname"), case.get("name")
        if (key[0] or "").startswith(private_prefix) and key not in expected:
            raise ValueError("unlisted private acceptance case")
        if key not in expected and any(child.tag in {"error", "failure"} for child in case):
            raise ValueError("unsuccessful test outside acceptance matrix")
        if key in expected:
            if key in seen or any(child.tag in {"error", "failure", "skipped"} for child in case):
                raise ValueError("duplicate or unsuccessful acceptance case")
            seen.add(key)
    if seen != expected:
        raise ValueError("missing acceptance cases")
    event, ref = env["GITHUB_EVENT_NAME"], env["GITHUB_REF"]
    if not ((event == "push" and ref == "refs/heads/main") or
            (event == "pull_request" and re.fullmatch(r"refs/pull/[0-9]+/merge", ref))):
        raise ValueError("unexpected workflow trigger")
    if sha != env["GITHUB_SHA"] or not re.fullmatch("[a-f0-9]{40}", sha):
        raise ValueError("checkout mismatch")
    return dict(schema="smart_ads/acceptance_ci/v2", repository=env["GITHUB_REPOSITORY"],
                workflow=".github/workflows/runtime-postgres.yml", event=event, ref=ref, tested_sha=sha,
                synthetic=True, effect_authorized=False, run_id=int(env["GITHUB_RUN_ID"]),
                run_attempt=int(env["GITHUB_RUN_ATTEMPT"]), groups=list(GROUPS), **coverage(len(seen), digest))


if __name__ == "__main__":
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    result = receipt(ElementTree.parse(sys.argv[1]), os.environ, head)
    Path(sys.argv[2]).write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
