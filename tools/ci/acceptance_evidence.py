"""Produce a synthetic test receipt only after the PostgreSQL suite succeeds."""
import hashlib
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


def required():
    lines = Path(__file__).with_name("acceptance_cases.txt").read_text().splitlines()
    baseline = ("\n".join(lines[:92]) + "\n").encode()
    if hashlib.sha256(baseline).hexdigest() != "870f52eba0c598a07d506c8a9a2802867b23f7f70a203b514e44ee99d1751878":
        raise ValueError("mandatory Round 4 baseline changed")
    matrix = ("\n".join(lines[:131]) + "\n").encode()
    if hashlib.sha256(matrix).hexdigest() != "1f02073d0cb03dc52c4f101a7d36b3127d4b7869b179ecfa412693c98782c847":
        raise ValueError("mandatory Round 5 matrix changed")
    cases = set()
    for line in lines:
        path, name = line.split("::", 1)
        cases.add((path.removesuffix(".py").replace("/", "."), name))
    modules = {module for module, _ in cases}
    expected = {"tests.readiness_ops." + m for m in (*GROUPS.values(), "test_acceptance_report")}
    expected.update("tests.readiness_ops.test_" + m for m in ("ci_bundle", "custody", "backup_errors", "decision"))
    if modules != expected or len(cases) != len(lines):
        raise ValueError("invalid acceptance matrix")
    return cases


def receipt(root, env, sha):
    expected = required()
    seen = set()
    for case in root.iter("testcase"):
        key = case.get("classname"), case.get("name")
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
    return dict(schema="smart_ads/acceptance_ci/v1", repository=env["GITHUB_REPOSITORY"],
                workflow=".github/workflows/runtime-postgres.yml", event=event, ref=ref, tested_sha=sha,
                synthetic=True, effect_authorized=False, run_id=int(env["GITHUB_RUN_ID"]),
                run_attempt=int(env["GITHUB_RUN_ATTEMPT"]), groups=list(GROUPS))


if __name__ == "__main__":
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    result = receipt(ElementTree.parse(sys.argv[1]), os.environ, head)
    Path(sys.argv[2]).write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
