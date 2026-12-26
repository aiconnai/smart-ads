"""Contract and regression tests for read-only H2.E branch policy diff and verification."""
from __future__ import annotations

import ast
from copy import deepcopy
import json
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import ANY, patch

import pytest

from smart_ads.contracts.jcs import jcs_sha256
from tests._workflow import workflow_block
from tools.ci import private_policy as pp
from tools.readiness_ops.homologation import REQUIRED as HOMOLOGATION_REQUIRED

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "tools" / "ci" / "private_policy.py"
RUNBOOK_PATH = ROOT / "docs" / "operations" / "h2-policy.md"
H1_PLAN_PATH = ROOT / "docs" / "operations" / "h1-plan.md"
PROT_URL = f"https://api.github.com/repos/{pp.REPOSITORY}/branches/{pp.BRANCH}/protection"
RSC_URL = f"{PROT_URL}/required_status_checks"
SHA_A = "a" * 40
SHA_B = "b" * 40


def _rsc(
    *,
    strict: bool = True,
    checks: list[dict[str, object]] | None = None,
    include_contexts: bool = True,
    include_urls: bool = True,
) -> dict[str, object]:
    items = (
        [
            {"context": "pytest", "app_id": pp.GITHUB_ACTIONS_APP_ID},
            {"context": "oci-governance", "app_id": pp.GITHUB_ACTIONS_APP_ID},
            {"context": "postgres-governance", "app_id": pp.GITHUB_ACTIONS_APP_ID},
        ]
        if checks is None
        else checks
    )
    obj: dict[str, object] = {"strict": strict, "checks": items}
    if include_contexts:
        obj["contexts"] = [str(item["context"]) for item in items]
    if include_urls:
        obj["url"] = RSC_URL
        obj["contexts_url"] = f"{RSC_URL}/contexts"
    return obj


def _protection(
    *,
    strict: bool = True,
    checks: list[dict[str, object]] | None = None,
    rsc: dict[str, object] | None = None,
    rsc_none: bool = False,
    omit_rsc: bool = False,
    include_urls: bool = True,
) -> dict[str, object]:
    doc: dict[str, object] = {
        "enforce_admins": {"enabled": True},
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": False,
            "required_approving_review_count": 1,
        },
        "restrictions": None,
        "required_linear_history": {"enabled": True},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
    }
    if include_urls:
        doc["url"] = PROT_URL
    if not omit_rsc:
        if rsc_none:
            doc["required_status_checks"] = None
        else:
            doc["required_status_checks"] = (
                _rsc(strict=strict, checks=checks, include_urls=include_urls) if rsc is None else rsc
            )
    return doc


def _rules(*extra_rules: dict[str, object]) -> list[dict[str, object]]:
    base: list[dict[str, object]] = [
        {
            "type": "deletion",
            "ruleset_id": 101,
            "ruleset_source_type": "Repository",
            "ruleset_source": pp.REPOSITORY,
        },
        {
            "type": "required_status_checks",
            "ruleset_id": 202,
            "ruleset_source_type": "Organization",
            "ruleset_source": "aiconnai",
            "parameters": {
                "strict_required_status_checks_policy": True,
                "do_not_enforce_on_create": False,
                "required_status_checks": [{"context": "org-compliance", "integration_id": 77777}],
            },
        },
    ]
    base.extend(extra_rules)
    return base


def _check_runs(
    *,
    sha: str = SHA_A,
    runs: list[dict[str, object]] | None = None,
    total_count: int | None = None,
) -> dict[str, object]:
    items = (
        [
            {"name": "pytest", "head_sha": sha, "status": "completed", "conclusion": "success", "app": {"id": 15368, "slug": "github-actions"}},
            {"name": "oci-governance", "head_sha": sha, "status": "completed", "conclusion": "success", "app": {"id": 15368, "slug": "github-actions"}},
            {"name": "postgres-governance", "head_sha": sha, "status": "completed", "conclusion": "success", "app": {"id": 15368, "slug": "github-actions"}},
            {"name": "pytest (shard 0)", "head_sha": sha, "status": "completed", "conclusion": "success", "app": {"id": 15368, "slug": "github-actions"}},
            {"name": "codeql", "head_sha": sha, "status": "completed", "conclusion": "success", "app": {"id": 57789, "slug": "codeql"}},
        ]
        if runs is None
        else runs
    )
    for index, item in enumerate(items, 1):
        if isinstance(item, dict):
            item.setdefault("url", f"https://api.github.com/repos/aiconnai/smart-ads/check-runs/{index}")
    return {"total_count": len(items) if total_count is None else total_count, "check_runs": items}


def _assert_read_only_envelope(report: dict[str, object]) -> None:
    assert report["read_only"] is True
    assert report["effect_authorized"] is False
    assert report["policy_change_authorized"] is False
    assert report["authorization"] == "NOT_GRANTED"
    blockers = report["blockers"]
    assert isinstance(blockers, list)
    assert len(blockers) == len(set(blockers))
    assert report["next_actions"] == {code: pp.ACTIONS[code] for code in blockers}


def test_required_jobs_match_workflows_homologation_and_h1_plan() -> None:
    assert pp.REQUIRED_JOBS == HOMOLOGATION_REQUIRED == ("pytest", "oci-governance", "postgres-governance")
    assert set(pp.REQUIRED_WORKFLOWS) == set(pp.REQUIRED_JOBS)
    for job, rel_path in pp.REQUIRED_WORKFLOWS.items():
        workflow = (ROOT / rel_path).read_text(encoding="utf-8")
        job_block = workflow_block(workflow, f"  {job}:")
        assert f"name: {job}" in job_block.splitlines() or not re.search(r"^name:", job_block, re.MULTILINE)
        for event in ("pull_request", "push"):
            assert "branches: [main]" in workflow_block(workflow, f"  {event}:")
    plan_text = H1_PLAN_PATH.read_text(encoding="utf-8")
    manifest = json.loads(plan_text.split("```json\n", 1)[1].split("```", 1)[0])
    assert manifest["protection"] == {"strict": True, "preserve_existing": True, "minimum": list(pp.REQUIRED_JOBS)}


def test_runbook_is_read_only_and_has_no_broken_local_links() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    for token in (
        "Somente leitura", "effect_authorized=false", "NOT_GRANTED",
        "pytest", "oci-governance", "postgres-governance", "15368",
        "strict=true", "app_id", "--allow-strict-enable", "--allow-rebind-unbound",
        "verify-transition", "rollback", "check-runs", "rules/branches/main",
    ):
        assert token in text, token
    for target in re.findall(r"\]\(([^)]+)\)", text):
        if not target.startswith(("https://", "#")):
            clean = target.split("#", 1)[0]
            assert (RUNBOOK_PATH.parent / clean).is_file(), target


def test_module_hygiene_read_only_stdlib_only_no_asserts_or_network() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))
    doc = ast.get_docstring(tree) or ""
    assert "NON-PRODUCTION" in doc and "effect_authorized: false" in doc
    allowed = {
        "__future__", "argparse", "collections", "dataclasses", "hashlib",
        "json", "pathlib", "re", "stat", "types", "typing",
    }
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), f"assert on line {node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= 49, f"{node.name} has {length} lines"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in allowed, alias.name
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module and node.module.split(".")[0] in allowed, node.module
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}, node.id


def test_canonical_digest_matches_smart_ads_jcs() -> None:
    sample = {"é": 1, "a": [True, False, None, -42], "\U0001f600": "astral", "\ue000": "bmp"}
    assert pp._digest(sample) == jcs_sha256(sample)


def test_compliant_full_protection_passes_without_network_or_mutation() -> None:
    checks = [
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
    ]
    observed = _protection(checks=checks)
    rules = _rules()
    before_obs, before_rules = deepcopy(observed), deepcopy(rules)
    with patch("socket.socket") as sock, patch("socket.getaddrinfo") as resolve:
        verified = pp.verify_policy(observed, rules=rules)
        diffed = pp.diff_policy(observed, rules=rules)
        sock.assert_not_called()
        resolve.assert_not_called()
    assert observed == before_obs and rules == before_rules
    for rep in (verified, diffed):
        _assert_read_only_envelope(rep)
        assert rep["status"] == "PASS" and rep["compliant"] is True and rep["blockers"] == []
        assert rep["rules_observed"] is True and rep["inherited_rules_count"] == 2
    assert verified["extra_checks"] == [
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
    ]
    assert diffed["change_required"] is False and diffed["patch_payload"] is None and diffed["approval_gates"] == []


def test_h1_baseline_diff_adds_postgres_preserves_extras_bindings_and_verifies_transition() -> None:
    before_checks = [
        {"context": "oci-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
        {"context": "pytest", "app_id": 15368},
    ]
    before = _protection(checks=before_checks)
    before_rules = _rules()
    diff = pp.diff_policy(before, rules=before_rules)
    _assert_read_only_envelope(diff)
    assert diff["status"] == "DRIFT" and diff["compliant"] is False and diff["change_required"] is True
    assert diff["strict_before"] is True and diff["strict_after"] is True and diff["strict_changed"] is False
    assert diff["added_checks"] == [{"context": "postgres-governance", "app_id": 15368}]
    assert diff["rebound_checks"] == [] and diff["removed_checks"] == [] and diff["mutated_extra_checks"] == []
    assert diff["approval_gates"] == ["branch_policy_update"]
    assert diff["preserved_extra_checks"] == [
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
    ]
    assert diff["preserved_other_protection_keys"] == sorted(k for k in before if k != "required_status_checks")
    assert diff["patch_payload"] == {
        "strict": True,
        "checks": [
            {"context": "codeql", "app_id": 57789},
            {"context": "external-status", "app_id": -1},
            {"context": "oci-governance", "app_id": 15368},
            {"context": "postgres-governance", "app_id": 15368},
            {"context": "pytest", "app_id": 15368},
        ],
    }
    after = deepcopy(before)
    desired_checks = list(reversed(diff["desired_required_status_checks"]["checks"]))
    after["required_status_checks"] = _rsc(strict=True, checks=desired_checks)
    after_rules = list(reversed(deepcopy(before_rules)))
    assert pp.verify_policy(after, rules=after_rules)["status"] == "PASS"
    transition = pp.verify_transition(before, after, before_rules=before_rules, after_rules=after_rules)
    _assert_read_only_envelope(transition)
    assert transition["status"] == "PASS" and transition["verified"] is True
    assert transition["added_required_checks"] == [{"context": "postgres-governance", "app_id": 15368}]
    assert transition["preserved_extra_checks"] == diff["preserved_extra_checks"]
    assert transition["changed_other_protection_keys"] == [] and transition["inherited_rules_changed"] is False
    assert transition["before_rules_digest"] == transition["after_rules_digest"]


def test_strict_false_blocks_until_explicitly_approved() -> None:
    before = _protection(strict=False, checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
    ])
    verify_res = pp.verify_policy(before)
    assert verify_res["status"] == "BLOCKED"
    assert set(verify_res["blockers"]) == {"strict_disabled", "missing_required_jobs"}

    blocked_diff = pp.diff_policy(before)
    _assert_read_only_envelope(blocked_diff)
    assert blocked_diff["status"] == "BLOCKED"
    assert blocked_diff["blockers"] == ["strict_disabled_requires_explicit_approval"]
    assert blocked_diff["patch_payload"] is None and blocked_diff["desired_required_status_checks"] is None

    approved_diff = pp.diff_policy(before, allow_strict_enable=True)
    _assert_read_only_envelope(approved_diff)
    assert approved_diff["status"] == "DRIFT" and approved_diff["strict_changed"] is True
    assert approved_diff["approval_gates"] == ["enable_strict_status_checks", "branch_policy_update"]
    assert approved_diff["patch_payload"]["strict"] is True

    after = deepcopy(before)
    after["required_status_checks"] = approved_diff["desired_required_status_checks"]
    blocked_trans = pp.verify_transition(before, after)
    assert blocked_trans["status"] == "BLOCKED" and blocked_trans["blockers"] == ["unapproved_strict_change"]
    approved_trans = pp.verify_transition(before, after, allow_strict_enable=True)
    assert approved_trans["status"] == "PASS" and approved_trans["verified"] is True


@pytest.mark.parametrize("kwargs", [{"rsc_none": True}, {"omit_rsc": True}], ids=["null_rsc", "omitted_rsc"])
def test_disabled_required_status_checks_requires_explicit_approval(kwargs: dict[str, bool]) -> None:
    before = _protection(**kwargs)
    verify_res = pp.verify_policy(before)
    assert verify_res["status"] == "BLOCKED"
    assert set(verify_res["blockers"]) == {"required_status_checks_disabled", "strict_disabled", "missing_required_jobs"}

    blocked_diff = pp.diff_policy(before)
    assert blocked_diff["status"] == "BLOCKED" and blocked_diff["patch_payload"] is None
    assert set(blocked_diff["blockers"]) == {
        "required_status_checks_disabled", "strict_disabled_requires_explicit_approval",
    }

    approved_diff = pp.diff_policy(before, allow_strict_enable=True)
    assert approved_diff["status"] == "DRIFT"
    assert approved_diff["approval_gates"] == [
        "enable_required_status_checks", "enable_strict_status_checks", "branch_policy_update",
    ]
    after = _protection(checks=approved_diff["desired_required_status_checks"]["checks"])
    assert pp.verify_transition(before, after, allow_strict_enable=True)["status"] == "PASS"


def test_legacy_contexts_without_checks_fails_closed() -> None:
    legacy = {"strict": True, "contexts": list(pp.REQUIRED_JOBS)}
    for fn in (pp.verify_policy, pp.diff_policy):
        rep = fn(legacy)
        _assert_read_only_envelope(rep)
        assert rep["status"] == "BLOCKED" and rep["blockers"] == ["missing_app_bindings"]
    nested_legacy = _protection(rsc=legacy)
    assert pp.diff_policy(nested_legacy)["blockers"] == ["missing_app_bindings"]


def test_unbound_required_job_blocks_by_default_and_supports_approved_rebind() -> None:
    before = _rsc(checks=[
        {"context": "pytest", "app_id": None},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "extra-unbound", "app_id": None},
    ])
    v = pp.verify_policy(before)
    assert v["status"] == "BLOCKED" and v["blockers"] == ["unbound_required_check"] and v["unbound_required_jobs"] == ["pytest"]

    d_blocked = pp.diff_policy(before)
    assert d_blocked["status"] == "BLOCKED" and d_blocked["blockers"] == ["unbound_required_check"]
    assert d_blocked["patch_payload"] is None

    d_ok = pp.diff_policy(before, allow_rebind_unbound=True)
    assert d_ok["status"] == "DRIFT"
    assert d_ok["rebound_checks"] == [{"context": "pytest", "before_app_id": None, "after_app_id": 15368}]
    assert d_ok["approval_gates"] == ["bind_required_checks_to_actions", "branch_policy_update"]
    assert {"context": "extra-unbound", "app_id": -1} in d_ok["patch_payload"]["checks"]

    after = dict(d_ok["desired_required_status_checks"], url=RSC_URL)
    assert pp.verify_transition(before, after)["blockers"] == ["unapproved_required_rebind"]
    assert pp.verify_transition(before, after, allow_rebind_unbound=True)["status"] == "PASS"


def test_wrong_app_binding_on_required_job_always_blocks() -> None:
    before = _rsc(checks=[
        {"context": "pytest", "app_id": 99999},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
    ])
    after = _rsc()
    assert pp.verify_policy(before)["blockers"] == ["wrong_required_app_binding"]
    d = pp.diff_policy(before, allow_strict_enable=True, allow_rebind_unbound=True)
    assert d["status"] == "BLOCKED" and d["blockers"] == ["wrong_required_app_binding"] and d["patch_payload"] is None
    t = pp.verify_transition(before, after, allow_strict_enable=True, allow_rebind_unbound=True)
    assert t["status"] == "BLOCKED" and "wrong_required_app_binding" in t["blockers"]


def test_case_only_collision_with_required_job_blocks_all_operations() -> None:
    checks = [
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "Pytest", "app_id": 44444},
    ]
    snap = _protection(checks=checks)
    assert "ambiguous_check_name" in pp.verify_policy(snap)["blockers"]
    assert "ambiguous_check_name" in pp.diff_policy(snap)["blockers"]
    runs = _check_runs()
    runs["check_runs"].append(
        {"name": "OCI-Governance", "head_sha": SHA_A, "status": "completed", "conclusion": "success", "app": {"id": 44444}}
    )
    runs["total_count"] = len(runs["check_runs"])
    assert "ambiguous_check_name" in pp.verify_check_runs(runs, head_sha=SHA_A)["blockers"]


@pytest.mark.parametrize(
    ("defect", "expected_blocker"),
    [
        ("dropped_extra", "dropped_extra_checks"),
        ("wiped_extra_binding", "mutated_extra_app_bindings"),
        ("rebound_extra_binding", "mutated_extra_app_bindings"),
        ("auto_bound_unbound_extra", "mutated_extra_app_bindings"),
        ("unexpected_extra_added", "unexpected_extra_checks"),
        ("sibling_weakened", "other_protection_changed"),
        ("sibling_removed", "other_protection_changed"),
        ("shape_mismatch", "snapshot_shape_mismatch"),
        ("rules_changed", "inherited_rules_changed"),
        ("missing_after_rules", "missing_rules_snapshot"),
    ],
)
def test_verify_transition_catches_every_preservation_regression(defect: str, expected_blocker: str) -> None:
    before = _protection(checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
    ])
    after_checks = [
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
    ]
    after: dict[str, object] = _protection(checks=after_checks)
    b_rules: list[dict[str, object]] | None = _rules()
    a_rules: list[dict[str, object]] | None = _rules()

    if defect == "dropped_extra":
        after = _protection(checks=[c for c in after_checks if c["context"] != "codeql"])
    elif defect == "wiped_extra_binding":
        after = _protection(checks=[{**c, "app_id": None} if c["context"] == "codeql" else c for c in after_checks])
    elif defect == "rebound_extra_binding":
        after = _protection(checks=[{**c, "app_id": 15368} if c["context"] == "codeql" else c for c in after_checks])
    elif defect == "auto_bound_unbound_extra":
        after = _protection(checks=[{**c, "app_id": 15368} if c["context"] == "external-status" else c for c in after_checks])
    elif defect == "unexpected_extra_added":
        after = _protection(checks=[*after_checks, {"context": "concurrent-extra", "app_id": 88888}])
    elif defect == "sibling_weakened":
        after["enforce_admins"] = {"enabled": False}
    elif defect == "sibling_removed":
        del after["allow_force_pushes"]
    elif defect == "shape_mismatch":
        after = _rsc(checks=after_checks)
    elif defect == "rules_changed":
        assert a_rules is not None
        a_rules.pop(0)
    elif defect == "missing_after_rules":
        a_rules = None

    res = pp.verify_transition(before, after, before_rules=b_rules, after_rules=a_rules)
    _assert_read_only_envelope(res)
    assert res["status"] == "BLOCKED" and res["verified"] is False
    assert expected_blocker in res["blockers"]
    if defect == "shape_mismatch":
        assert "other_protection_changed" not in res["blockers"]
    if defect == "unexpected_extra_added":
        ok = pp.verify_transition(before, after, before_rules=b_rules, after_rules=a_rules, allow_extra_additions=True)
        assert ok["status"] == "PASS" and ok["verified"] is True


@pytest.mark.parametrize("case", ["required_wrong_app", "required_unbound", "extra_mismatch", "two_rulesets_conflict", "wrong_repo_rule"])
def test_ruleset_conflicts_and_target_mismatches_block(case: str) -> None:
    snap = _protection(checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
    ])
    if case == "required_wrong_app":
        rules = _rules({"type": "required_status_checks", "ruleset_id": 301, "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": "postgres-governance", "integration_id": 99999}],
        }})
        expected = "conflicting_ruleset_bindings"
    elif case == "required_unbound":
        rules = _rules({"type": "required_status_checks", "ruleset_id": 302, "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": "pytest", "integration_id": None}],
        }})
        expected = "conflicting_ruleset_bindings"
    elif case == "extra_mismatch":
        rules = _rules({"type": "required_status_checks", "ruleset_id": 303, "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": "codeql", "integration_id": 88888}],
        }})
        expected = "conflicting_ruleset_bindings"
    elif case == "two_rulesets_conflict":
        rules = _rules({"type": "required_status_checks", "ruleset_id": 304, "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": "org-compliance", "integration_id": 99999}],
        }})
        expected = "conflicting_ruleset_bindings"
    else:
        rules = [{"type": "deletion", "ruleset_id": 305, "ruleset_source_type": "Repository", "ruleset_source": "other/repo"}]
        expected = "wrong_target_url"

    assert expected in pp.verify_policy(snap, rules=rules)["blockers"]
    diff = pp.diff_policy(snap, rules=rules)
    assert diff["status"] == "BLOCKED" and expected in diff["blockers"] and diff["patch_payload"] is None


def test_selective_rollback_reverts_only_added_job_preserving_concurrent_extras() -> None:
    before = _protection(checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
    ])
    current = _protection(checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
        {"context": "external-status", "app_id": None},
        {"context": "concurrent-extra", "app_id": 88888},
    ])
    rules = _rules()
    rb = pp.diff_rollback(before, current, before_rules=rules, current_rules=list(reversed(rules)))
    _assert_read_only_envelope(rb)
    assert rb["status"] == "DRIFT" and rb["change_required"] is True and rb["homologation_status"] == "BLOCKED"
    assert rb["reverted_required_checks"] == [{"context": "postgres-governance", "app_id": 15368}]
    assert rb["missing_required_jobs_after_rollback"] == ["postgres-governance"]
    assert rb["concurrent_extra_checks"] == [{"context": "concurrent-extra", "app_id": 88888}]
    assert rb["approval_gates"] == ["branch_policy_rollback"]
    assert rb["rules_observed"] is True and rb["inherited_rules_changed"] is False
    assert rb["patch_payload"] == {
        "strict": True,
        "checks": [
            {"context": "codeql", "app_id": 57789},
            {"context": "concurrent-extra", "app_id": 88888},
            {"context": "external-status", "app_id": -1},
            {"context": "oci-governance", "app_id": 15368},
            {"context": "pytest", "app_id": 15368},
        ],
    }

    noop = pp.diff_rollback(before, before)
    assert noop["status"] == "PASS" and noop["change_required"] is False and noop["patch_payload"] is None
    assert noop["homologation_status"] == "BLOCKED"


@pytest.mark.parametrize(
    ("defect", "expected_blocker"),
    [
        ("strict_changed", "strict_revert_requires_separate_decision"),
        ("dropped_extra", "dropped_extra_checks"),
        ("preexisting_required_changed", "concurrent_required_change"),
        ("sibling_changed", "other_protection_changed"),
        ("rules_changed", "inherited_rules_changed"),
    ],
)
def test_selective_rollback_blocks_on_unsafe_drift(defect: str, expected_blocker: str) -> None:
    before = _protection(strict=(defect != "strict_changed"), checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
    ])
    current = _protection(strict=True, checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
    ])
    b_rules, c_rules = _rules(), _rules()
    if defect == "dropped_extra":
        current = _protection(checks=[{"context": j, "app_id": 15368} for j in pp.REQUIRED_JOBS])
    elif defect == "preexisting_required_changed":
        current = _protection(checks=[
            {"context": "pytest", "app_id": None},
            {"context": "oci-governance", "app_id": 15368},
            {"context": "postgres-governance", "app_id": 15368},
            {"context": "codeql", "app_id": 57789},
        ])
    elif defect == "sibling_changed":
        current["allow_deletions"] = {"enabled": True}
    elif defect == "rules_changed":
        c_rules.pop()
    rb = pp.diff_rollback(before, current, before_rules=b_rules, current_rules=c_rules)
    _assert_read_only_envelope(rb)
    assert rb["status"] == "BLOCKED" and rb["patch_payload"] is None and rb["homologation_status"] == "BLOCKED"
    assert expected_blocker in rb["blockers"]


def test_check_runs_verifies_three_required_jobs_and_rejects_defects() -> None:
    ok = pp.verify_check_runs(_check_runs(sha=SHA_A), head_sha=SHA_A)
    _assert_read_only_envelope(ok)
    assert ok["status"] == "PASS" and ok["verified"] is True and ok["head_sha"] == SHA_A
    assert [r["context"] for r in ok["verified_runs"]] == list(pp.REQUIRED_JOBS)

    # Missing required job
    missing_payload = _check_runs(runs=_check_runs()["check_runs"][:2])
    assert pp.verify_check_runs(missing_payload, head_sha=SHA_A)["blockers"] == ["missing_required_jobs"]

    # Duplicate required check run (ambiguous)
    dup_runs = [*_check_runs()["check_runs"], {
        "name": "pytest", "head_sha": SHA_A, "status": "completed", "conclusion": "success", "app": {"id": 99999}
    }]
    assert "ambiguous_check_runs" in pp.verify_check_runs(_check_runs(runs=dup_runs), head_sha=SHA_A)["blockers"]

    # Wrong app on postgres-governance
    wrong_app_runs = deepcopy(_check_runs()["check_runs"])
    wrong_app_runs[2]["app"]["id"] = 99999
    assert pp.verify_check_runs(_check_runs(runs=wrong_app_runs), head_sha=SHA_A)["blockers"] == ["wrong_required_app_binding"]

    # Unsuccessful conclusion / in-progress
    pending_runs = deepcopy(_check_runs()["check_runs"])
    pending_runs[2]["status"] = "in_progress"
    pending_runs[2]["conclusion"] = None
    assert pp.verify_check_runs(_check_runs(runs=pending_runs), head_sha=SHA_A)["blockers"] == ["unsuccessful_required_check_runs"]

    # SHA mismatch
    mixed_runs = deepcopy(_check_runs()["check_runs"])
    mixed_runs[1]["head_sha"] = SHA_B
    assert "head_sha_mismatch" in pp.verify_check_runs(_check_runs(runs=mixed_runs))["blockers"]

    # Truncated pagination
    assert "truncated_check_runs" in pp.verify_check_runs(_check_runs(total_count=99), head_sha=SHA_A)["blockers"]

    # Malformed total_count
    assert pp.verify_check_runs(_check_runs(total_count=1), head_sha=SHA_A)["blockers"] == ["invalid_check_runs"]


@pytest.mark.parametrize(
    ("bad_snapshot", "expected"),
    [
        (None, "invalid_snapshot"),
        ({}, "invalid_snapshot"),
        ([], "invalid_snapshot"),
        ({"strict": 1, "checks": []}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": "pytest", "app_id": True}]}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": "pytest", "app_id": 0}]}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": "pytest", "app_id": -1}]}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": "pytest"}]}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": " pytest", "app_id": 15368}]}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": "pytest", "app_id": ANY}]}, "invalid_snapshot"),
        ({"strict": True, "checks": [], "authorization": True}, "invalid_snapshot"),
        ({"required_status_checks": _rsc(), "strict": True}, "invalid_snapshot"),
        ({"strict": True, "checks": [{"context": "pytest", "app_id": 15368}, {"context": "pytest", "app_id": 15368}]}, "duplicate_check_context"),
        ({"strict": True, "checks": [{"context": "pytest", "app_id": 15368}], "contexts": ["pytest", "other"]}, "inconsistent_contexts_and_checks"),
        ({"strict": True, "checks": [], "url": "https://api.github.com/repos/other/repo/branches/main/protection/required_status_checks"}, "wrong_target_url"),
        ({"url": "https://api.github.com/repos/aiconnai/smart-ads/branches/dev/protection", "required_status_checks": _rsc()}, "wrong_target_url"),
    ],
)
def test_malformed_snapshots_fail_closed(bad_snapshot: object, expected: str) -> None:
    rep = pp.verify_policy(bad_snapshot)
    _assert_read_only_envelope(rep)
    assert rep["status"] == "BLOCKED" and rep["blockers"] == [expected]


@pytest.mark.parametrize(
    "raw_json",
    [
        '{"strict": true, "strict": false}',
        '{"strict": true, "v": 1.5}',
        '{"strict": NaN}',
        '{"strict": Infinity}',
        '{"v": 9007199254740992}',
        '{"v": ' + "9" * 5000 + "}",
        "[" * 80 + "]" * 80,
        '{"s": "\\ud800"}',
        b"\xff\xfe",
    ],
)
def test_loads_strict_json_fails_closed(raw_json: str | bytes) -> None:
    with pytest.raises(pp.PolicyError):
        pp.loads_strict_json(raw_json)


def test_invalid_policy_parameters_raise_policy_error() -> None:
    snap = _rsc()
    with pytest.raises(pp.PolicyError):
        pp.verify_policy(snap, repository="not-a-repo")
    with pytest.raises(pp.PolicyError):
        pp.verify_policy(snap, branch="../main")
    with pytest.raises(pp.PolicyError):
        pp.verify_policy(snap, required_jobs=())
    with pytest.raises(pp.PolicyError):
        pp.verify_policy(snap, required_jobs=("pytest", "Pytest"))
    with pytest.raises(pp.PolicyError):
        pp.verify_policy(snap, actions_app_id=True)  # type: ignore[arg-type]
    with pytest.raises(pp.PolicyError):
        pp.verify_policy(snap, actions_app_id=0)
    with pytest.raises(pp.PolicyError):
        pp.diff_policy(snap, allow_strict_enable=1)  # type: ignore[arg-type]
    with pytest.raises(pp.PolicyError):
        pp.verify_check_runs(_check_runs(), head_sha="not-a-sha")


def test_file_loader_rejects_symlinks_missing_and_oversized_files(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text('{"strict": true, "checks": []}\n', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(pp.PolicyError):
        pp.load_json_file(link)
    with pytest.raises(pp.PolicyError):
        pp.load_json_file(tmp_path / "absent.json")
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (pp.MAX_JSON_BYTES + 1))
    with pytest.raises(pp.PolicyError):
        pp.load_json_file(big)


def test_cli_subcommands_exit_codes_markdown_and_isolated_execution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    before_path = tmp_path / "before.json"
    after_path = tmp_path / "after.json"
    rules_path = tmp_path / "rules.json"
    runs_path = tmp_path / "runs.json"

    before = _protection(checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
    ])
    after = _protection(checks=[
        {"context": "pytest", "app_id": 15368},
        {"context": "oci-governance", "app_id": 15368},
        {"context": "postgres-governance", "app_id": 15368},
        {"context": "codeql", "app_id": 57789},
    ])
    before_path.write_text(json.dumps(before), encoding="utf-8")
    after_path.write_text(json.dumps(after), encoding="utf-8")
    rules_path.write_text(json.dumps(_rules()), encoding="utf-8")
    runs_path.write_text(json.dumps(_check_runs(sha=SHA_A)), encoding="utf-8")

    # diff -> EXIT_DRIFT (3)
    assert pp.main(["diff", "--current", str(before_path), "--rules", str(rules_path)]) == pp.EXIT_DRIFT
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["status"] == "DRIFT" and diff_out["patch_payload"]["strict"] is True

    # verify compliant -> EXIT_PASS (0) and markdown does not leak tmp_path
    assert pp.main(["verify", "--snapshot", str(after_path), "--rules", str(rules_path), "--format", "markdown"]) == pp.EXIT_PASS
    md = capsys.readouterr().out
    assert "NOT_GRANTED" in md and "`PASS`" in md and str(tmp_path) not in md

    # verify-transition -> EXIT_PASS (0)
    assert pp.main([
        "verify-transition", "--before", str(before_path), "--after", str(after_path),
        "--before-rules", str(rules_path), "--after-rules", str(rules_path),
    ]) == pp.EXIT_PASS
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # rollback -> EXIT_DRIFT (3)
    assert pp.main(["rollback", "--before", str(before_path), "--current", str(after_path)]) == pp.EXIT_DRIFT
    assert json.loads(capsys.readouterr().out)["homologation_status"] == "BLOCKED"

    # check-runs -> EXIT_PASS (0)
    assert pp.main(["check-runs", "--input", str(runs_path), "--head-sha", SHA_A]) == pp.EXIT_PASS
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # missing file -> EXIT_BLOCKED (1) with clean JSON and zero path leakage
    missing_path = tmp_path / "does-not-exist.json"
    assert pp.main(["verify", "--snapshot", str(missing_path)]) == pp.EXIT_BLOCKED
    err_out = capsys.readouterr().out
    assert str(tmp_path) not in err_out
    assert json.loads(err_out)["blockers"] == ["invalid_input_file"]

    # invalid CLI parameter -> argparse exit 2
    with pytest.raises(SystemExit) as exc_info:
        pp.main(["check-runs", "--input", str(runs_path), "--head-sha", "bad"])
    assert exc_info.value.code == 2

    # isolated stdlib-only invocation (`python -I`) works without PYTHONPATH
    proc = subprocess.run(
        [sys.executable, "-I", str(MODULE_PATH), "verify", "--snapshot", str(after_path), "--rules", str(rules_path)],
        cwd=str(tmp_path), capture_output=True, text=True, check=False,
    )
    assert proc.returncode == pp.EXIT_PASS, proc.stderr
    assert json.loads(proc.stdout)["status"] == "PASS"


def test_snapshot_and_runs_require_target_identity():
    assert pp.verify_policy(dict(_protection(), enabled=False))["blockers"]
    assert pp.verify_policy(_protection(include_urls=False))["blockers"]
    runs = _check_runs()
    del runs["total_count"]
    assert pp.verify_check_runs(runs, head_sha=SHA_A)["blockers"]
    runs = _check_runs()
    runs["check_runs"][0]["url"] = "https://api.github.com/repos/other/repo/check-runs/1"
    assert pp.verify_check_runs(runs, head_sha=SHA_A)["blockers"]
