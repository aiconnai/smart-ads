from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, TextIO


def _load_codex_sys(anchor_file: Path) -> ModuleType:
    """Load sibling _codex_sys.py via O_NOFOLLOW without mutating sys.path."""
    parent = anchor_file.resolve().parent
    target = parent / "_codex_sys.py"
    name = f"{__package__}._codex_sys" if __package__ else "_codex_sys"
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(target):
        return existing
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    file_fd: int | None = None
    try:
        file_fd = os.open("_codex_sys.py", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ImportError("_codex_sys.py must be a regular file")
        spec = importlib.util.spec_from_file_location(name, target)
        if spec is None or spec.loader is None:
            raise ImportError("Unable to load _codex_sys module spec")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


_codex_sys = _load_codex_sys(Path(__file__))
_private_output = _codex_sys.load_sibling_module(
    Path(__file__),
    ("private_output.py",),
    f"{__package__}.private_output" if __package__ else "_private_output",
)

EXPECTED_KEYS = {
    "verdict",
    "summary_code",
    "review_scope_complete",
    "reviewed_diff_sha256",
    "reviewed_paths",
    "findings",
}
SEVERITIES = {"BLOCKER", "HIGH", "MED", "LOW"}
SUMMARY_CODES = {"NO_BLOCKING_FINDINGS", "BLOCKING_FINDINGS_PRESENT", "REVIEW_INCOMPLETE"}
SHA256 = re.compile(r"^[0-9a-f]{64}$")
FINDING_CODES = {
    "CORRECTNESS",
    "SECURITY",
    "PRIVACY",
    "AUTHORIZATION",
    "COVERAGE",
    "TEST_GAP",
    "OPERABILITY",
    "COMPATIBILITY",
    "MAINTAINABILITY",
    "OTHER",
}
REMEDIATION_ACTIONS = {
    "NULL_OR_EDGE_CASE": "Handle_the_identified_null_or_boundary_case_and_add_a_regression_test",
    "ERROR_PROPAGATION": "Preserve_the_failure_signal_and_test_the_caller_visible_error_path",
    "STATE_TRANSITION": "Enforce_the_allowed_state_transition_and_test_invalid_transitions",
    "INPUT_VALIDATION": "Reject_the_invalid_input_before_side_effects_and_add_a_negative_test",
    "PATH_TRAVERSAL": "Constrain_resolution_to_the_trusted_root_and_test_absolute_and_parent_paths",
    "SECRET" + "_EXPOSURE": "Stop_secret_material_before_the_sink_and_prove_no_value_is_persisted",
    "PII_EXPOSURE": "Stop_customer_data_before_the_sink_and_prove_no_value_is_persisted",
    "AUTHORIZ" + "ATION_BYPASS": "Move_the_authorization_check_before_the_effect_and_test_denial",
    "ACCOUNT_SCOPE": "Bind_the_operation_to_the_exact_authorized_account_and_test_mismatch",
    "WRITE_SET_VIOLATION": "Reject_paths_outside_the_declared_write_set_before_mutation",
    "RANGE_OR_REF_BINDING": "Rebind_to_authoritative_immutable_refs_and_test_drift",
    "DIGEST_OR_ATTESTATION": "Recompute_and_verify_the_trusted_digest_before_consumption",
    "INCOMPLETE_COVERAGE": "Reconcile_every_required_path_and_hunk_before_acceptance",
    "MISSING_NEGATIVE_TEST": "Add_a_deterministic_denial_or_failure_path_regression_test",
    "ROLLBACK_GAP": "Add_and_verify_the_bounded_rollback_path_before_activation",
    "RETRY_OR_TIMEOUT": "Bound_retry_and_timeout_behavior_and_test_exhaustion",
    "SCHEMA_MISMATCH": "Align_producer_consumer_and_schema_then_add_contract_coverage",
    "DEAD_OR_DUPLICATE_PATH": "Remove_or_unify_the_unreachable_or_duplicate_implementation",
    "OPERABILITY_HANDOFF": "Add_a_deterministic_actionable_failure_handoff_and_test_it",
    "HUMAN_TRIAGE_REQUIRED": "Escalate_with_the_recorded_location_and_rerun_after_resolution",
}
ALLOWED_REASONS = {
    "CORRECTNESS": {"NULL_OR_EDGE_CASE", "ERROR_PROPAGATION", "STATE_TRANSITION", "INPUT_VALIDATION"},
    "SECURITY": {
        "PATH_TRAVERSAL",
        "SECRET_EXPOSURE",
        "PII_EXPOSURE",
        "AUTHORIZATION_BYPASS",
        "ACCOUNT_SCOPE",
        "WRITE_SET_VIOLATION",
        "RANGE_OR_REF_BINDING",
        "DIGEST_OR_ATTESTATION",
    },
    "PRIVACY": {"SECRET_EXPOSURE", "PII_EXPOSURE", "ACCOUNT_SCOPE"},
    "AUTHOR" + "IZATION": {"AUTHORIZATION_BYPASS", "ACCOUNT_SCOPE", "WRITE_SET_VIOLATION"},
    "COVERAGE": {"INCOMPLETE_COVERAGE"},
    "TEST_GAP": {"MISSING_NEGATIVE_TEST"},
    "OPERABILITY": {"ERROR_PROPAGATION", "ROLLBACK_GAP", "RETRY_OR_TIMEOUT", "OPERABILITY_HANDOFF"},
    "COMPATIBILITY": {"SCHEMA_MISMATCH"},
    "MAINTAINABILITY": {"DEAD_OR_DUPLICATE_PATH"},
    "OTHER": {"HUMAN_TRIAGE_REQUIRED"},
}
FINDING_ID = re.compile(r"^CR-[0-9]{3}$")
SAFE_TEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,:;_()+\-=]*$")
SAFE_TEXT_LIMITS = {"title": 240, "evidence": 500, "required_fix": 500}
FINDING_KEYS = {
    "id",
    "severity",
    "code",
    "reason_code",
    "path_index",
    "line",
    "title",
    "evidence",
    "required_fix",
}


def _parse_line_ranges(raw_ranges: object) -> list[tuple[int, int]]:
    """Validate strictly ascending disjoint 1-based inclusive line ranges."""
    if not isinstance(raw_ranges, list):
        raise ValueError("invalid manifest line range")
    ranges: list[tuple[int, int]] = []
    for pair in raw_ranges:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or any(not isinstance(value, int) or isinstance(value, bool) for value in pair)
            or pair[0] < 1
            or pair[1] < pair[0]
            or (ranges and pair[0] <= ranges[-1][1])
        ):
            raise ValueError("invalid manifest line range")
        ranges.append((pair[0], pair[1]))
    return ranges


def _manifest_map(items: object) -> dict[str, tuple[str, list[tuple[int, int]]]]:
    """Parse manifest paths list into path -> (diff_sha256, line_ranges)."""
    if not isinstance(items, list):
        raise TypeError("invalid manifest list")
    result: dict[str, tuple[str, list[tuple[int, int]]]] = {}
    for item in items:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "diff_sha256", "line_ranges"}
            or not isinstance(item["path"], str)
            or not item["path"]
            or not isinstance(item["diff_sha256"], str)
            or SHA256.fullmatch(item["diff_sha256"]) is None
            or item["path"] in result
        ):
            raise ValueError("invalid manifest path")
        result[item["path"]] = (item["diff_sha256"], _parse_line_ranges(item["line_ranges"]))
    return result


def _load_object(path: Path, label: str) -> dict[str, Any]:
    """Load a JSON object from path without following symlinks."""
    try:
        file_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(f"invalid {label} JSON") from exc
    try:
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ValueError(f"invalid {label} JSON")
        with os.fdopen(file_fd, "r", encoding="utf-8", closefd=False) as handle:
            value = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid {label} JSON") from exc
    finally:
        os.close(file_fd)
    if not isinstance(value, dict):
        raise TypeError(f"invalid {label} object")
    return value


def _path_map(items: object, label: str) -> dict[str, str]:
    """Parse reviewed_paths list into unique path -> diff_sha256 mapping."""
    if not isinstance(items, list):
        raise TypeError(f"invalid {label} list")
    result: dict[str, str] = {}
    for item in items:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "diff_sha256"}
            or not isinstance(item["path"], str)
            or not item["path"]
            or not isinstance(item["diff_sha256"], str)
            or SHA256.fullmatch(item["diff_sha256"]) is None
            or item["path"] in result
        ):
            raise ValueError(f"invalid {label} path")
        result[item["path"]] = item["diff_sha256"]
    return result


def _validate_scope(
    data: dict[str, Any],
    expected_paths: dict[str, str],
    reviewed_paths: dict[str, str],
    manifest_digest: str,
    mode: str,
    diff_digest: str,
) -> None:
    """Verify reviewed_diff_sha256 and path coverage match verdict completeness."""
    if (
        not isinstance(data["review_scope_complete"], bool)
        or data["reviewed_diff_sha256"] != manifest_digest
        or (mode == "post" and diff_digest != manifest_digest)
    ):
        raise ValueError("review scope is incomplete")
    if data["summary_code"] == "REVIEW_INCOMPLETE":
        if data["review_scope_complete"] is not False or not set(reviewed_paths) <= set(expected_paths):
            raise ValueError("invalid incomplete review scope")
        if any(reviewed_paths[path] != expected_paths[path] for path in reviewed_paths):
            raise ValueError("invalid incomplete review digest")
        return
    if data["review_scope_complete"] is not True or reviewed_paths != expected_paths:
        raise ValueError("review scope is incomplete")


def _validate_finding_location(
    finding: dict[str, Any],
    manifest_entries: list[tuple[str, list[tuple[int, int]]]],
) -> None:
    """Validate finding path_index and changed line bounds against manifest entries."""
    path_index = finding["path_index"]
    line = finding["line"]
    if (
        not isinstance(path_index, int)
        or isinstance(path_index, bool)
        or not -1 <= path_index < len(manifest_entries)
        or not isinstance(line, int)
        or isinstance(line, bool)
        or line < 0
    ):
        raise ValueError("invalid finding")
    if path_index == -1 and line != 0:
        raise ValueError("invalid finding")
    if path_index >= 0 and line != 0:
        ranges = manifest_entries[path_index][1]
        if not any(start <= line <= end for start, end in ranges):
            raise ValueError("invalid finding")


def _validate_finding(
    finding: object,
    manifest_entries: list[tuple[str, list[tuple[int, int]]]],
) -> None:
    """Validate a single finding object against closed codes, ranges, and SAFE_TEXT."""
    if (
        not isinstance(finding, dict)
        or set(finding) != FINDING_KEYS
        or not isinstance(finding["id"], str)
        or FINDING_ID.fullmatch(finding["id"]) is None
        or finding["severity"] not in SEVERITIES
        or finding["code"] not in FINDING_CODES
        or finding["reason_code"] not in REMEDIATION_ACTIONS
        or finding["reason_code"] not in ALLOWED_REASONS[finding["code"]]
    ):
        raise ValueError("invalid finding")
    _validate_finding_location(finding, manifest_entries)
    for field in ("title", "evidence", "required_fix"):
        value = finding[field]
        if (
            not isinstance(value, str)
            or len(value) > SAFE_TEXT_LIMITS[field]
            or SAFE_TEXT.fullmatch(value) is None
        ):
            raise ValueError("invalid finding")


def validate_verdict(
    data: dict[str, Any],
    manifest: dict[str, Any],
    mode: str,
    diff_digest: str,
) -> None:
    """Validate structured reviewer verdict JSON against manifest and closed invariants."""
    if mode not in {"pre", "post"}:
        raise ValueError("invalid review mode")
    if set(data) != EXPECTED_KEYS:
        raise ValueError("invalid structured verdict keys")
    if data["verdict"] not in {"PASS", "FAIL"}:
        raise ValueError("invalid verdict")
    if data["summary_code"] not in SUMMARY_CODES:
        raise ValueError("invalid summary code")
    if (data["verdict"] == "PASS") != (data["summary_code"] == "NO_BLOCKING_FINDINGS"):
        raise ValueError("verdict and summary code disagree")
    if set(manifest) != {"diff_sha256", "paths"}:
        raise ValueError("invalid manifest keys")
    if not isinstance(manifest["diff_sha256"], str) or SHA256.fullmatch(manifest["diff_sha256"]) is None:
        raise ValueError("invalid manifest digest")
    manifest_paths = _manifest_map(manifest["paths"])
    expected_paths = {path: value[0] for path, value in manifest_paths.items()}
    reviewed_paths = _path_map(data["reviewed_paths"], "reviewed")
    _validate_scope(data, expected_paths, reviewed_paths, manifest["diff_sha256"], mode, diff_digest)
    if not isinstance(data["findings"], list):
        raise TypeError("invalid findings list")
    manifest_entries = list(manifest_paths.values())
    for finding in data["findings"]:
        _validate_finding(finding, manifest_entries)
    if len({item["id"] for item in data["findings"]}) != len(data["findings"]):
        raise ValueError("duplicate finding identifier")
    has_blocking = any(item["severity"] in {"BLOCKER", "HIGH"} for item in data["findings"])
    if data["verdict"] == "PASS" and has_blocking:
        raise ValueError("PASS contains a blocking finding")
    if data["summary_code"] == "BLOCKING_FINDINGS_PRESENT" and not has_blocking:
        raise ValueError("blocking verdict has no blocking finding")


def _render_receipt_header(
    data: dict[str, Any],
    reviewed_count: int,
    *,
    mode: str,
    task_id: str,
    cli_version: str,
    model: str,
    base_sha: str,
    head_sha: str,
    base_tree: str,
    head_tree: str,
    diff_digest: str,
    gate_source: str,
    policy_digest: str,
    delivered_input_digest: str,
) -> list[str]:
    """Render metadata and verdict header lines for a sanitized Codex receipt."""
    delivery_line = (
        "- Controller-delivered complete diff: yes"
        if mode == "post"
        else "- Controller-delivered complete advisory payload: yes"
    )
    return [
        f"# Codex {mode} gate for {task_id}",
        "",
        f"- CLI: {cli_version}",
        f"- Model: {model}",
        f"- Base SHA: `{base_sha or 'working-tree'}`",
        f"- Head SHA: `{head_sha}`",
        f"- Base tree: `{base_tree or 'working-tree'}`",
        f"- Head tree: `{head_tree}`",
        f"- Diff SHA-256: `{diff_digest}`",
        f"- Gate source: `{gate_source}`",
        f"- Trusted policy SHA-256: `{policy_digest}`",
        f"- Delivered review input SHA-256: `{delivered_input_digest}`",
        delivery_line,
        f"- Reconciled paths: {reviewed_count}",
        "- Isolation: neutral non-repository cwd, no model tools, ignored user config/rules, minimal process environment",
        "- Raw transcript: discarded",
        "",
        "## Verdict and findings",
        "",
        f"{data['verdict']} {data['summary_code']}",
        "",
    ]


def _render_receipt_text(
    data: dict[str, Any],
    expected_paths: dict[str, str],
    reviewed_paths: dict[str, str],
    **metadata: str,
) -> str:
    """Render sanitized Markdown receipt lines without free-form candidate or finding text."""
    lines = _render_receipt_header(data, len(reviewed_paths), **metadata)
    lines.extend(["## Manifest path map", ""])
    lines.extend(
        f"path_index={index} path={json.dumps(path, ensure_ascii=True)} "
        f"diff_sha256={digest} reviewed={'yes' if path in reviewed_paths else 'no'}"
        for index, (path, digest) in enumerate(expected_paths.items())
    )
    lines.extend(["", "## Reviewed path subset", ""])
    lines.extend(
        f"path_index={index} path={json.dumps(path, ensure_ascii=True)} diff_sha256={digest}"
        for index, (path, digest) in enumerate(expected_paths.items())
        if path in reviewed_paths
    )
    lines.extend(["", "## Sanitized actionable findings", ""])
    lines.extend(
        f"[{item['severity']}] {item['id']} {item['code']} reason={item['reason_code']} "
        f"path_index={item['path_index']} line={item['line']} "
        f"action={REMEDIATION_ACTIONS[item['reason_code']]}"
        for item in data["findings"]
    )
    return "\n".join(lines) + "\n"


def write_receipt(
    source: Path,
    destination: Path,
    mode: str,
    task_id: str,
    cli_version: str,
    model: str,
    base_sha: str,
    head_sha: str,
    base_tree: str,
    head_tree: str,
    diff_digest: str,
    manifest_path: Path,
    gate_source: str,
    policy_digest: str,
    delivered_input_digest: str,
) -> None:
    """Validate structured reviewer output and write a 0600 private Markdown receipt."""
    if mode not in {"pre", "post"}:
        raise ValueError("invalid review mode")
    data = _load_object(source, "verdict")
    manifest = _load_object(manifest_path, "manifest")
    validate_verdict(data, manifest, mode, diff_digest)
    reviewed_paths = _path_map(data["reviewed_paths"], "reviewed")
    manifest_paths = _manifest_map(manifest["paths"])
    expected_paths = {path: value[0] for path, value in manifest_paths.items()}
    rendered = _render_receipt_text(
        data, expected_paths, reviewed_paths,
        mode=mode, task_id=task_id, cli_version=cli_version, model=model,
        base_sha=base_sha, head_sha=head_sha, base_tree=base_tree, head_tree=head_tree,
        diff_digest=diff_digest, gate_source=gate_source, policy_digest=policy_digest,
        delivered_input_digest=delivered_input_digest,
    )

    def _render(handle: TextIO) -> None:
        handle.write(rendered)

    _private_output.write_private_text(destination, _render, private_parent=True)


def main() -> int:
    """CLI entrypoint for validating Codex verdicts and writing private receipts."""
    if len(sys.argv) != 16:
        print("invalid receipt writer arguments", file=sys.stderr)
        return 2
    try:
        write_receipt(
            Path(sys.argv[1]),
            Path(sys.argv[2]),
            sys.argv[3],
            sys.argv[4],
            sys.argv[5],
            sys.argv[6],
            sys.argv[7],
            sys.argv[8],
            sys.argv[9],
            sys.argv[10],
            sys.argv[11],
            Path(sys.argv[12]),
            sys.argv[13],
            sys.argv[14],
            sys.argv[15],
        )
    except (TypeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
