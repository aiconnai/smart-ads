from __future__ import annotations

import hashlib
import importlib
import json
import os
import shlex
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from tests.security._codex_fixtures import (
    GOVERNANCE_DIR,
    commit_all,
    copy_gate_controls,
    copy_policy_files,
    gate_env,
    initialize_remote,
    initialize_repo,
    install_fake_codex,
    pin_test_gate_origin,
    publish_branch,
    resolve_test_git,
    resolve_test_python312_plus,
    run_git,
    run_isolated_script,
)

RECEIPT_WRITER = GOVERNANCE_DIR / "write_codex_receipt.py"


def _run_receipt_cli(
    tmp_path: Path,
    verdict: object,
    manifest: object,
    name: str,
    *,
    mode: str = "post",
) -> subprocess.CompletedProcess[str]:
    verdict_path = tmp_path / f"{name}-verdict.json"
    manifest_path = tmp_path / f"{name}-manifest.json"
    output_path = tmp_path / f"{name}.md"
    verdict_path.write_text(
        verdict if isinstance(verdict, str) else json.dumps(verdict), encoding="utf-8"
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    digest = manifest.get("diff_sha256", "0" * 64) if isinstance(manifest, dict) else "0" * 64
    return run_isolated_script(
        RECEIPT_WRITER,
        str(verdict_path),
        str(output_path),
        mode,
        "gate-test",
        "codex-cli test",
        "gpt-test",
        "1" * 40,
        "2" * 40,
        "3" * 40,
        "4" * 40,
        digest,
        str(manifest_path),
        "protected-base:test",
        "c" * 64,
        "d" * 64,
    )


def _sample_manifest_and_verdict() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    digest = "a" * 64
    path_entry = {"path": ":(exclude)*", "diff_sha256": "b" * 64}
    manifest = {"diff_sha256": digest, "paths": [{**path_entry, "line_ranges": [[10, 12]]}]}
    finding = {
        "id": "CR-001",
        "severity": "LOW",
        "code": "TEST_GAP",
        "reason_code": "MISSING_NEGATIVE_TEST",
        "path_index": -1,
        "line": 0,
        "title": "Missing negative case",
        "evidence": "The boundary lacks one denial assertion",
        "required_fix": "Add the bounded denial test",
    }
    verdict = {
        "verdict": "PASS",
        "summary_code": "NO_BLOCKING_FINDINGS",
        "review_scope_complete": True,
        "reviewed_diff_sha256": digest,
        "reviewed_paths": [path_entry],
        "findings": [finding],
    }
    return manifest, verdict, finding


def test_receipt_writer_accepts_valid_pass_and_fail_with_0600_mode(tmp_path: Path) -> None:
    manifest, valid, finding = _sample_manifest_and_verdict()
    prev_umask = os.umask(0)
    try:
        accepted = _run_receipt_cli(tmp_path, valid, manifest, "accepted")
    finally:
        os.umask(prev_umask)
    assert accepted.returncode == 0, accepted.stderr
    receipt_file = tmp_path / "accepted.md"
    assert stat.S_IMODE(receipt_file.lstat().st_mode) == 0o600
    receipt = receipt_file.read_text(encoding="utf-8")
    assert "PASS NO_BLOCKING_FINDINGS" in receipt
    assert 'path_index=0 path=":(exclude)*" diff_sha256=' in receipt
    assert "reviewed=yes" in receipt
    assert "CR-001 TEST_GAP reason=MISSING_NEGATIVE_TEST" in receipt
    assert "Missing negative case" not in receipt

    changed_line = {**valid, "findings": [{**finding, "path_index": 0, "line": 11}]}
    assert _run_receipt_cli(tmp_path, changed_line, manifest, "good-line").returncode == 0

    failing = {
        **valid,
        "verdict": "FAIL",
        "summary_code": "BLOCKING_FINDINGS_PRESENT",
        "findings": [{**finding, "severity": "HIGH", "code": "SECURITY", "reason_code": "SECRET_EXPOSURE"}],
    }
    fail_res = _run_receipt_cli(tmp_path, failing, manifest, "failing")
    assert fail_res.returncode == 0, fail_res.stderr
    assert "FAIL BLOCKING_FINDINGS_PRESENT" in (tmp_path / "failing.md").read_text(encoding="utf-8")


def test_receipt_writer_rejects_invalid_verdicts_and_unsafe_fields(tmp_path: Path) -> None:
    manifest, valid, finding = _sample_manifest_and_verdict()
    bad_cases = (
        "{",
        {**valid, "reviewed_paths": []},
        {**valid, "reviewed_paths": [valid["reviewed_paths"][0], valid["reviewed_paths"][0]]},
        {**valid, "reviewed_diff_sha256": "c" * 64},
        {**valid, "findings": [{**finding, "severity": "HIGH", "code": "SECURITY"}]},
        {**valid, "findings": [{**finding, "evidence": "bad email person@example.test"}]},
        {**valid, "findings": [{**finding, "path_index": 0, "line": 9999}]},
        {**valid, "findings": [{**finding, "path_index": -1, "line": 10}]},
        {**valid, "findings": [{**finding, "code": "UNKNOWN_CODE"}]},
    )
    for idx, case in enumerate(bad_cases):
        res = _run_receipt_cli(tmp_path, case, manifest, f"bad-{idx}")
        assert res.returncode == 1, f"bad case {idx} passed unexpectedly"


def test_receipt_writer_rejects_symlink_destination(tmp_path: Path) -> None:
    manifest, valid, _ = _sample_manifest_and_verdict()
    verdict_path = tmp_path / "verdict.json"
    manifest_path = tmp_path / "manifest.json"
    verdict_path.write_text(json.dumps(valid), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    outside = tmp_path / "outside.txt"
    outside.write_text("untouched\n", encoding="utf-8")
    link_dest = tmp_path / "symlink-receipt.md"
    link_dest.symlink_to(outside)

    writer_mod = importlib.import_module("tooling.governance.write_codex_receipt")
    with pytest.raises(ValueError):
        writer_mod.write_receipt(
            verdict_path,
            link_dest,
            "post",
            "task-4",
            "codex-cli test",
            "gpt-test",
            "1" * 40,
            "2" * 40,
            "3" * 40,
            "4" * 40,
            manifest["diff_sha256"],
            manifest_path,
            "protected-base:test",
            "c" * 64,
            "d" * 64,
        )
    assert outside.read_text(encoding="utf-8") == "untouched\n"


def _setup_end_to_end_repo(
    tmp_path: Path,
    codex_body: str,
    *,
    cli_version: str = "codex-cli e2e-test",
) -> tuple[Path, Path, Path, str, str]:
    repo = initialize_repo(tmp_path / "e2e-repo")
    remote = initialize_remote(repo)
    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)

    fake_home = tmp_path / "fake-home"
    fake_codex = install_fake_codex(fake_home, codex_body)
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: {cli_version}\n"
        f"binary_sha256: {hashlib.sha256(fake_codex.read_bytes()).hexdigest()}\n"
        "model: gpt-test\n",
        encoding="utf-8",
    )
    base_sha = commit_all(repo, "protected base")
    publish_branch(repo, base_sha, "main")

    (repo / "candidate.txt").write_text("safe candidate line\n", encoding="utf-8")
    head_sha = commit_all(repo, "candidate")
    publish_branch(repo, head_sha, "topic")
    run_git(repo, "checkout", "--detach", "-q", base_sha)
    return repo, remote, fake_home, base_sha, head_sha


def _verdict_writer_codex_script(verdict_json_expr: str, cli_version: str = "codex-cli e2e-test") -> str:
    py_bin = resolve_test_python312_plus()
    py_code = (
        "import json, re, sys; "
        "raw = sys.stdin.read(); "
        "m = re.search(r'--- BEGIN DETERMINISTIC MANIFEST ---\\n(.*?)\\n--- END DETERMINISTIC MANIFEST ---', raw, re.S); "
        "manifest = json.loads(m.group(1)); "
        f"{verdict_json_expr}; "
        "open(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(payload))"
    )
    return (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then\n'
        f"  echo '{cli_version}'\n"
        "  exit 0\n"
        "fi\n"
        "last_message=''\n"
        'while [ "$#" -gt 0 ]; do\n'
        '  if [ "$1" = "--output-last-message" ]; then shift; last_message="$1"; fi\n'
        "  shift\n"
        "done\n"
        f'"{py_bin}" -c {shlex.quote(py_code)} "$last_message" || exit $?\n'
        "echo 'RAW_TRANSCRIPT_SECRET_SENTINEL'\n"
    )


def test_end_to_end_pre_and_post_pass(tmp_path: Path) -> None:
    pass_body = _verdict_writer_codex_script(
        'payload = {"verdict": "PASS", "summary_code": "NO_BLOCKING_FINDINGS", '
        '"review_scope_complete": True, "reviewed_diff_sha256": manifest["diff_sha256"], '
        '"reviewed_paths": [{"path": p["path"], "diff_sha256": p["diff_sha256"]} for p in manifest["paths"]], '
        '"findings": []}'
    )
    repo, _remote, fake_home, base_sha, head_sha = _setup_end_to_end_repo(tmp_path, pass_body)
    gate = repo / "tooling/governance/codex-gate.sh"
    review_dir = tmp_path / "reviews"
    env = gate_env(fake_home, review_dir)

    run_git(repo, "checkout", "-q", head_sha)
    (repo / "worktree.txt").write_text("advisory change\n", encoding="utf-8")
    pre_res = subprocess.run(
        ["/bin/bash", str(gate), "pre", "task-pre"],
        cwd=repo,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert pre_res.returncode == 0, pre_res.stderr
    assert "RAW_TRANSCRIPT_SECRET_SENTINEL" not in pre_res.stdout + pre_res.stderr

    (repo / "worktree.txt").unlink()
    run_git(repo, "checkout", "--detach", "-q", base_sha)
    post_pass = subprocess.run(
        ["/bin/bash", str(gate), "post", "task-pass", f"--range={base_sha}..{head_sha}"],
        cwd=repo,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert post_pass.returncode == 0, post_pass.stderr
    receipts = sorted(review_dir.glob("*-post-*.md"))
    assert len(receipts) == 1
    assert stat.S_IMODE(receipts[0].lstat().st_mode) == 0o600
    assert "PASS NO_BLOCKING_FINDINGS" in receipts[0].read_text(encoding="utf-8")
    assert "RAW_TRANSCRIPT_SECRET_SENTINEL" not in receipts[0].read_text(encoding="utf-8")


def test_end_to_end_post_fail_returns_exit_1(tmp_path: Path) -> None:
    fail_body = _verdict_writer_codex_script(
        'payload = {"verdict": "FAIL", "summary_code": "BLOCKING_FINDINGS_PRESENT", '
        '"review_scope_complete": True, "reviewed_diff_sha256": manifest["diff_sha256"], '
        '"reviewed_paths": [{"path": p["path"], "diff_sha256": p["diff_sha256"]} for p in manifest["paths"]], '
        '"findings": [{"id": "CR-001", "severity": "HIGH", "code": "CORRECTNESS", '
        '"reason_code": "NULL_OR_EDGE_CASE", "path_index": 0, "line": 1, '
        '"title": "Edge case", "evidence": "Missing guard", "required_fix": "Add guard"}]}'
    )
    repo, _, fake_home, base_sha, head_sha = _setup_end_to_end_repo(tmp_path, fail_body)
    review_dir = tmp_path / "reviews"
    post_fail = subprocess.run(
        [
            "/bin/bash",
            str(repo / "tooling/governance/codex-gate.sh"),
            "post",
            "task-fail",
            f"--range={base_sha}..{head_sha}",
        ],
        cwd=repo,
        env=gate_env(fake_home, review_dir),
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert post_fail.returncode == 1, post_fail.stderr
    receipts = list(review_dir.glob("*-post-*.md"))
    assert len(receipts) == 1
    assert stat.S_IMODE(receipts[0].lstat().st_mode) == 0o600
    receipt = receipts[0].read_text(encoding="utf-8")
    assert "FAIL BLOCKING_FINDINGS_PRESENT" in receipt
    assert "CR-001 CORRECTNESS reason=NULL_OR_EDGE_CASE" in receipt


def test_gate_stops_before_codex_on_prohibited_payload(tmp_path: Path) -> None:
    sentinel = tmp_path / "payload-codex-ran"
    payload_body = (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli scan-test"; exit 0; fi\n'
        f"touch '{sentinel}'\nexit 99\n"
    )
    repo, _remote, fake_home, base_sha, _ = _setup_end_to_end_repo(
        tmp_path, payload_body, cli_version="codex-cli scan-test"
    )
    key_marker = "-----BEGIN " + "PRIVATE KEY-----"
    run_git(repo, "checkout", "-q", "-b", "secret-topic", base_sha)
    (repo / "secret.txt").write_text(key_marker + "\n", encoding="utf-8")
    bad_head = commit_all(repo, "bad payload")
    publish_branch(repo, bad_head, "secret-topic")
    run_git(repo, "checkout", "--detach", "-q", base_sha)

    res = subprocess.run(
        [
            "/bin/bash",
            str(repo / "tooling/governance/codex-gate.sh"),
            "post",
            "scan-payload",
            f"--range={base_sha}..{bad_head}",
        ],
        cwd=repo,
        env=gate_env(fake_home, tmp_path / "reviews"),
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 2
    assert "failed prohibited-data screening" in res.stderr
    assert key_marker not in res.stderr
    assert not sentinel.exists()


def test_gate_stops_before_codex_on_prohibited_policy(tmp_path: Path) -> None:
    sentinel = tmp_path / "policy-codex-ran"
    repo = initialize_repo(tmp_path / "repo")
    remote = initialize_remote(repo)
    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)
    (repo / "GLOSSARY.md").write_text("pass" + 'word: "hunter2"\n', encoding="utf-8")
    fake_home = tmp_path / "fake-home"
    fake_codex = install_fake_codex(
        fake_home,
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli pol-test"; exit 0; fi\n'
        f"touch '{sentinel}'\nexit 99\n",
    )
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: codex-cli pol-test\n"
        f"binary_sha256: {hashlib.sha256(fake_codex.read_bytes()).hexdigest()}\n"
        "model: gpt-test\n",
        encoding="utf-8",
    )
    base_sha = commit_all(repo, "bad policy base")
    publish_branch(repo, base_sha, "main")
    (repo / "ok.txt").write_text("safe\n", encoding="utf-8")
    head_sha = commit_all(repo, "safe candidate")
    publish_branch(repo, head_sha, "topic")
    run_git(repo, "checkout", "--detach", "-q", base_sha)

    res = subprocess.run(
        [
            "/bin/bash",
            str(repo / "tooling/governance/codex-gate.sh"),
            "post",
            "scan-policy",
            f"--range={base_sha}..{head_sha}",
        ],
        cwd=repo,
        env=gate_env(fake_home, tmp_path / "reviews"),
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 3
    assert "protected policy failed prohibited-data screening" in res.stderr
    assert "hunter2" not in res.stderr
    assert not sentinel.exists()


def test_reviewer_timeout_kills_hung_reviewer(tmp_path: Path) -> None:
    timeout_body = (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli timeout-test"; exit 0; fi\n'
        "trap 'exit 0' TERM\n"
        "while :; do sleep 1; done\n"
    )
    repo = initialize_repo(tmp_path / "timeout-repo")
    copy_gate_controls(repo)
    copy_policy_files(repo)
    fake_home = tmp_path / "t-home"
    fake_codex = install_fake_codex(fake_home, timeout_body)
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: codex-cli timeout-test\n"
        f"binary_sha256: {hashlib.sha256(fake_codex.read_bytes()).hexdigest()}\n"
        "model: gpt-test\n",
        encoding="utf-8",
    )
    commit_all(repo, "base")
    (repo / "cand.txt").write_text("safe\n", encoding="utf-8")

    res = subprocess.run(
        ["/bin/bash", str(repo / "tooling/governance/codex-gate.sh"), "pre", "timeout"],
        cwd=repo,
        env=gate_env(fake_home, tmp_path / "reviews", extra={"CODEX_GATE_MAX_REVIEWER_SECONDS": "1"}),
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 3
    assert "exceeded 1s timeout" in res.stderr


def _sigterm_codex_script(rev_pid_file: Path, child_pid_file: Path, child_ready: Path) -> str:
    py_bin = resolve_test_python312_plus()
    return (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli sig-test"; exit 0; fi\n'
        f"echo $$ >'{rev_pid_file}'\n"
        f'"{py_bin}" -c \'import pathlib, signal, time; '
        "signal.signal(signal.SIGINT, signal.SIG_IGN); "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        f'pathlib.Path("{child_ready}").write_text("ok"); time.sleep(300)\' &\n'
        "child=$!\n"
        f"echo \"$child\" >'{child_pid_file}'\n"
        "trap 'exit 143' INT TERM\n"
        'wait "$child"\n'
    )


def test_external_sigterm_kills_entire_reviewer_process_group(tmp_path: Path) -> None:
    rev_pid_file = tmp_path / "rev.pid"
    child_pid_file = tmp_path / "child.pid"
    child_ready = tmp_path / "child.ready"
    repo = initialize_repo(tmp_path / "sig-repo")
    copy_gate_controls(repo)
    copy_policy_files(repo)
    fake_home = tmp_path / "home"
    fake_codex = install_fake_codex(
        fake_home, _sigterm_codex_script(rev_pid_file, child_pid_file, child_ready)
    )
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: codex-cli sig-test\n"
        f"binary_sha256: {hashlib.sha256(fake_codex.read_bytes()).hexdigest()}\n"
        "model: gpt-test\n",
        encoding="utf-8",
    )
    commit_all(repo, "base")
    (repo / "cand.txt").write_text("safe\n", encoding="utf-8")

    proc = subprocess.Popen(
        ["/bin/bash", str(repo / "tooling/governance/codex-gate.sh"), "pre", "sig"],
        cwd=repo,
        env=gate_env(fake_home, tmp_path / "reviews", extra={"CODEX_GATE_MAX_KILL_GRACE_SECONDS": "1"}),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not (rev_pid_file.exists() and child_pid_file.exists() and child_ready.exists()):
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    assert proc.poll() is None and child_ready.exists()
    pids = (int(rev_pid_file.read_text(encoding="utf-8")), int(child_pid_file.read_text(encoding="utf-8")))
    proc.terminate()
    proc.communicate(timeout=15)
    assert proc.returncode == 143
    for pid in pids:
        stop_by = time.monotonic() + 5
        while time.monotonic() < stop_by:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            pytest.fail(f"process {pid} survived gate SIGTERM")


def test_malformed_post_json_writes_incomplete_receipt_and_discards_raw(tmp_path: Path) -> None:
    mal_body = (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli mal-test"; exit 0; fi\n'
        "last_message=''\n"
        'while [ "$#" -gt 0 ]; do\n'
        '  if [ "$1" = "--output-last-message" ]; then shift; last_message="$1"; fi\n'
        "  shift\n"
        "done\n"
        "printf '{' >\"$last_message\"\n"
        "echo 'RAW_SECRET_LEAK_SENTINEL'\n"
    )
    repo, _remote, fake_home, base_sha, head_sha = _setup_end_to_end_repo(
        tmp_path, mal_body, cli_version="codex-cli mal-test"
    )
    review_dir = tmp_path / "reviews"
    mal_res = subprocess.run(
        [
            "/bin/bash",
            str(repo / "tooling/governance/codex-gate.sh"),
            "post",
            "malformed",
            f"--range={base_sha}..{head_sha}",
        ],
        cwd=repo,
        env=gate_env(fake_home, review_dir),
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert mal_res.returncode == 1, mal_res.stderr
    assert "RAW_SECRET_LEAK_SENTINEL" not in mal_res.stdout + mal_res.stderr
    receipts = list(review_dir.glob("*.md"))
    assert len(receipts) == 1
    receipt = receipts[0].read_text(encoding="utf-8")
    assert "FAIL REVIEW_INCOMPLETE" in receipt
    assert "CR-000 OTHER reason=HUMAN_TRIAGE_REQUIRED" in receipt
    assert "RAW_SECRET_LEAK_SENTINEL" not in receipt


def test_remote_drift_during_review_fails_exit_3(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "drift-repo")
    remote = initialize_remote(repo)
    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)

    fake_home = tmp_path / "drift-home"
    git_bin = resolve_test_git()
    drift_body = (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli drift-test"; exit 0; fi\n'
        f'"{git_bin}" --git-dir="{remote}" update-ref -d refs/heads/drift-topic\n'
    )
    drift_codex = install_fake_codex(fake_home, drift_body)
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: codex-cli drift-test\n"
        f"binary_sha256: {hashlib.sha256(drift_codex.read_bytes()).hexdigest()}\n"
        "model: gpt-test\n",
        encoding="utf-8",
    )
    d_base = commit_all(repo, "protected base")
    publish_branch(repo, d_base, "main")
    (repo / "cand2.txt").write_text("safe\n", encoding="utf-8")
    d_head = commit_all(repo, "cand2")
    publish_branch(repo, d_head, "drift-topic")
    run_git(repo, "checkout", "--detach", "-q", d_base)

    res = subprocess.run(
        [
            "/bin/bash",
            str(repo / "tooling/governance/codex-gate.sh"),
            "post",
            "drift",
            f"--range={d_base}..{d_head}",
        ],
        cwd=repo,
        env=gate_env(fake_home, tmp_path / "reviews"),
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 3
    assert "drifted during the gate" in res.stderr
