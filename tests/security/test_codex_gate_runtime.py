from __future__ import annotations

import hashlib
import os
import shlex
import signal
import subprocess
import time
from pathlib import Path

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
    wait_for_pid_exit,
)
from tests.security.test_codex_receipt_and_runtime import (
    _setup_end_to_end_repo,
    _verdict_writer_codex_script,
)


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
        if not wait_for_pid_exit(pid, timeout=5.0):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            pytest.fail(f"process {pid} survived gate SIGTERM")


def test_external_sigint_kills_entire_reviewer_process_group(tmp_path: Path) -> None:
    rev_pid_file = tmp_path / "int-rev.pid"
    child_pid_file = tmp_path / "int-child.pid"
    child_ready = tmp_path / "int-child.ready"
    py_bin = resolve_test_python312_plus()
    py_runner = (
        "import os, pathlib, signal, subprocess, sys, time; "
        "assert signal.getsignal(signal.SIGINT) is signal.default_int_handler; "
        f"pathlib.Path({str(rev_pid_file)!r}).write_text(str(os.getpid())); "
        f"child = subprocess.Popen([{py_bin!r}, '-I', '-c', 'import time; time.sleep(300)']); "
        f"pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid)); "
        f"pathlib.Path({str(child_ready)!r}).write_text('ok'); "
        "child.wait()"
    )
    sigint_body = (
        "#!/bin/sh\n"
        'if [ "${1:-}" = "--version" ]; then echo "codex-cli sigint-test"; exit 0; fi\n'
        f'exec "{py_bin}" -I -c {shlex.quote(py_runner)}\n'
    )
    repo = initialize_repo(tmp_path / "sigint-repo")
    copy_gate_controls(repo)
    copy_policy_files(repo)
    fake_codex = install_fake_codex(tmp_path / "int-home", sigint_body)
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: codex-cli sigint-test\nbinary_sha256: {hashlib.sha256(fake_codex.read_bytes()).hexdigest()}\nmodel: gpt-test\n",
        encoding="utf-8",
    )
    commit_all(repo, "base")
    (repo / "cand.txt").write_text("safe\n", encoding="utf-8")
    proc = subprocess.Popen(
        ["/bin/bash", str(repo / "tooling/governance/codex-gate.sh"), "pre", "sigint"],
        cwd=repo,
        env=gate_env(tmp_path / "int-home", tmp_path / "reviews", extra={"CODEX_GATE_MAX_KILL_GRACE_SECONDS": "1"}),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not (rev_pid_file.exists() and child_pid_file.exists() and child_ready.exists()):
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    assert proc.poll() is None and child_ready.exists()
    pids = (int(rev_pid_file.read_text(encoding="utf-8")), int(child_pid_file.read_text(encoding="utf-8")))
    proc.send_signal(signal.SIGINT)
    proc.communicate(timeout=15)
    assert proc.returncode == 130
    for pid in pids:
        if not wait_for_pid_exit(pid, timeout=5.0):
            os.kill(pid, signal.SIGKILL)
            pytest.fail(f"process {pid} survived gate SIGINT")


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


def test_gate_and_range_validator_strip_poisoned_git_env(tmp_path: Path) -> None:
    pass_body = _verdict_writer_codex_script(
        'payload = {"verdict": "PASS", "summary_code": "NO_BLOCKING_FINDINGS", '
        '"review_scope_complete": True, "reviewed_diff_sha256": manifest["diff_sha256"], '
        '"reviewed_paths": [{"path": p["path"], "diff_sha256": p["diff_sha256"]} for p in manifest["paths"]], '
        '"findings": []}'
    )
    repo, remote, fake_home, base_sha, head_sha = _setup_end_to_end_repo(tmp_path, pass_body)
    poison_repo = initialize_repo(tmp_path / "poison-git-dir")
    commit_all(poison_repo, "poison")
    sentinel = tmp_path / "git-config-hijack"
    env = gate_env(
        fake_home,
        tmp_path / "reviews",
        extra={
            "GIT_DIR": str(poison_repo / ".git"),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "diff.external",
            "GIT_CONFIG_VALUE_0": f"touch '{sentinel}'",
        },
    )
    res = subprocess.run(
        ["/bin/bash", str(repo / "tooling/governance/codex-gate.sh"), "post", "poison-env", f"--range={base_sha}..{head_sha}"],
        cwd=repo, env=env, check=False, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode == 0, res.stderr
    assert not sentinel.exists()

    # Run validate_codex_range.py directly under poisoned GIT_* variables: the
    # validator must ignore them and still accept the valid range. Its exit 3
    # path is covered by test_gate_preserves_range_validator_exit_3.
    res_bad = run_isolated_script(
        GOVERNANCE_DIR / "validate_codex_range.py",
        str(repo), base_sha, head_sha, str(remote),
        env={"GIT_DIR": str(poison_repo / ".git"), "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false"},
    )
    assert res_bad.returncode == 0, res_bad.stderr


def test_gate_preserves_range_validator_exit_3(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "range3-repo")
    remote = initialize_remote(repo)
    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)
    (repo / "tooling/governance/validate_codex_range.py").write_text(
        "import sys\nsys.stderr.write('remote readback failed\\n')\nraise SystemExit(3)\n",
        encoding="utf-8",
    )
    base_sha = commit_all(repo, "protected base")
    publish_branch(repo, base_sha, "main")
    (repo / "cand.txt").write_text("safe\n", encoding="utf-8")
    head_sha = commit_all(repo, "candidate")
    publish_branch(repo, head_sha, "topic")
    run_git(repo, "checkout", "--detach", "-q", base_sha)

    res = subprocess.run(
        ["/bin/bash", str(repo / "tooling/governance/codex-gate.sh"), "post", "range3", f"--range={base_sha}..{head_sha}"],
        cwd=repo,
        env=gate_env(tmp_path / "home", tmp_path / "reviews"),
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 3
    assert "remote readback failed" in res.stderr
