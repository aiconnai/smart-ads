from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from tests.security._codex_fixtures import (
    CANONICAL_ORIGIN_URL,
    CONTROL_PATHS,
    GOVERNANCE_DIR,
    POLICY_FILES,
    REPO_ROOT,
    commit_all,
    copy_gate_controls,
    copy_policy_files,
    gate_env,
    initialize_remote,
    initialize_repo,
    install_fake_codex,
    pin_test_gate_origin,
    publish_branch,
    run_git,
    run_isolated_script,
)

GATE = GOVERNANCE_DIR / "codex-gate.sh"
ATTESTATION = GOVERNANCE_DIR / "codex-attestation.txt"
RECEIPT_WRITER = GOVERNANCE_DIR / "write_codex_receipt.py"
MANIFEST_BUILDER = GOVERNANCE_DIR / "build_codex_manifest.py"
PAYLOAD_SCANNER = GOVERNANCE_DIR / "scan_codex_payload.py"


def _run_gate(
    tmp_path: Path,
    *args: str,
    gate_path: Path = GATE,
    cwd: Path = REPO_ROOT,
    date: str = "2099-01-01",
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = dict(env) if env is not None else os.environ.copy()
    merged_env.update(
        {
            "CODEX_GATE_REVIEW_DIR": str(tmp_path / "reviews"),
            "CODEX_GATE_DATE": date,
        }
    )
    return subprocess.run(
        ["/bin/bash", str(gate_path), *args],
        cwd=cwd,
        env=merged_env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_post_requires_exact_immutable_range(tmp_path: Path) -> None:
    missing = _run_gate(tmp_path, "post", "task-4")
    malformed = _run_gate(tmp_path, "post", "task-4", "--range=missing")
    mutable = _run_gate(tmp_path, "post", "task-4", "--range=HEAD^..HEAD")
    short_sha = _run_gate(tmp_path, "post", "task-4", f"--range={'a' * 39}..{'b' * 40}")

    assert missing.returncode == 2
    assert malformed.returncode == 2
    assert mutable.returncode == 2
    assert short_sha.returncode == 2


def test_invalid_task_extra_arg_and_date_fail_closed(tmp_path: Path) -> None:
    invalid_task = _run_gate(tmp_path, "pre", "../escape")
    extra = _run_gate(tmp_path, "pre", "task-4", "unexpected")
    bad_date = _run_gate(tmp_path, "pre", "task-4", date="../../escape")

    assert invalid_task.returncode == 2
    assert extra.returncode == 2
    assert bad_date.returncode == 2
    assert "must use YYYY-MM-DD" in bad_date.stderr


def test_missing_relative_or_colon_home_fails_as_environment_error() -> None:
    for env in ({}, {"HOME": "relative/home"}, {"HOME": "/tmp/a:b"}):
        result = subprocess.run(
            ["/bin/bash", str(GATE), "pre", "home-check"],
            cwd=REPO_ROOT,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 3
        assert "HOME must be" in result.stderr


def test_bootstrap_control_missing_in_base_fails_closed(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "bootstrap")
    remote = initialize_remote(repo)
    base_sha = commit_all(repo, "empty base")
    publish_branch(repo, base_sha, "main")

    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)
    head_sha = commit_all(repo, "add gate controls")
    publish_branch(repo, head_sha, "topic")

    result = _run_gate(
        tmp_path,
        "post",
        "bootstrap",
        f"--range={base_sha}..{head_sha}",
        gate_path=repo / "tooling/governance/codex-gate.sh",
        cwd=repo,
    )
    assert result.returncode == 3
    assert "requires an external protected reviewer" in result.stderr


def test_post_requires_detached_base_and_clean_all_13_controls(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "controls-repo")
    remote = initialize_remote(repo)
    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)
    base_sha = commit_all(repo, "protected base")
    publish_branch(repo, base_sha, "main")

    (repo / "candidate.txt").write_text("candidate\n", encoding="utf-8")
    head_sha = commit_all(repo, "candidate")
    publish_branch(repo, head_sha, "topic")
    gate = repo / "tooling/governance/codex-gate.sh"

    on_candidate = _run_gate(
        tmp_path, "post", "on-cand", f"--range={base_sha}..{head_sha}", gate_path=gate, cwd=repo
    )
    assert on_candidate.returncode == 3
    assert "detached protected-base checkout" in on_candidate.stderr

    run_git(repo, "checkout", "-q", "-b", "attached-base", base_sha)
    attached = _run_gate(
        tmp_path, "post", "attached", f"--range={base_sha}..{head_sha}", gate_path=gate, cwd=repo
    )
    assert attached.returncode == 3
    assert "detached protected-base checkout" in attached.stderr

    run_git(repo, "checkout", "--detach", "-q", base_sha)
    for rel_path in CONTROL_PATHS:
        control = repo / rel_path
        original = control.read_bytes()
        control.write_bytes(original + b"\n# tamper\n")
        res = _run_gate(
            tmp_path, "post", "dirty", f"--range={base_sha}..{head_sha}", gate_path=gate, cwd=repo
        )
        assert res.returncode == 3, rel_path
        assert "gate control does not match protected base" in res.stderr, rel_path
        control.write_bytes(original)


def test_post_blocks_poisoned_validator_before_exec_and_rejects_symlink_control(
    tmp_path: Path,
) -> None:
    repo = initialize_repo(tmp_path / "symlink-control-repo")
    remote = initialize_remote(repo)
    copy_gate_controls(repo)
    copy_policy_files(repo)
    pin_test_gate_origin(repo, remote)
    base_sha = commit_all(repo, "protected base")
    publish_branch(repo, base_sha, "main")

    (repo / "candidate.txt").write_text("candidate\n", encoding="utf-8")
    head_sha = commit_all(repo, "candidate")
    publish_branch(repo, head_sha, "topic")
    run_git(repo, "checkout", "--detach", "-q", base_sha)
    gate = repo / "tooling/governance/codex-gate.sh"

    validator = repo / "tooling/governance/validate_codex_range.py"
    validator_orig = validator.read_bytes()
    sentinel = tmp_path / "tampered-ran"
    validator.write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('x', encoding='utf-8')\n"
        + validator_orig.decode("utf-8"),
        encoding="utf-8",
    )
    tampered = _run_gate(
        tmp_path, "post", "tamper", f"--range={base_sha}..{head_sha}", gate_path=gate, cwd=repo
    )
    assert tampered.returncode == 3
    assert not sentinel.exists()
    validator.write_bytes(validator_orig)

    symlink_target = tmp_path / "outside-control"
    symlink_target.write_text("outside\n", encoding="utf-8")
    attest = repo / "tooling/governance/codex-attestation.txt"
    attest.unlink()
    attest.symlink_to(symlink_target)
    sym_res = _run_gate(
        tmp_path, "post", "symlink", f"--range={base_sha}..{head_sha}", gate_path=gate, cwd=repo
    )
    assert sym_res.returncode == 3
    assert "not a regular protected-base file" in sym_res.stderr


def test_attestation_placeholder_and_fake_codex_mismatch(tmp_path: Path) -> None:
    values = dict(
        line.split(": ", 1)
        for line in ATTESTATION.read_text(encoding="utf-8").splitlines()
        if line
    )
    assert values == {
        "cli_version": "unconfigured-local-placeholder",
        "binary_sha256": "0" * 64,
        "model": "unconfigured",
    }

    repo = initialize_repo(tmp_path / "attest-repo")
    copy_gate_controls(repo)
    copy_policy_files(repo)
    fake_home = tmp_path / "fake-home"
    fake_codex = install_fake_codex(fake_home, "#!/bin/sh\necho 'codex-cli wrong-version'\n")
    commit_all(repo, "base")
    (repo / "work.txt").write_text("change\n", encoding="utf-8")

    env = gate_env(fake_home, tmp_path / "reviews")
    gate = repo / "tooling/governance/codex-gate.sh"
    bad_sha = _run_gate(tmp_path, "pre", "bad-sha", gate_path=gate, cwd=repo, env=env)
    assert bad_sha.returncode == 3
    assert "attested digest" in bad_sha.stderr

    digest = __import__("hashlib").sha256(fake_codex.read_bytes()).hexdigest()
    (repo / "tooling/governance/codex-attestation.txt").write_text(
        f"cli_version: codex-cli expected-version\nbinary_sha256: {digest}\nmodel: gpt-test\n",
        encoding="utf-8",
    )
    bad_ver = _run_gate(tmp_path, "pre", "bad-ver", gate_path=gate, cwd=repo, env=env)
    assert bad_ver.returncode == 3
    assert "version does not match attestation" in bad_ver.stderr


def test_gate_hardening_and_control_path_completeness() -> None:
    source = GATE.read_text(encoding="utf-8")
    assert f'CANONICAL_ORIGIN_URL="{CANONICAL_ORIGIN_URL}"' in source
    for forbidden in (
        "CODEX_GATE_CODEX_BIN",
        "CODEX_GATE_MODEL",
        "CODEX_GATE_PYTHON_BIN",
        "CODEX_GATE_ORIGIN_OVERRIDE",
        "/usr/bin/shasum",
        'PYTHON_BIN="/usr/bin/python3"',
    ):
        assert forbidden not in source
    for rel_path in CONTROL_PATHS:
        assert f'"{rel_path}"' in source
    for policy_path in POLICY_FILES:
        assert f'"{policy_path}"' in source
    assert "unset PYTHONHOME PYTHONPATH" in source
    assert "--strict-config" in source
    assert "--sandbox read-only" in source
    assert "--disable shell_tool" in source
    assert '-C "$NEUTRAL_CWD"' in source


def test_isolated_python_ignores_sidecar_modules_in_script_dir_and_cwd(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "sidecar-repo")
    copy_gate_controls(repo)
    copy_policy_files(repo)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    commit_all(repo, "init")

    script_dir = repo / "tooling/governance"
    cwd_dir = tmp_path / "poisoned-cwd"
    cwd_dir.mkdir()
    for target_dir in (script_dir, cwd_dir):
        (target_dir / "json.py").write_text("raise SystemExit(91)\n", encoding="utf-8")
        (target_dir / "re.py").write_text("raise SystemExit(92)\n", encoding="utf-8")

    manifest_path = tmp_path / "manifest.json"
    payload_path = tmp_path / "payload.bin"
    payload_path.write_text("safe=1\n", encoding="utf-8")
    manifest_res = run_isolated_script(
        repo / "tooling/governance/build_codex_manifest.py",
        str(repo),
        "pre",
        "0" * 40,
        "0" * 40,
        "advisory",
        str(manifest_path),
        str(payload_path),
        cwd=cwd_dir,
    )
    assert manifest_res.returncode == 0, manifest_res.stderr

    scan_res = run_isolated_script(
        repo / "tooling/governance/scan_codex_payload.py",
        "--content-only",
        str(payload_path),
        cwd=cwd_dir,
    )
    assert scan_res.returncode == 0, scan_res.stderr

    receipt_res = run_isolated_script(
        RECEIPT_WRITER,
        "--help",
        cwd=cwd_dir,
    )
    assert receipt_res.returncode == 2
    assert "91" not in receipt_res.stderr and "92" not in receipt_res.stderr


def test_gate_sanitizes_path_before_git_and_python(tmp_path: Path) -> None:
    hostile_bin = tmp_path / "hostile-bin"
    hostile_bin.mkdir()
    sentinel = tmp_path / "hostile-ran"
    for tool in ("git", "python3", "shasum"):
        fake = hostile_bin / tool
        fake.write_text(f"#!/bin/sh\n/usr/bin/touch '{sentinel}'\nexit 99\n", encoding="utf-8")
        fake.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{hostile_bin}:/usr/bin:/bin"
    result = _run_gate(tmp_path, "pre", "hostile-path", date="invalid", env=env)

    assert result.returncode == 2
    assert not sentinel.exists()
