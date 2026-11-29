from __future__ import annotations

import hashlib
import importlib
import json
import os
import pwd
import signal
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.security._codex_fixtures import (
    GOVERNANCE_DIR,
    commit_all,
    commit_file,
    initialize_remote,
    initialize_repo,
    publish_branch,
    run_isolated_script,
    wait_for_pid_exit,
)

RANGE_VALIDATOR = GOVERNANCE_DIR / "validate_codex_range.py"
POLICY_BUILDER = GOVERNANCE_DIR / "build_trusted_policy.py"
MANIFEST_BUILDER = GOVERNANCE_DIR / "build_codex_manifest.py"


def _load_gov_module(name: str) -> Any:
    return importlib.import_module(f"tooling.governance.{name}")


def test_codex_sys_resolves_trusted_git_and_python_ignoring_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    codex_sys = _load_gov_module("_codex_sys")
    assert codex_sys.TRUSTED_SYSTEM_PREFIXES == (
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/bin",
        "/bin",
    )

    hostile_bin = tmp_path / "hostile-bin"
    hostile_bin.mkdir()
    for tool in ("git", "python3"):
        fake = hostile_bin / tool
        fake.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{hostile_bin}:/usr/bin:/bin")

    git_bin = codex_sys.resolve_system_git()
    py_bin = codex_sys.resolve_system_python(min_version=(3, 12))

    assert stat.S_ISREG(Path(git_bin).lstat().st_mode)
    assert os.access(git_bin, os.X_OK)
    assert not Path(git_bin).is_relative_to(hostile_bin)

    assert stat.S_ISREG(Path(py_bin).lstat().st_mode)
    assert os.access(py_bin, os.X_OK)
    assert not Path(py_bin).is_relative_to(hostile_bin)

    with pytest.raises(RuntimeError):
        codex_sys.resolve_system_python(min_version=(99, 0))


def test_codex_sys_load_sibling_module_no_sys_path_and_rejects_symlink(
    tmp_path: Path,
) -> None:
    codex_sys = _load_gov_module("_codex_sys")
    anchor = tmp_path / "pkg" / "entry.py"
    anchor.parent.mkdir()
    anchor.write_text("# entry\n", encoding="utf-8")
    sibling = anchor.parent / "helper_mod.py"
    sibling.write_text("VALUE = 42\n", encoding="utf-8")

    before_path = list(sys.path)
    loaded = codex_sys.load_sibling_module(anchor, ("helper_mod.py",), "test_helper_mod")
    assert loaded.VALUE == 42
    assert list(sys.path) == before_path

    outside = tmp_path / "outside.py"
    outside.write_text("VALUE = 99\n", encoding="utf-8")
    symlink_sibling = anchor.parent / "sym_mod.py"
    symlink_sibling.symlink_to(outside)
    with pytest.raises((ImportError, OSError, ValueError)):
        codex_sys.load_sibling_module(anchor, ("sym_mod.py",), "test_sym_mod")


def test_codex_sys_bounded_process_group_kills_signal_ignoring_descendant(
    tmp_path: Path,
) -> None:
    codex_sys = _load_gov_module("_codex_sys")
    py_bin = codex_sys.resolve_system_python(min_version=(3, 12))
    child_pid_file = tmp_path / "child.pid"
    wrapper = tmp_path / "wrapper.py"
    child_code = (
        "import os, pathlib, signal, sys, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "p = pathlib.Path(sys.argv[1]); "
        "tmp = p.with_suffix('.tmp'); "
        "tmp.write_text(str(os.getpid()), encoding='utf-8'); "
        "os.replace(tmp, p); "
        "time.sleep(300)"
    )
    wrapper.write_text(
        "import signal, subprocess, sys, time\n"
        "subprocess.Popen([\n"
        f"    {py_bin!r}, '-I', '-c', {child_code!r}, sys.argv[1]\n"
        "])\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))\n"
        "time.sleep(300)\n",
        encoding="utf-8",
    )

    with pytest.raises(TimeoutError):
        codex_sys.run_bounded_process_group(
            [py_bin, "-I", str(wrapper), str(child_pid_file)],
            timeout_seconds=1.5,
            grace_seconds=0.5,
            cwd=tmp_path,
            stdout_pipe=True,
        )

    child_pid = int(child_pid_file.read_text(encoding="utf-8"))
    if not wait_for_pid_exit(child_pid, timeout=3.0):
        os.kill(child_pid, signal.SIGKILL)
        pytest.fail(f"descendant {child_pid} survived process-group cleanup")


def test_codex_sys_sha256_helpers(tmp_path: Path) -> None:
    codex_sys = _load_gov_module("_codex_sys")
    data = b"smart-ads-codex-gate"
    target = tmp_path / "sample.bin"
    target.write_bytes(data)

    expected = hashlib.sha256(data).hexdigest()
    assert codex_sys.sha256_bytes(data) == expected
    assert codex_sys.sha256_file(target) == expected


def test_range_validator_isolated_remote_env_falls_back_on_missing_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = _load_gov_module("validate_codex_range")

    def missing_uid(_uid: int) -> pwd.struct_passwd:
        raise KeyError("uid not found")

    monkeypatch.setattr(pwd, "getpwuid", missing_uid)
    env = validator._isolated_remote_env()
    assert env["HOME"] == "/"
    assert env["XDG_CONFIG_HOME"] == "/.config"


def test_trusted_policy_bundle_uses_base_blobs_and_rejects_invalid_paths(
    tmp_path: Path,
) -> None:
    repository = initialize_repo(tmp_path / "policy-repo")
    policy_paths = ("docs/adr/ADR-0001-smart-ads-read-gateway.md", "GLOSSARY.md")
    for rel in policy_paths:
        target = repository / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"protected {rel}\n", encoding="utf-8")
    base_sha = commit_all(repository, "protected policy")
    (repository / "GLOSSARY.md").write_text("untrusted head override\n", encoding="utf-8")
    commit_all(repository, "conflicting head")
    (repository / "GLOSSARY.md").write_text("untrusted worktree override\n", encoding="utf-8")

    destination = tmp_path / "trusted-policy"
    manifest_path = tmp_path / "trusted-policy.json"
    result = run_isolated_script(
        POLICY_BUILDER, str(repository), base_sha, str(destination), str(manifest_path), *policy_paths,
    )
    assert result.returncode == 0, result.stderr
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert (destination / "GLOSSARY.md").read_text(encoding="utf-8") == "protected GLOSSARY.md\n"
    assert result.stdout.strip() == manifest["policy_sha256"]
    assert manifest["base_sha"] == base_sha
    assert [item["path"] for item in manifest["files"]] == list(policy_paths)

    for bad_args in ([], ["GLOSSARY.md", "GLOSSARY.md"], [""], ["../outside"], ["/etc/passwd"], ["a/./b"]):
        bad = run_isolated_script(
            POLICY_BUILDER, str(repository), base_sha,
            str(tmp_path / "bad-bundle"), str(tmp_path / "bad-manifest.json"), *bad_args,
        )
        assert bad.returncode == 2
    assert not (tmp_path / "outside").exists()


def test_python_isolated_ignores_sidecar_modules_in_script_dir_and_cwd(
    tmp_path: Path,
) -> None:
    sidecar_dir = tmp_path / "sidecar-cwd"
    sidecar_dir.mkdir()
    (sidecar_dir / "json.py").write_text("raise SystemExit(42)\n", encoding="utf-8")
    (sidecar_dir / "_codex_sys.py").write_text("raise SystemExit(43)\n", encoding="utf-8")

    repo = initialize_repo(tmp_path / "iso-repo")
    base_sha = commit_file(repo, "a.txt", "1\n", message="base")
    head_sha = commit_file(repo, "a.txt", "2\n", message="head")
    remote = initialize_remote(repo)
    publish_branch(repo, base_sha, "main")
    publish_branch(repo, head_sha, "topic")

    res = run_isolated_script(
        RANGE_VALIDATOR, str(repo), base_sha, head_sha, str(remote),
        cwd=sidecar_dir, env={"PYTHONPATH": str(sidecar_dir)},
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "refs/heads/topic"


def test_policy_and_manifest_builders_reject_symlinks_and_enforce_0600(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "sec-out-repo")
    (repo / "GLOSSARY.md").write_text("glossary\n", encoding="utf-8")
    base_sha = commit_all(repo, "base")
    (repo / "GLOSSARY.md").write_text("glossary v2\n", encoding="utf-8")
    head_sha = commit_all(repo, "head")

    outside = tmp_path / "outside.txt"
    outside.write_text("untouched\n", encoding="utf-8")
    real_dir = tmp_path / "real-dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym-dir"
    sym_dir.symlink_to(real_dir, target_is_directory=True)
    sym_file = tmp_path / "sym-file"
    sym_file.symlink_to(outside)

    bad_policy_dir = run_isolated_script(
        POLICY_BUILDER, str(repo), base_sha, str(sym_dir / "bundle"), str(tmp_path / "pm.json"), "GLOSSARY.md"
    )
    assert bad_policy_dir.returncode == 2
    bad_policy_manifest = run_isolated_script(
        POLICY_BUILDER, str(repo), base_sha, str(tmp_path / "good-bundle"), str(sym_file), "GLOSSARY.md"
    )
    assert bad_policy_manifest.returncode == 2
    assert outside.read_text(encoding="utf-8") == "untouched\n"

    bad_m = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "pre", "0" * 40, "0" * 40, "0" * 64, str(sym_file), str(tmp_path / "p.bin")
    )
    assert bad_m.returncode == 2 and "MANIFEST_BUILD_INVALID" in bad_m.stderr
    bad_p = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "pre", "0" * 40, "0" * 40, "0" * 64, str(tmp_path / "m.json"), str(sym_file)
    )
    assert bad_p.returncode == 2 and "MANIFEST_BUILD_INVALID" in bad_p.stderr
    assert outside.read_text(encoding="utf-8") == "untouched\n"

    ok_m, ok_p = tmp_path / "ok-m.json", tmp_path / "ok-p.bin"
    ok_res = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "pre", "0" * 40, "0" * 40, "0" * 64, str(ok_m), str(ok_p)
    )
    assert ok_res.returncode == 0, ok_res.stderr
    assert stat.S_IMODE(ok_m.lstat().st_mode) == 0o600
    assert stat.S_IMODE(ok_p.lstat().st_mode) == 0o600
    assert base_sha != head_sha
