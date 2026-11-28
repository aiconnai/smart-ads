from __future__ import annotations

import hashlib
import importlib
import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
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
    resolve_test_git,
    run_git,
    run_isolated_script,
    update_ref,
    wait_for_pid_exit,
)

RANGE_VALIDATOR = GOVERNANCE_DIR / "validate_codex_range.py"
POLICY_BUILDER = GOVERNANCE_DIR / "build_trusted_policy.py"
MANIFEST_BUILDER = GOVERNANCE_DIR / "build_codex_manifest.py"


def _load_gov_module(name: str) -> Any:
    return importlib.import_module(f"tooling.governance.{name}")


def _run_range_cli(
    repository: Path,
    base_sha: str,
    head_sha: str,
    origin_url: Path | str,
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return run_isolated_script(
        RANGE_VALIDATOR,
        str(repository),
        base_sha,
        head_sha,
        str(origin_url),
        env=env,
    )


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


def test_range_validator_binds_protected_base_and_published_candidate(
    tmp_path: Path,
) -> None:
    repository = initialize_repo(tmp_path / "range-repo")
    remote = initialize_remote(repository)
    root_sha = commit_all(repository, "root")
    base_sha = commit_file(repository, "base.txt", "protected\n", message="protected base")
    publish_branch(repository, base_sha, "main")
    head_sha = commit_file(repository, "candidate.txt", "candidate\n", message="candidate")

    unpublished = _run_range_cli(repository, base_sha, head_sha, remote)
    assert unpublished.returncode == 2
    assert "not published under origin" in unpublished.stderr

    update_ref(repository, "refs/remotes/origin/topic", head_sha)
    assert _run_range_cli(repository, base_sha, head_sha, remote).returncode == 2

    publish_branch(repository, head_sha, "topic")
    valid = _run_range_cli(repository, base_sha, head_sha, remote)
    assert valid.returncode == 0, valid.stderr
    assert valid.stdout.strip() == "refs/heads/topic"

    assert _run_range_cli(repository, base_sha, base_sha, remote).returncode == 2
    assert _run_range_cli(repository, root_sha, head_sha, remote).returncode == 2
    assert _run_range_cli(repository, head_sha, base_sha, remote).returncode == 2
    wrong_origin = _run_range_cli(repository, base_sha, head_sha, tmp_path / "wrong")
    assert wrong_origin.returncode == 2
    assert "origin URL" in wrong_origin.stderr


def test_range_validator_rejects_empty_diff_and_unrelated_history(tmp_path: Path) -> None:
    repository = initialize_repo(tmp_path / "edge-range-repo")
    remote = initialize_remote(repository)
    base_sha = commit_file(repository, "base.txt", "protected\n", message="protected base")
    publish_branch(repository, base_sha, "main")

    base_tree = run_git(repository, "rev-parse", f"{base_sha}^{{tree}}").stdout.strip()
    same_tree_sha = subprocess.run(
        [resolve_test_git(), "-C", str(repository), "commit-tree", base_tree, "-p", base_sha],
        check=True, capture_output=True, text=True, input="identical tree\n",
    ).stdout.strip()
    publish_branch(repository, same_tree_sha, "same-tree")
    empty_diff = _run_range_cli(repository, base_sha, same_tree_sha, remote)
    assert empty_diff.returncode == 2
    assert "non-empty diff" in empty_diff.stderr

    unrelated_sha = subprocess.run(
        [resolve_test_git(), "-C", str(repository), "commit-tree", base_tree],
        check=True, capture_output=True, text=True, input="unrelated\n",
    ).stdout.strip()
    publish_branch(repository, unrelated_sha, "unrelated")
    unrelated = _run_range_cli(repository, base_sha, unrelated_sha, remote)
    assert unrelated.returncode == 2
    assert "unrelated" in unrelated.stderr


def test_range_and_manifest_ignore_git_replacement_objects(tmp_path: Path) -> None:
    repository = initialize_repo(tmp_path / "replace-repo")
    remote = initialize_remote(repository)
    base_sha = commit_file(repository, "candidate.txt", "base\n", message="base")
    publish_branch(repository, base_sha, "main")
    head_sha = commit_file(repository, "candidate.txt", "published candidate\n", message="head")
    publish_branch(repository, head_sha, "topic")

    run_git(repository, "checkout", "--detach", "-q", base_sha)
    replacement_sha = commit_file(repository, "candidate.txt", "substituted content\n", message="sub")
    run_git(repository, "checkout", "--detach", "-q", head_sha)
    run_git(repository, "replace", head_sha, replacement_sha)

    validated = _run_range_cli(repository, base_sha, head_sha, remote)
    assert validated.returncode == 0, validated.stderr

    original_diff = subprocess.run(
        [resolve_test_git(), "--no-replace-objects", "diff", "--binary", f"{base_sha}..{head_sha}"],
        cwd=repository,
        check=True,
        capture_output=True,
    ).stdout
    manifest_path = tmp_path / "replacement-manifest.json"
    payload_path = tmp_path / "replacement-payload.diff"
    built = run_isolated_script(
        MANIFEST_BUILDER,
        str(repository),
        "post",
        base_sha,
        head_sha,
        hashlib.sha256(original_diff).hexdigest(),
        str(manifest_path),
        str(payload_path),
    )
    assert built.returncode == 0, built.stderr
    assert payload_path.read_bytes() == original_diff
    assert b"published candidate" in payload_path.read_bytes()
    assert b"substituted content" not in payload_path.read_bytes()


def test_range_validator_kills_stalled_remote_process_group_on_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    validator = _load_gov_module("validate_codex_range")
    codex_sys = _load_gov_module("_codex_sys")
    py_bin = codex_sys.resolve_system_python(min_version=(3, 12))
    repository = tmp_path / "timeout-remote"
    repository.mkdir()
    expected_origin = "https://example.test/repository.git"
    monkeypatch.setattr(validator, "_git", lambda *_args: expected_origin)

    child_pid_file = tmp_path / "remote-child.pid"
    child_code = (
        "import os, pathlib, signal, sys, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "p = pathlib.Path(sys.argv[1]); "
        "tmp = p.with_suffix('.tmp'); "
        "tmp.write_text(str(os.getpid()), encoding='utf-8'); "
        "os.replace(tmp, p); "
        "time.sleep(300)"
    )
    fake_remote = tmp_path / "fake-remote.py"
    fake_remote.write_text(
        "import signal, subprocess, sys, time\n"
        f"subprocess.Popen([{py_bin!r}, '-I', '-c', {child_code!r}, sys.argv[1]])\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))\n"
        "time.sleep(300)\n",
        encoding="utf-8",
    )

    real_run = codex_sys.run_bounded_process_group
    observed: dict[str, Any] = {}

    def intercepted_run(cmd: list[str], **kwargs: Any) -> tuple[int, bytes]:
        observed["cmd"] = list(cmd)
        return real_run([py_bin, "-I", str(fake_remote), str(child_pid_file)], **kwargs)

    monkeypatch.setattr(codex_sys, "run_bounded_process_group", intercepted_run)
    monkeypatch.setattr(validator, "REMOTE_READ_TIMEOUT_SECONDS", 1.5)
    monkeypatch.setattr(validator, "REMOTE_KILL_GRACE_SECONDS", 1.0)
    with pytest.raises(RuntimeError, match="readback timed out"):
        validator._remote_refs(repository, expected_origin)
    assert observed["cmd"][1:4] == ["ls-remote", "--refs", expected_origin]
    child_pid = int(child_pid_file.read_text(encoding="utf-8"))
    if not wait_for_pid_exit(child_pid, timeout=2.0):
        os.kill(child_pid, signal.SIGKILL)
        pytest.fail(f"remote descendant {child_pid} survived timeout")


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


def test_post_manifest_reconciles_paths_and_literal_pathspec_magic_filenames(
    tmp_path: Path,
) -> None:
    repository = initialize_repo(tmp_path / "manifest-repo")
    (repository / "changed.txt").write_text("base\n", encoding="utf-8")
    base_sha = commit_all(repository, "base")

    special_names = (":(top)foo.py", ":(exclude)*", "[a].py")
    (repository / "changed.txt").write_text("head\n", encoding="utf-8")
    for name in special_names:
        (repository / name).write_text(f"literal {name}\n", encoding="utf-8")
    run_git(repository, "add", "--", "changed.txt", *special_names, literal_pathspecs=True)
    run_git(repository, "commit", "-m", "head", "-q")
    head_sha = run_git(repository, "rev-parse", "HEAD").stdout.strip()

    git_bin = resolve_test_git()
    diff_flags = ("--binary", "--no-ext-diff", "--no-textconv")
    full_diff = subprocess.run(
        [git_bin, "diff", *diff_flags, f"{base_sha}..{head_sha}"],
        cwd=repository, check=True, capture_output=True,
    ).stdout
    aggregate = hashlib.sha256(full_diff).hexdigest()
    manifest_path, payload_path = tmp_path / "manifest.json", tmp_path / "payload.diff"
    result = run_isolated_script(
        MANIFEST_BUILDER, str(repository), "post", base_sha, head_sha,
        aggregate, str(manifest_path), str(payload_path),
    )
    assert result.returncode == 0, result.stderr
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["diff_sha256"] == aggregate
    assert [item["path"] for item in manifest["paths"]] == sorted(["changed.txt", *special_names])
    assert all(len(item["diff_sha256"]) == 64 and item["line_ranges"] for item in manifest["paths"])
    assert payload_path.read_bytes() == full_diff
    for item in manifest["paths"]:
        literal_patch = subprocess.run(
            [git_bin, "--literal-pathspecs", "diff", *diff_flags, f"{base_sha}..{head_sha}", "--", item["path"]],
            cwd=repository, check=True, capture_output=True,
        ).stdout
        assert item["diff_sha256"] == hashlib.sha256(literal_patch).hexdigest()


def test_pre_manifest_rejects_symlinks_without_reading_targets(tmp_path: Path) -> None:
    repo_sym = initialize_repo(tmp_path / "repo-sym")
    commit_all(repo_sym, "base")
    sentinel = tmp_path / "outside-sentinel"
    sentinel.write_text("must-not-enter-manifest\n", encoding="utf-8")
    (repo_sym / "external-link").symlink_to(sentinel)
    out_sym = tmp_path / "pre-sym.json"
    res_sym = run_isolated_script(
        MANIFEST_BUILDER, str(repo_sym), "pre", "0" * 40, "0" * 40, "0" * 64,
        str(out_sym), str(tmp_path / "pre-sym.diff"),
    )
    assert res_sym.returncode == 2 and "MANIFEST_BUILD_INVALID" in res_sym.stderr
    assert not out_sym.exists() and "must-not-enter-manifest" not in res_sym.stdout + res_sym.stderr

    repo_dir = initialize_repo(tmp_path / "repo-dir")
    (repo_dir / ".gitignore").write_text("dir\n", encoding="utf-8")
    tracked_dir = repo_dir / "dir"
    tracked_dir.mkdir()
    (tracked_dir / "file").write_text("tracked\n", encoding="utf-8")
    run_git(repo_dir, "add", "-f", ".gitignore", "dir/file")
    run_git(repo_dir, "commit", "-m", "tracked ignored child", "-q")
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "file").write_text("must-not-hash-outside-parent\n", encoding="utf-8")
    shutil.rmtree(tracked_dir)
    tracked_dir.symlink_to(outside_dir, target_is_directory=True)
    out_dir = tmp_path / "pre-dir.json"
    res_dir = run_isolated_script(
        MANIFEST_BUILDER, str(repo_dir), "pre", "0" * 40, "0" * 40, "0" * 64,
        str(out_dir), str(tmp_path / "pre-dir.diff"),
    )
    assert res_dir.returncode == 2 and "MANIFEST_BUILD_INVALID" in res_dir.stderr
    assert not out_dir.exists() and "must-not-hash-outside-parent" not in res_dir.stdout + res_dir.stderr


def test_pre_manifest_removed_content_mixed_ranges_and_payload_bound(
    tmp_path: Path,
) -> None:
    repo = initialize_repo(tmp_path / "pre-repo")
    (repo / "guard.py").write_text("def deny_write():\n    return True\n", encoding="utf-8")
    (repo / "mixed.txt").write_text("".join(f"line {i}\n" for i in range(1, 61)), encoding="utf-8")
    commit_all(repo, "base")

    (repo / "guard.py").unlink()
    lines = (repo / "mixed.txt").read_text(encoding="utf-8").splitlines()
    lines[49] = "staged line 50"
    (repo / "mixed.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    run_git(repo, "add", "mixed.txt")
    lines[9] = "worktree line 10"
    (repo / "mixed.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (repo / ":(top)magic.py").write_text("x = 1\n", encoding="utf-8")

    manifest_path, payload_path = tmp_path / "pre-manifest.json", tmp_path / "pre-payload.diff"
    res = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "pre", "0" * 40, "0" * 40, "0" * 64,
        str(manifest_path), str(payload_path),
    )
    assert res.returncode == 0, res.stderr
    by_path = {e["path"]: e for e in json.loads(manifest_path.read_text(encoding="utf-8"))["paths"]}
    assert by_path["mixed.txt"]["line_ranges"] == [[10, 10], [50, 50]]
    assert by_path[":(top)magic.py"]["line_ranges"] == [[1, 1]]
    rendered = payload_path.read_bytes()
    assert b"BEGIN PRE TRACKED CHANGE" in rendered and b"def deny_write" in rendered

    oversized_repo = initialize_repo(tmp_path / "oversized-repo")
    (oversized_repo / "oversized.txt").write_bytes(b"x" * 1_048_577)
    oversized = run_isolated_script(
        MANIFEST_BUILDER, str(oversized_repo), "pre", "0" * 40, "0" * 40, "0" * 64,
        str(tmp_path / "over-m.json"), str(tmp_path / "over-p.diff"),
    )
    assert oversized.returncode == 2
    assert "MANIFEST_BUILD_INVALID" in oversized.stderr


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


def test_range_validator_ignores_external_diff_driver(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "ext-diff-repo")
    remote = initialize_remote(repo)
    base_sha = commit_file(repo, "f.txt", "before\n", message="base")
    publish_branch(repo, base_sha, "main")
    head_sha = commit_file(repo, "f.txt", "after\n", message="head")
    publish_branch(repo, head_sha, "topic")

    sentinel = tmp_path / "ext-diff-ran"
    driver = tmp_path / "ext-diff.sh"
    driver.write_text(f"#!/bin/sh\ntouch '{sentinel}'\nexit 0\n", encoding="utf-8")
    driver.chmod(0o755)
    run_git(repo, "config", "diff.external", str(driver))

    res = _run_range_cli(repo, base_sha, head_sha, remote)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "refs/heads/topic" and not sentinel.exists()


def test_post_manifest_rejects_mismatched_aggregate_digest(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "mismatch-repo")
    base_sha = commit_file(repo, "a.txt", "base\n", message="base")
    head_sha = commit_file(repo, "a.txt", "head\n", message="head")
    manifest_out, payload_out = tmp_path / "manifest.json", tmp_path / "payload.diff"

    res = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "post", base_sha, head_sha, "0" * 64,
        str(manifest_out), str(payload_out),
    )
    assert res.returncode == 2 and "MANIFEST_BUILD_INVALID" in res.stderr
    assert not manifest_out.exists() and not payload_out.exists()


def test_manifest_records_both_paths_on_git_rename_in_post_and_pre(tmp_path: Path) -> None:
    repo = initialize_repo(tmp_path / "rename-repo")
    base_sha = commit_file(repo, "old.txt", "same line 1\nsame line 2\nsame line 3\n", message="base")
    run_git(repo, "mv", "old.txt", "new.txt")
    run_git(repo, "commit", "-m", "rename", "-q")
    head_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()

    full_diff = subprocess.run(
        [resolve_test_git(), "diff", "--binary", "--no-ext-diff", "--no-textconv", f"{base_sha}..{head_sha}"],
        cwd=repo, check=True, capture_output=True,
    ).stdout
    post_m, post_p = tmp_path / "post-m.json", tmp_path / "post-p.diff"
    post_res = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "post", base_sha, head_sha,
        hashlib.sha256(full_diff).hexdigest(), str(post_m), str(post_p),
    )
    assert post_res.returncode == 0, post_res.stderr
    post_paths = [entry["path"] for entry in json.loads(post_m.read_text(encoding="utf-8"))["paths"]]
    assert post_paths == ["new.txt", "old.txt"]

    run_git(repo, "mv", "new.txt", "newer.txt")
    pre_m, pre_p = tmp_path / "pre-m.json", tmp_path / "pre-p.diff"
    pre_res = run_isolated_script(
        MANIFEST_BUILDER, str(repo), "pre", "0" * 40, "0" * 40, "0" * 64, str(pre_m), str(pre_p),
    )
    assert pre_res.returncode == 0, pre_res.stderr
    pre_paths = [entry["path"] for entry in json.loads(pre_m.read_text(encoding="utf-8"))["paths"]]
    assert pre_paths == ["new.txt", "newer.txt"]


def test_range_validator_exits_3_on_remote_readback_failure_and_ignores_poisoned_git_env(
    tmp_path: Path,
) -> None:
    repo = initialize_repo(tmp_path / "err3-repo")
    base_sha = commit_file(repo, "a.txt", "1\n", message="base")
    head_sha = commit_file(repo, "a.txt", "2\n", message="head")
    missing_remote = tmp_path / "missing-remote.git"
    run_git(repo, "remote", "add", "origin", str(missing_remote))

    res = _run_range_cli(repo, base_sha, head_sha, missing_remote)
    assert res.returncode == 3
    assert "readback failed" in res.stderr

    poison_repo = initialize_repo(tmp_path / "poison-other")
    commit_all(poison_repo, "poison")
    real_remote = initialize_remote(repo, remote_name="real")
    run_git(repo, "remote", "set-url", "origin", str(real_remote))
    publish_branch(repo, base_sha, "main")
    publish_branch(repo, head_sha, "topic")
    poisoned = _run_range_cli(
        repo, base_sha, head_sha, real_remote,
        env={"GIT_DIR": str(poison_repo / ".git"), "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "diff.external", "GIT_CONFIG_VALUE_0": "false"},
    )
    assert poisoned.returncode == 0, poisoned.stderr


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
