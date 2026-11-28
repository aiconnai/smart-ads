from __future__ import annotations

import importlib.util
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType


def _load_codex_sys(anchor_file: Path) -> ModuleType:
    """Load sibling _codex_sys.py via O_NOFOLLOW without mutating sys.path."""
    parent = anchor_file.resolve().parent
    target = parent / "_codex_sys.py"
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    file_fd: int | None = None
    try:
        file_fd = os.open("_codex_sys.py", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ImportError("_codex_sys.py must be a regular file")
        name = f"{__package__}._codex_sys" if __package__ else "_codex_sys"
        existing = sys.modules.get(name)
        if existing is not None and getattr(existing, "__file__", None) == str(target):
            return existing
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

PROTECTED_REF = "refs/heads/main"
CANDIDATE_NAMESPACE = "refs/heads/"
REMOTE_READ_TIMEOUT_SECONDS = 60.0
REMOTE_KILL_GRACE_SECONDS = 5.0


def _git(repository: Path, *args: str) -> str:
    """Run git in repository with replacement objects disabled."""
    git_bin = _codex_sys.resolve_system_git()
    return subprocess.check_output(
        [git_bin, "-C", str(repository), *args],
        env=_codex_sys.clean_git_env(),
        text=True,
    ).strip()


def _isolated_remote_env() -> dict[str, str]:
    """Build a minimal non-interactive environment for authoritative git ls-remote."""
    try:
        account_home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        account_home = "/"
    false_bin = "/usr/bin/false" if Path("/usr/bin/false").exists() else "/bin/false"
    return {
        "PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": account_home,
        "XDG_CONFIG_HOME": str(Path(account_home) / ".config"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": false_bin,
        "SSH_ASKPASS": false_bin,
        "GIT_NO_REPLACE_OBJECTS": "1",
    }


def _remote_refs(repository: Path, expected_origin_url: str) -> dict[str, str]:
    """Read authoritative refs/heads/* from origin under a bounded process group."""
    actual_origin_url = _git(repository, "remote", "get-url", "origin")
    if actual_origin_url != expected_origin_url:
        raise ValueError("origin URL does not match the protected repository")
    git_bin = _codex_sys.resolve_system_git()
    try:
        returncode, raw_output = _codex_sys.run_bounded_process_group(
            [git_bin, "ls-remote", "--refs", expected_origin_url, "refs/heads/*"],
            timeout_seconds=REMOTE_READ_TIMEOUT_SECONDS,
            grace_seconds=REMOTE_KILL_GRACE_SECONDS,
            cwd="/",
            env=_isolated_remote_env(),
            stdout_pipe=True,
            devnull_stderr=True,
        )
    except TimeoutError as error:
        if "survived" in str(error):
            raise RuntimeError("authoritative origin process group survived timeout") from error
        raise RuntimeError("authoritative origin readback timed out") from error
    if returncode != 0:
        raise RuntimeError("authoritative origin readback failed")
    refs: dict[str, str] = {}
    for line in raw_output.decode("utf-8", "replace").splitlines():
        fields = line.split("\t", 1)
        if len(fields) != 2 or fields[1] in refs:
            raise ValueError("invalid authoritative origin readback")
        refs[fields[1]] = fields[0]
    return refs


def _assert_non_empty_diff(repository: Path, base_sha: str, head_sha: str) -> None:
    """Verify base_sha..head_sha produces a non-empty diff ignoring external drivers."""
    git_bin = _codex_sys.resolve_system_git()
    diff_result = subprocess.run(
        [
            git_bin,
            "-C",
            str(repository),
            "diff",
            "--quiet",
            "--no-ext-diff",
            "--no-textconv",
            f"{base_sha}..{head_sha}",
        ],
        check=False,
        env=_codex_sys.clean_git_env(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if diff_result.returncode == 0:
        raise ValueError("post range must contain a non-empty diff")
    if diff_result.returncode != 1:
        raise ValueError("post range diff could not be resolved")


def validate_range(
    repository: Path,
    base_sha: str,
    head_sha: str,
    expected_origin_url: str,
) -> str:
    """Validate base..head against origin/main, ancestry, non-empty diff, and published branch."""
    remote_refs = _remote_refs(repository, expected_origin_url)
    try:
        protected_sha = remote_refs[PROTECTED_REF]
    except KeyError as error:
        raise ValueError("protected origin/main ref is unavailable") from error
    if base_sha != protected_sha:
        raise ValueError("range base does not match protected origin/main")
    if base_sha == head_sha:
        raise ValueError("post range must be non-empty")

    try:
        merge_base = _git(repository, "merge-base", base_sha, head_sha)
    except subprocess.CalledProcessError as error:
        raise ValueError("candidate is unrelated to protected origin/main") from error
    if merge_base != base_sha:
        raise ValueError("candidate is not based on protected origin/main")

    _assert_non_empty_diff(repository, base_sha, head_sha)

    candidate_refs = sorted(
        ref
        for ref, sha in remote_refs.items()
        if ref.startswith(CANDIDATE_NAMESPACE) and ref != PROTECTED_REF and sha == head_sha
    )
    if not candidate_refs:
        raise ValueError("candidate head is not published under origin")
    return candidate_refs[0]


def main() -> int:
    """CLI entrypoint for Codex post-review range validation."""
    if len(sys.argv) != 5:
        print("invalid range validator arguments", file=sys.stderr)
        return 2
    try:
        candidate_ref = validate_range(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])
    except RuntimeError as error:
        print(str(error), file=sys.stderr)
        return 3
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(candidate_ref)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
