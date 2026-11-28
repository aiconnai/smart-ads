from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GOVERNANCE_DIR = REPO_ROOT / "tooling" / "governance"


def resolve_test_git() -> str:
    """Return a working system git executable for hermetic test setup."""
    for candidate in ("/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"):
        path = Path(candidate)
        if path.exists() and os.access(path, os.X_OK):
            return candidate
    found = shutil.which("git")
    if found is None:
        raise RuntimeError("git executable not found for tests")
    return found


def resolve_test_python312_plus() -> str:
    """Return a system python3 >= 3.12 executable outside the virtualenv for -I tests."""
    for prefix in ("/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"):
        for name in ("python3", "python3.12", "python3.13", "python3.14"):
            candidate = Path(prefix) / name
            if not candidate.exists() or not os.access(candidate, os.X_OK):
                continue
            probe = subprocess.run(
                [str(candidate), "-I", "-c", "import sys; print(sys.version_info >= (3, 12))"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if probe.returncode == 0 and probe.stdout.strip() == "True":
                return str(candidate)
    raise RuntimeError("No system python3 >= 3.12 found under trusted prefixes")


def run_git(
    repository: Path,
    *args: str,
    env: Mapping[str, str] | None = None,
    literal_pathspecs: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run git inside repository with deterministic test environment."""
    git_bin = resolve_test_git()
    cmd = [git_bin, "-C", str(repository)]
    if literal_pathspecs:
        cmd.append("--literal-pathspecs")
    cmd.extend(args)
    return subprocess.run(
        cmd,
        env=dict(env) if env is not None else None,
        check=True,
        capture_output=True,
        text=True,
    )


def initialize_repo(
    repository: Path,
    *,
    user_name: str = "Gate Test",
    user_email: str = "gate@example.test",
) -> Path:
    """Create and initialize a hermetic local git repository."""
    repository.mkdir(parents=True, exist_ok=True)
    run_git(repository, "init", "-q")
    run_git(repository, "config", "user.name", user_name)
    run_git(repository, "config", "user.email", user_email)
    return repository


def commit_all(repository: Path, message: str = "commit") -> str:
    """Stage all changes (allowing empty) and return the new HEAD SHA."""
    run_git(repository, "add", "-A")
    run_git(repository, "commit", "--allow-empty", "-m", message, "-q")
    return run_git(repository, "rev-parse", "HEAD").stdout.strip()


def commit_file(
    repository: Path,
    relative_path: str,
    content: str | bytes,
    *,
    message: str = "commit file",
    literal_pathspecs: bool = True,
) -> str:
    """Write a single repository-relative file, stage it literally, and commit."""
    target = repository / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    run_git(repository, "add", "--", relative_path, literal_pathspecs=literal_pathspecs)
    run_git(repository, "commit", "-m", message, "-q")
    return run_git(repository, "rev-parse", "HEAD").stdout.strip()


def initialize_remote(repository: Path, remote_name: str = "origin") -> Path:
    """Create a bare local git remote and attach it to repository."""
    remote = repository.parent / f"{repository.name}-remote.git"
    subprocess.run(
        [resolve_test_git(), "init", "--bare", "-q", str(remote)],
        check=True,
        capture_output=True,
        text=True,
    )
    run_git(repository, "remote", "add", remote_name, str(remote))
    return remote


def publish_branch(
    repository: Path,
    commit_sha: str,
    branch: str,
    *,
    remote_name: str = "origin",
) -> None:
    """Push commit_sha to refs/heads/<branch> on the local bare remote."""
    run_git(repository, "push", "-q", remote_name, f"{commit_sha}:refs/heads/{branch}")


def update_ref(repository: Path, ref: str, commit_sha: str) -> None:
    """Force-update a local git ref."""
    run_git(repository, "update-ref", ref, commit_sha)


def run_isolated_script(
    script_path: Path,
    *args: str,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    python_bin: str | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    """Execute a governance Python script under python3 -I."""
    interpreter = python_bin or resolve_test_python312_plus()
    return subprocess.run(
        [interpreter, "-I", str(script_path), *args],
        cwd=cwd,
        env=dict(env) if env is not None else None,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
