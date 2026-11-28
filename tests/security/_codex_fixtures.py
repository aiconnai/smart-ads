from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GOVERNANCE_DIR = REPO_ROOT / "tooling" / "governance"
CANONICAL_ORIGIN_URL = "https://github.com/aiconnai/smart-ads.git"
POLICY_FILES: tuple[str, ...] = (
    "docs/adr/ADR-0001-smart-ads-read-gateway.md",
    "GLOSSARY.md",
)
CONTROL_PATHS: tuple[str, ...] = (
    "tooling/governance/codex-gate.sh",
    "tooling/governance/_codex_sys.py",
    "tooling/governance/private_output.py",
    "tooling/governance/build_codex_manifest.py",
    "tooling/governance/write_codex_receipt.py",
    "tooling/governance/build_trusted_policy.py",
    "tooling/governance/validate_codex_range.py",
    "tooling/governance/scan_codex_payload.py",
    "tooling/governance/codex_scan/patterns.py",
    "tooling/governance/codex_scan/syntax.py",
    "tooling/governance/codex_scan/classifiers.py",
    "tooling/governance/codex_scan/matcher.py",
    "tooling/governance/codex-attestation.txt",
)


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


def copy_gate_controls(repository: Path) -> None:
    """Copy all 13 gate control files from the working repository into repository."""
    for relative_path in CONTROL_PATHS:
        source = REPO_ROOT / relative_path
        destination = repository / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)


def copy_policy_files(repository: Path) -> None:
    """Copy clean synthetic protected-base policy files into repository."""
    for relative_path in POLICY_FILES:
        destination = repository / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(f"protected {relative_path}\n", encoding="utf-8")


def pin_test_gate_origin(repository: Path, remote: Path) -> None:
    """Rewrite CANONICAL_ORIGIN_URL inside the temporary repository's codex-gate.sh."""
    gate = repository / "tooling/governance/codex-gate.sh"
    source = gate.read_text(encoding="utf-8")
    updated = source.replace(
        f'CANONICAL_ORIGIN_URL="{CANONICAL_ORIGIN_URL}"',
        f'CANONICAL_ORIGIN_URL="{remote}"',
    )
    gate.write_text(updated, encoding="utf-8")


def install_fake_codex(home_dir: Path, script_body: str) -> Path:
    """Install an executable fake codex binary under <home_dir>/.local/bin/codex."""
    fake_bin = home_dir / ".local" / "bin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    fake_codex = fake_bin / "codex"
    fake_codex.write_text(script_body, encoding="utf-8")
    fake_codex.chmod(0o755)
    return fake_codex


def gate_env(
    home_dir: Path,
    review_dir: Path,
    *,
    date: str = "2099-01-01",
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build an isolated environment mapping for running codex-gate.sh in tests."""
    env = os.environ.copy()
    env.update(
        {
            "HOME": str(home_dir),
            "CODEX_GATE_REVIEW_DIR": str(review_dir),
            "CODEX_GATE_DATE": date,
        }
    )
    if extra:
        env.update(extra)
    return env


def wait_for_pid_exit(pid: int, timeout: float = 3.0) -> bool:
    """Poll until pid has exited or become a Linux /proc zombie, up to timeout seconds."""
    deadline = time.monotonic() + max(0.0, timeout)
    proc_stat = Path(f"/proc/{pid}/stat")
    while time.monotonic() < deadline:
        try:
            waited_pid, _ = os.waitpid(pid, os.WNOHANG)
            if waited_pid == pid:
                return True
        except ChildProcessError:
            pass
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:
            if proc_stat.exists():
                _, sep, rest = proc_stat.read_text(encoding="utf-8", errors="replace").rpartition(")")
                fields = rest.split() if sep else []
                if fields and fields[0] == "Z":
                    return True
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    return False
