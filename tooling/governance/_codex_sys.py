from __future__ import annotations

import hashlib
import importlib.util
import os
import pwd
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from types import ModuleType

TRUSTED_SYSTEM_PREFIXES: tuple[str, ...] = (
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/usr/bin",
    "/bin",
)
_TRUSTED_ROOTS: dict[str, str] = {
    "/usr/local/bin": "/usr/local",
    "/opt/homebrew/bin": "/opt/homebrew",
    "/usr/bin": "/usr",
    "/bin": "/bin",
}
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW


def _is_trusted_regular_executable(path: Path) -> bool:
    """Return True if path itself is a regular, non-symlink executable file."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and os.access(path, os.X_OK)


def _trusted_symlink_target(candidate: Path, trusted_root: Path) -> Path | None:
    """Resolve a symlink only if its target stays a regular executable inside trusted_root."""
    try:
        info = os.lstat(candidate)
    except OSError:
        return None
    if not stat.S_ISLNK(info.st_mode):
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_relative_to(trusted_root):
        return None
    if not _is_trusted_regular_executable(resolved):
        return None
    return resolved


def _probe_trusted_binary(
    names: tuple[str, ...],
    validator: Callable[[str], bool] | None = None,
) -> str | None:
    """Locate a verified executable under TRUSTED_SYSTEM_PREFIXES without using caller PATH."""
    for allow_symlinks in (False, True):
        for prefix in TRUSTED_SYSTEM_PREFIXES:
            prefix_path = Path(prefix)
            try:
                prefix_stat = os.lstat(prefix_path)
            except OSError:
                continue
            if not stat.S_ISDIR(prefix_stat.st_mode):
                continue
            trusted_root = Path(_TRUSTED_ROOTS.get(prefix, prefix)).resolve()
            for name in names:
                candidate = prefix_path / name
                resolved: Path | None = None
                if not allow_symlinks and _is_trusted_regular_executable(candidate):
                    resolved = candidate
                elif allow_symlinks:
                    resolved = _trusted_symlink_target(candidate, trusted_root)
                if resolved is not None and (validator is None or validator(str(resolved))):
                    return str(resolved)
    return None


def clean_git_env() -> dict[str, str]:
    """Return os.environ stripped of inherited GIT_* overrides with GIT_NO_REPLACE_OBJECTS=1."""
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("GIT_")
    } | {"GIT_NO_REPLACE_OBJECTS": "1"}


def isolated_remote_env() -> dict[str, str]:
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


def resolve_system_git() -> str:
    """Return a verified regular executable git path under TRUSTED_SYSTEM_PREFIXES."""
    resolved = _probe_trusted_binary(("git",))
    if resolved is None:
        raise RuntimeError("No verified system git executable found under trusted prefixes")
    return resolved


def _python_meets_min_version(executable: str, min_version: tuple[int, int]) -> bool:
    """Verify executable supports -I and meets min_version."""
    try:
        code, stdout = run_bounded_process_group(
            [
                executable,
                "-I",
                "-c",
                "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')",
            ],
            timeout_seconds=5.0,
            grace_seconds=1.0,
            cwd="/",
            env={"PATH": "/usr/bin:/bin"},
            stdout_pipe=True,
            devnull_stderr=True,
        )
    except (OSError, TimeoutError):
        return False
    if code != 0:
        return False
    parts = stdout.decode("ascii", "ignore").strip().split(".", 1)
    if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
        return False
    return (int(parts[0]), int(parts[1])) >= min_version


def resolve_system_python(*, min_version: tuple[int, int] = (3, 12)) -> str:
    """Return a verified python3 >= min_version executable under TRUSTED_SYSTEM_PREFIXES."""
    names = ("python3", "python3.12", "python3.13", "python3.14")
    resolved = _probe_trusted_binary(
        names,
        validator=lambda path: _python_meets_min_version(path, min_version),
    )
    if resolved is None:
        raise RuntimeError("No verified system python3 meeting min_version found")
    return resolved


def _open_module_fd(root_dir: Path, relative_parts: tuple[str, ...]) -> int:
    """Walk relative_parts under root_dir with O_NOFOLLOW and return the regular file fd."""
    current_fd = os.open(root_dir, _DIR_OPEN_FLAGS)
    file_fd: int | None = None
    try:
        for component in relative_parts[:-1]:
            next_fd = os.open(component, _DIR_OPEN_FLAGS, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        file_fd = os.open(relative_parts[-1], _FILE_OPEN_FLAGS, dir_fd=current_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ImportError(f"Target module is not a regular file: {relative_parts[-1]}")
        return file_fd
    except BaseException:
        if file_fd is not None:
            os.close(file_fd)
        raise
    finally:
        os.close(current_fd)


def load_sibling_module(
    anchor_file: Path,
    relative_parts: tuple[str, ...],
    module_name: str,
) -> ModuleType:
    """Load a sibling Python module using O_NOFOLLOW without mutating sys.path."""
    if not relative_parts or any(
        not part or part in {".", ".."} or "/" in part or "\x00" in part
        for part in relative_parts
    ):
        raise ValueError("relative_parts must name a safe relative module path")
    root_dir = Path(anchor_file).resolve().parent
    target_path = root_dir.joinpath(*relative_parts)
    file_fd = _open_module_fd(root_dir, relative_parts)
    try:
        existing = sys.modules.get(module_name)
        if existing is not None and getattr(existing, "__file__", None) == str(target_path):
            return existing
        spec = importlib.util.spec_from_file_location(module_name, target_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to create module spec for {target_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(module_name, None)
            raise
        return module
    finally:
        os.close(file_fd)


def _has_live_linux_pgid_member(pgid: int) -> bool | None:
    """Inspect /proc/<pid>/stat on Linux to ignore zombie-only process groups."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return None
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            _, sep, rest = stat_text.rpartition(")")
            fields = rest.split() if sep else []
            if len(fields) >= 3 and int(fields[2]) == pgid and fields[0] != "Z":
                return True
        except (OSError, ValueError):
            continue
    return False


def _process_group_exists(pgid: int) -> bool:
    """Return True if any process remains in process group pgid."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    live = _has_live_linux_pgid_member(pgid)
    return live if live is not None else True


def _wait_for_process_group_exit(process: subprocess.Popen[bytes], timeout: float) -> bool:
    """Poll process and its process group until exit or timeout expires."""
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        process.poll()
        if not _process_group_exists(process.pid):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.05, remaining))


def _stop_process_group(process: subprocess.Popen[bytes], grace_seconds: float) -> bool:
    """Terminate a process group with SIGTERM followed by SIGKILL after grace_seconds."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    if not _wait_for_process_group_exit(process, grace_seconds):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if not _wait_for_process_group_exit(process, grace_seconds):
            return False
    if process.poll() is None:
        process.wait()
    return True


def run_bounded_process_group(
    cmd: Sequence[str],
    *,
    timeout_seconds: float,
    grace_seconds: float,
    cwd: str | Path = "/",
    env: Mapping[str, str] | None = None,
    stdout_pipe: bool = False,
    devnull_stderr: bool = True,
) -> tuple[int, bytes]:
    """Run cmd in a new session/process group with bounded timeout and SIGTERM->SIGKILL cleanup."""
    process = subprocess.Popen(
        list(cmd),
        cwd=str(cwd),
        env=dict(env) if env is not None else None,
        stdout=subprocess.PIPE if stdout_pipe else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL if devnull_stderr else subprocess.PIPE,
        start_new_session=True,
    )
    try:
        try:
            output, _ = process.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as error:
            if not _stop_process_group(process, grace_seconds):
                raise TimeoutError("process group survived timeout") from error
            raise TimeoutError("process group timed out") from error
        returncode = process.returncode
        if _process_group_exists(process.pid) and not _stop_process_group(process, grace_seconds):
            raise TimeoutError("process group survived completion")
        return returncode, output or b""
    finally:
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()


def _stop_or_raise(process: subprocess.Popen[bytes], grace_seconds: float) -> None:
    """Stop the process group, raising RuntimeError if it survives SIGKILL."""
    if not _stop_process_group(process, grace_seconds):
        raise RuntimeError("reviewer process group survived SIGKILL")


def run_inherited_with_timeout(
    cmd: Sequence[str],
    *,
    limit_seconds: int,
    grace_seconds: int,
) -> int:
    """Run cmd with inherited stdio in its own process group under a wall-clock limit.

    Returns the child's exit status, 124 on timeout. SIGINT/SIGTERM received by the
    caller tear down the whole child group and exit with 128 + signal number.
    """
    active: list[subprocess.Popen[bytes]] = []
    stopping = False

    def forward_signal(signal_number: int, _frame: object) -> None:
        nonlocal stopping
        if stopping:
            return
        stopping = True
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, signal.SIG_IGN)
        if active:
            _stop_or_raise(active[0], grace_seconds)
        raise SystemExit(128 + signal_number)

    previous = {
        signum: signal.signal(signum, forward_signal)
        for signum in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        process = subprocess.Popen(list(cmd), start_new_session=True)
        active.append(process)
        try:
            returncode = process.wait(timeout=limit_seconds)
        except subprocess.TimeoutExpired:
            _stop_or_raise(process, grace_seconds)
            return 124
        if _process_group_exists(process.pid):
            _stop_or_raise(process, grace_seconds)
        return returncode
    finally:
        for signum, handler in previous.items():
            if handler is not None:
                signal.signal(signum, handler)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a regular non-symlink file."""
    file_fd = os.open(path, _FILE_OPEN_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ValueError(f"Not a regular file: {path}")
        digest = hashlib.sha256()
        with os.fdopen(file_fd, "rb", closefd=False) as handle:
            while chunk := handle.read(65_536):
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(file_fd)


def _parse_run_timeout_args(argv: Sequence[str]) -> tuple[int, int, list[str]] | None:
    """Parse `run-timeout <limit> <grace> <cmd...>`; return None when invalid."""
    if len(argv) < 5 or argv[1] != "run-timeout":
        return None
    try:
        limit_seconds, grace_seconds = int(argv[2]), int(argv[3])
    except ValueError:
        return None
    if limit_seconds < 1 or grace_seconds < 1:
        return None
    return limit_seconds, grace_seconds, list(argv[4:])


def main() -> int:
    """CLI entrypoint: run-timeout <limit_seconds> <grace_seconds> <cmd...>."""
    parsed = _parse_run_timeout_args(sys.argv)
    if parsed is None:
        print("invalid process helper arguments", file=sys.stderr)
        return 125
    limit_seconds, grace_seconds, cmd = parsed
    try:
        return run_inherited_with_timeout(
            cmd, limit_seconds=limit_seconds, grace_seconds=grace_seconds
        )
    except (OSError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 125


if __name__ == "__main__":
    raise SystemExit(main())
