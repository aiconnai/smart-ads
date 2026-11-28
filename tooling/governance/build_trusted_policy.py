from __future__ import annotations

import importlib.util
import json
import os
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
_private_output = _codex_sys.load_sibling_module(
    Path(__file__),
    ("private_output.py",),
    f"{__package__}.private_output" if __package__ else "_private_output",
)


def _validate_policy_paths(policy_paths: tuple[str, ...]) -> None:
    """Ensure policy_paths is non-empty, unique, relative, and free of traversal components."""
    if not policy_paths or len(set(policy_paths)) != len(policy_paths):
        raise ValueError("invalid policy path list")
    for relative_path in policy_paths:
        if not relative_path or "\x00" in relative_path:
            raise ValueError("invalid policy path")
        path = Path(relative_path)
        if path.is_absolute() or any(
            component in {"", ".", ".."} for component in relative_path.split("/")
        ):
            raise ValueError("invalid policy path")


def _write_bytes_nofollow(target: Path, content: bytes) -> None:
    """Write content to target inside an O_NOFOLLOW private directory without following symlinks."""
    normalized = _private_output.normalize_private_output_path(target)
    if normalized.name in {"", ".", ".."}:
        raise ValueError("invalid policy output path")
    dir_fd = _private_output.ensure_private_directory(normalized.parent)
    try:
        _private_output._reject_unsafe_target(dir_fd, normalized.name)
        file_fd = os.open(
            normalized.name,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=dir_fd,
        )
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise ValueError("Refusing non-regular policy output target")
            os.fchmod(file_fd, 0o600)
            with os.fdopen(file_fd, "wb", closefd=False) as handle:
                handle.write(content)
        finally:
            os.close(file_fd)
    finally:
        os.close(dir_fd)


def build_policy_bundle(
    repository: Path,
    base_sha: str,
    destination: Path,
    policy_paths: tuple[str, ...],
) -> dict[str, object]:
    """Materialize trusted policy blobs from base_sha and return their manifest dictionary."""
    _validate_policy_paths(policy_paths)
    git_bin = _codex_sys.resolve_system_git()
    environment = _codex_sys.clean_git_env()
    files: list[dict[str, str]] = []
    for relative_path in policy_paths:
        content = subprocess.check_output(
            [git_bin, "-C", str(repository), "show", f"{base_sha}:{relative_path}"],
            env=environment,
        )
        _write_bytes_nofollow(destination / relative_path, content)
        files.append(
            {
                "path": relative_path,
                "blob_sha256": _codex_sys.sha256_bytes(content),
            }
        )
    policy_digest = _codex_sys.sha256_bytes(
        json.dumps(files, ensure_ascii=True, sort_keys=True).encode("utf-8")
    )
    return {"base_sha": base_sha, "policy_sha256": policy_digest, "files": files}


def main() -> int:
    """CLI entrypoint for materializing a protected-base policy bundle."""
    if len(sys.argv) < 6:
        print(
            "usage: build_trusted_policy.py <repo> <base-sha> <destination> "
            "<manifest> <policy-path>...",
            file=sys.stderr,
        )
        return 2
    repository, base_sha, destination, manifest_path, *policy_paths = sys.argv[1:]
    try:
        manifest = build_policy_bundle(
            Path(repository),
            base_sha,
            Path(destination),
            tuple(policy_paths),
        )
        _write_bytes_nofollow(
            Path(manifest_path),
            (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8"),
        )
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(manifest["policy_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
