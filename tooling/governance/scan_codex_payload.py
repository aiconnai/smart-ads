from __future__ import annotations

import importlib.util
import os
import stat
import sys
from pathlib import Path
from types import ModuleType


def _load_codex_sys(anchor_file: Path) -> ModuleType:
    """Load sibling _codex_sys.py via O_NOFOLLOW without mutating sys.path."""
    parent = anchor_file.resolve().parent
    target = parent / "_codex_sys.py"
    name = f"{__package__}._codex_sys" if __package__ else "_codex_sys"
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(target):
        return existing
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    file_fd: int | None = None
    try:
        file_fd = os.open("_codex_sys.py", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ImportError("_codex_sys.py must be a regular file")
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


_ALLOWED_SCANNER_MODULES = ("patterns", "syntax", "classifiers", "matcher")
_codex_sys = _load_codex_sys(Path(__file__))


def _load_scanner_module(name: str) -> ModuleType:
    """Load an allowlisted codex_scan module under python3 -I via O_NOFOLLOW."""
    if name not in _ALLOWED_SCANNER_MODULES:
        raise ImportError(f"Disallowed scanner module: {name}")
    mod_name = f"{__package__}.codex_scan.{name}" if __package__ else f"_codex_scan_{name}"
    return _codex_sys.load_sibling_module(
        Path(__file__),
        ("codex_scan", f"{name}.py"),
        mod_name,
    )


for _module_name in _ALLOWED_SCANNER_MODULES:
    _loaded = _load_scanner_module(_module_name)
_matcher = _loaded


def scan(manifest_path: Path | None, payload_path: Path) -> str | None:
    """Scan an optional manifest and payload file, returning a reason code or None."""
    return _matcher.scan_payload(manifest_path, payload_path)


def main() -> int:
    """CLI entrypoint for Codex payload scanning."""
    if len(sys.argv) != 3:
        print(
            "usage: scan_codex_payload.py <manifest> <payload> | --content-only <payload>",
            file=sys.stderr,
        )
        return 2
    try:
        manifest_path = None if sys.argv[1] == "--content-only" else Path(sys.argv[1])
        reason = scan(manifest_path, Path(sys.argv[2]))
    except (OSError, ValueError):
        print("PAYLOAD_SCAN_INVALID", file=sys.stderr)
        return 2
    if reason is not None:
        print(reason, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
