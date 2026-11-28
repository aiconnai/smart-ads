from __future__ import annotations

import csv
import errno
import json
import os
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TextIO

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_PRIVATE_DIR_MODE = 0o700
_PRIVATE_FILE_MODE = 0o600


class UnsafeOutputPathError(ValueError):
    """Raised when an output path or directory component violates symlink/path safety."""


def normalize_private_output_path(path: Path) -> Path:
    """Normalize redundant separators without resolving symlinks or exempting root paths."""
    raw = os.fspath(path)
    if not raw or "\x00" in raw:
        raise UnsafeOutputPathError("Output path must be a non-empty path without NUL bytes")
    normalized = os.path.normpath(raw)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return Path(normalized)


def _open_directory_component(name: str, *, dir_fd: int | None) -> int:
    """Open an existing directory component without following symlinks."""
    try:
        if dir_fd is None:
            return os.open(name, _DIR_OPEN_FLAGS)
        return os.open(name, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise UnsafeOutputPathError(f"Refusing unsafe directory component: {name}") from exc


def _open_or_create_subdir(parent_fd: int, part: str, *, create: bool) -> tuple[int, bool]:
    """Open a single subdirectory under parent_fd, optionally creating it with 0o700."""
    try:
        return _open_directory_component(part, dir_fd=parent_fd), False
    except UnsafeOutputPathError as exc:
        cause = exc.__cause__
        if not create or not isinstance(cause, FileNotFoundError):
            raise
    try:
        os.mkdir(part, _PRIVATE_DIR_MODE, dir_fd=parent_fd)
        created = True
    except FileExistsError:
        created = False
    except OSError as exc:
        raise UnsafeOutputPathError(f"Unable to create private directory: {part}") from exc
    child_fd = _open_directory_component(part, dir_fd=parent_fd)
    if created:
        try:
            os.fchmod(child_fd, _PRIVATE_DIR_MODE)
        except BaseException:
            os.close(child_fd)
            raise
    return child_fd, created


def _walk_directory_fd(path: Path, *, create: bool, enforce_mode: bool) -> int:
    """Walk directory components from anchor with O_NOFOLLOW and return an open dir_fd."""
    normalized = normalize_private_output_path(path)
    if normalized.is_absolute():
        current_fd = _open_directory_component(normalized.anchor, dir_fd=None)
        parts = [part for part in normalized.parts[1:] if part not in ("", ".")]
    else:
        current_fd = _open_directory_component(".", dir_fd=None)
        parts = [part for part in normalized.parts if part not in ("", ".")]
    try:
        last_chmod_eligible = False
        for part in parts:
            if part == "..":
                next_fd = _open_directory_component(part, dir_fd=current_fd)
                last_chmod_eligible = False
            else:
                next_fd, _ = _open_or_create_subdir(current_fd, part, create=create)
                last_chmod_eligible = True
            os.close(current_fd)
            current_fd = next_fd
        if enforce_mode and last_chmod_eligible:
            os.fchmod(current_fd, _PRIVATE_DIR_MODE)
        return current_fd
    except BaseException:
        os.close(current_fd)
        raise


def ensure_private_directory(path: Path) -> int:
    """Ensure path exists as a non-symlink 0o700 directory and return its open dir_fd."""
    return _walk_directory_fd(path, create=True, enforce_mode=True)


def _validate_target_file_path(path: Path) -> tuple[Path, str]:
    """Validate that path names a concrete file and return (normalized_path, filename)."""
    raw = os.fspath(path)
    if not raw or "\x00" in raw or raw in (".", "..") or raw.endswith(("/", "/.", "/..")):
        raise UnsafeOutputPathError("Output path must name a target file")
    normalized = normalize_private_output_path(path)
    filename = normalized.name
    if filename in ("", ".", ".."):
        raise UnsafeOutputPathError("Output path must name a target file")
    return normalized, filename


def _reject_unsafe_target(dir_fd: int, filename: str) -> None:
    """Reject symlink or non-regular existing targets in dir_fd without following links."""
    try:
        target_stat = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise UnsafeOutputPathError(f"Unable to inspect output target: {filename}") from exc
    if stat.S_ISLNK(target_stat.st_mode) or not stat.S_ISREG(target_stat.st_mode):
        raise UnsafeOutputPathError(f"Refusing unsafe output target: {filename}")


def _write_temp_and_replace(
    dir_fd: int,
    filename: str,
    render_fn: Callable[[TextIO], None],
) -> None:
    """Create a 0o600 temp file in dir_fd, render UTF-8 content, and replace atomically."""
    tmp_name = f".{filename}.tmp.{os.getpid()}.{os.urandom(8).hex()}"
    file_fd = os.open(tmp_name, _FILE_OPEN_FLAGS, _PRIVATE_FILE_MODE, dir_fd=dir_fd)
    fd_owned = True
    handle: TextIO | None = None
    replaced = False
    try:
        os.fchmod(file_fd, _PRIVATE_FILE_MODE)
        handle = os.fdopen(file_fd, "w", encoding="utf-8", newline="")
        fd_owned = False
        render_fn(handle)
        handle.flush()
        os.fsync(handle.fileno())
        closing_handle = handle
        handle = None
        closing_handle.close()
        _reject_unsafe_target(dir_fd, filename)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
    finally:
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass
        elif fd_owned:
            try:
                os.close(file_fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    pass
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass


def write_private_text(
    path: Path,
    render_fn: Callable[[TextIO], None],
    *,
    private_parent: bool = True,
) -> Path:
    """Write UTF-8 text atomically to a 0o600 file inside an O_NOFOLLOW parent dir_fd."""
    normalized, filename = _validate_target_file_path(path)
    if private_parent:
        dir_fd = ensure_private_directory(normalized.parent)
    else:
        dir_fd = _walk_directory_fd(normalized.parent, create=False, enforce_mode=False)
    try:
        _reject_unsafe_target(dir_fd, filename)
        _write_temp_and_replace(dir_fd, filename, render_fn)
        return normalized
    finally:
        os.close(dir_fd)


def write_private_csv(
    path: Path,
    rows: Sequence[Mapping[str, object]],
    *,
    private_parent: bool = True,
) -> Path:
    """Write rows atomically as UTF-8 CSV with private permissions."""
    fieldnames: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row:
            key_str = str(key)
            if key_str not in seen:
                seen.add(key_str)
                fieldnames.append(key_str)

    def _render(handle: TextIO) -> None:
        if not fieldnames:
            return
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return write_private_text(path, _render, private_parent=private_parent)


def write_private_json(
    path: Path,
    payload: object,
    *,
    private_parent: bool = True,
) -> Path:
    """Write payload atomically as UTF-8 JSON with private permissions."""

    def _render(handle: TextIO) -> None:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    return write_private_text(path, _render, private_parent=private_parent)


def write_private_html(
    path: Path,
    html_text: str,
    *,
    private_parent: bool = True,
) -> Path:
    """Write HTML text atomically as UTF-8 with private permissions."""
    if not isinstance(html_text, str):
        raise TypeError("html_text must be a str")

    def _render(handle: TextIO) -> None:
        handle.write(html_text)

    return write_private_text(path, _render, private_parent=private_parent)
