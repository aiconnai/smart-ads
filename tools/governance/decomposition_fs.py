"""Low-level dirfd, O_NOFOLLOW, clock, and scalar boundary primitives for Subprojeto 11."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import stat
import sys
from typing import Any, Final
import unicodedata
import uuid

from tools.governance import p1
from tools.governance.decomposition_runtime import (
    INTEGRITY, ClockInterval, exact_fields, public_key, require, validity,
)
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, timestamp, validate_locator

MAX_JCS_SAFE_INT: Final[int] = (1 << 53) - 1
MIN_JCS_SAFE_INT: Final[int] = -MAX_JCS_SAFE_INT
_MAX_CLOCK_SKEW_SECONDS: Final[int] = 86_400
_MACOS_ROOT_SYMLINKS: Final[frozenset[str]] = frozenset({"var", "tmp", "etc"})
# Matched inside the lowercased alphanumeric form, so snake_case, kebab-case and camelCase spellings are equivalent.
_FORBIDDEN_KEY_MARKERS: Final[tuple[str, ...]] = ("privatekey", "secretkey", "signingkey", "signerkeypem", "privpem")


def safe_int(value: object, minimum: int = 1, maximum: int = MAX_JCS_SAFE_INT, *, label: str = "integer") -> int:
    """Validate an exact non-bool integer within `[minimum, maximum]`."""
    if type(value) is not int or not (minimum <= value <= maximum):
        raise ValueError(f"{label}: expected integer in [{minimum}, {maximum}]")
    return value


def check_jcs_safe_ints(value: object, *, label: str = "envelope") -> None:
    """Recursively enforce RFC 8785 I-JSON safe integer bounds `[-2^53+1, 2^53-1]`."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if type(value) is int:
        if not (MIN_JCS_SAFE_INT <= value <= MAX_JCS_SAFE_INT):
            raise ValueError(f"{label}: integer {value} outside I-JSON safe range")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            check_jcs_safe_ints(item, label=f"{label}[{idx}]")
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if type(k) is not str:
                raise ValueError(f"{label}: object keys must be str")
            check_jcs_safe_ints(v, label=f"{label}.{k}")


def validate_strict_str(value: object, *, field_name: str = "str") -> str:
    """Require `type(value) is str` matching `effects._strict_str`."""
    if type(value) is not str:
        raise ValueError(f"{field_name}: expected str, got {type(value).__name__}")
    return value


def validate_strict_id(value: object, *, field_name: str = "id") -> str:
    """Validate a strict NFC identifier matching `effects._strict_id` grammar."""
    checked = validate_strict_str(value, field_name=field_name)
    if not checked or "\x00" in checked or checked != checked.strip():
        raise ValueError(f"{field_name}: expected non-empty stripped string without NUL")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in checked):
        raise ValueError(f"{field_name}: lone UTF-16 surrogates are forbidden")
    if not unicodedata.is_normalized("NFC", checked):
        raise ValueError(f"{field_name}: string must be normalized to Unicode NFC")
    if any(unicodedata.category(ch) == "Cc" or ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in checked):
        raise ValueError(f"{field_name}: control characters are forbidden")
    return checked


def validate_utc_second_timestamp(value: object, *, label: str = "timestamp") -> str:
    """Validate whole-second UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`."""
    try:
        timestamp(value)
    except ValueError as exc:
        raise ValueError(f"{label}: {exc}") from exc
    return str(value)


def reject_private_key_fields(obj: object, *, label: str = "params") -> None:
    """Recursively reject private-key fields or PEM private-key material, never echoing the material itself."""
    if isinstance(obj, Mapping):
        for key, val in obj.items():
            reject_private_key_fields(str(key), label=label)  # a PEM used as a member name must never be echoed
            compact = "".join(ch for ch in str(key).lower() if ch.isalnum())
            if any(marker in compact for marker in _FORBIDDEN_KEY_MARKERS):
                raise ValueError(f"{label}: private key field {key!r} is forbidden")
            reject_private_key_fields(val, label=f"{label}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            reject_private_key_fields(item, label=f"{label}[{idx}]")
    elif isinstance(obj, str) and "PRIVATE KEY" in obj.upper() and "BEGIN " in obj.upper():
        raise ValueError(f"{label}: private key material is forbidden")


def coerce_nofollow_path_str(raw_path: str | Path, *, label: str = "path") -> str:
    """Validate non-empty path input without NUL or `..` traversal segments."""
    if isinstance(raw_path, Path):
        raw_str = str(raw_path)
    elif type(raw_path) is str:
        raw_str = raw_path
    else:
        raise ValueError(f"{label}: expected str or Path, got {type(raw_path).__name__}")
    if not raw_str.strip() or raw_str != raw_str.strip() or "\x00" in raw_str:
        raise ValueError(f"{label}: expected non-empty stripped path without NUL")
    if ".." in raw_str.split("/") or "\\" in raw_str:
        raise ValueError(f"{label}: '..' or backslash path segment is forbidden")
    return raw_str


def _normalize_abs_parts(raw_str: str, *, label: str) -> list[str]:
    if os.path.isabs(raw_str):
        parts = [p for p in raw_str.split("/") if p not in ("", ".")]
    else:
        cwd_parts = [p for p in os.getcwd().split("/") if p]
        parts = cwd_parts + [p for p in raw_str.split("/") if p not in ("", ".")]
    if sys.platform == "darwin" and parts and parts[0] in _MACOS_ROOT_SYMLINKS:
        root_link = "/" + parts[0]
        try:
            st = os.lstat(root_link)
        except OSError as exc:
            raise ValueError(f"{label}: lstat failed on {root_link}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid != 0 or os.readlink(root_link) != f"private/{parts[0]}":
                raise ValueError(f"{label}: unexpected root symlink at {root_link}")
            parts = ["private", *parts]
    return parts


def _assert_fd_not_protected(fd: int, protected_ids: Mapping[tuple[int, int], str] | None) -> None:
    if not protected_ids:
        return
    st = os.fstat(fd)
    lbl = protected_ids.get((st.st_dev, st.st_ino))
    if lbl is not None:
        raise ValueError(f"out: writing inside protected {lbl} is forbidden")


def open_dir_nofollow(
    raw_path: str | Path, *, create: bool = False, mode: int = 0o755,
    label: str = "dir", protected_ids: Mapping[tuple[int, int], str] | None = None,
) -> int:
    """Open `raw_path` segment-by-segment using `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`."""
    parts = _normalize_abs_parts(coerce_nofollow_path_str(raw_path, label=label), label=label)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _assert_fd_not_protected(cur_fd, protected_ids)
        for seg in parts:
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                if not create:
                    raise ValueError(f"{label}: directory missing at {seg!r}: {exc}") from exc
                try:
                    os.mkdir(seg, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as oexc:
                    raise ValueError(f"{label}: cannot open directory {seg!r}: {oexc}") from oexc
            except OSError as exc:
                raise ValueError(f"{label}: symlink or invalid directory at {seg!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            _assert_fd_not_protected(cur_fd, protected_ids)
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def validate_dir_nofollow(raw_path: str | Path, *, label: str = "dir") -> Path:
    """Validate an existing directory without traversing symlinks."""
    parts = _normalize_abs_parts(coerce_nofollow_path_str(raw_path, label=label), label=label)
    fd = open_dir_nofollow(raw_path, create=False, label=label)
    os.close(fd)
    return Path("/" + "/".join(parts))


def read_fd_bytes(fd: int) -> bytes:
    """Read all remaining bytes from an open file descriptor."""
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 65_536)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _read_regular_at(dir_fd: int, name: str, *, label: str) -> bytes:
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(name, open_flags, dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"{label}: cannot open {name}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{label}: non-regular file {name}")
        return read_fd_bytes(fd)
    finally:
        os.close(fd)


def read_regular_file_nofollow_bytes(raw_path: str | Path, *, label: str = "file") -> bytes:
    """Open `raw_path` anchored via `open_dir_nofollow` and `O_NOFOLLOW | O_NONBLOCK` and read bytes."""
    raw_str = coerce_nofollow_path_str(raw_path, label=label)
    if raw_str.endswith("/"):
        raise ValueError(f"{label}: expected file path, got trailing slash")
    path = Path(raw_str)
    if path.name in ("", ".", ".."):
        raise ValueError(f"{label}: invalid file name")
    parent_fd = open_dir_nofollow(path.parent, create=False, label=f"{label}.parent")
    try:
        return _read_regular_at(parent_fd, path.name, label=label)
    finally:
        os.close(parent_fd)


def _read_store_bytes_via_root_fd(root_fd: int, digest_hex: str) -> bytes:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        sha_fd = os.open("sha256", dir_flags, dir_fd=root_fd)
    except OSError as exc:
        raise ValueError(f"store: cannot open sha256 dir: {exc}") from exc
    try:
        return _read_regular_at(sha_fd, f"{digest_hex}.json", label="store")
    finally:
        os.close(sha_fd)


def read_store_object_nofollow(
    store: Store, locator: Mapping[str, Any], expected_type: str | None = None
) -> dict[str, Any]:
    """Read a canonical JSON envelope from `store` anchored with `O_NOFOLLOW`."""
    require(isinstance(store, Store), "invalid Store instance")
    loc = dict(locator) if isinstance(locator, Mapping) else locator
    validate_locator(loc, expected_type=expected_type)
    digest_hex = loc["content_digest"][len("sha256:") :]
    root_fd = getattr(store, "_root_fd", -1)
    owns_root = root_fd < 0
    if owns_root:
        root_fd = open_dir_nofollow(store.root, create=False, label="store_root")
    try:
        raw = _read_store_bytes_via_root_fd(root_fd, digest_hex)
    finally:
        if owns_root:
            os.close(root_fd)
    if digest(raw) != loc["content_digest"]:
        raise ValueError("store: content_digest mismatch")
    value = loads_strict(raw.decode("utf-8"))
    if type(value) is not dict or canonicalize(value) != raw:
        raise ValueError("store: object is not canonical RFC 8785 JSON")
    check_jcs_safe_ints(value, label="store_object")
    if value.get("$schema") != loc["artifact_type"]:
        raise ValueError("store: $schema mismatch against locator.artifact_type")
    return value


class NoFollowStore(Store):
    """Dirfd-anchored `Store` view enforcing `O_NOFOLLOW` and canonical JCS bytes."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self._root_fd = open_dir_nofollow(self.root, create=False, label="store_root")

    def close(self) -> None:
        """Close the anchored `store_root` directory descriptor."""
        if (fd := getattr(self, "_root_fd", -1)) >= 0:
            self._root_fd = -1
            os.close(fd)

    def __del__(self) -> None:
        try: self.close()
        except Exception: pass

    def get(self, locator: dict[str, Any], expected_type: str | None = None) -> dict[str, Any]:
        return read_store_object_nofollow(self, locator, expected_type=expected_type)


def _dir_ancestor_ids(dir_fd: int) -> set[tuple[int, int]]:
    st = os.fstat(dir_fd)
    ids: set[tuple[int, int]] = {(st.st_dev, st.st_ino)}
    cur_fd = os.dup(dir_fd)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        while True:
            parent_fd = os.open("..", flags, dir_fd=cur_fd)
            pst = os.fstat(parent_fd)
            pid = (pst.st_dev, pst.st_ino)
            if pid in ids:
                os.close(parent_fd)
                return ids
            ids.add(pid)
            os.close(cur_fd)
            cur_fd = parent_fd
    finally:
        os.close(cur_fd)


def _open_dir_if_present(
    raw_path: str | Path, *, label: str, protected_ids: Mapping[tuple[int, int], str] | None = None
) -> int | None:
    try:
        return open_dir_nofollow(raw_path, create=False, label=label, protected_ids=protected_ids)
    except ValueError as exc:
        if "directory missing" in str(exc):
            return None
        raise


@contextmanager
def retained_protected_dir_fds(
    *, store_root: str | Path | None = None, runtime_state_dir: str | Path | None = None
) -> Iterator[dict[str, int]]:
    """Retain `O_NOFOLLOW` fds for existing protected directories until command completion."""
    with ExitStack() as stack:
        fds: dict[str, int] = {}
        for label, prot in (("store_root", store_root), ("runtime_state_dir", runtime_state_dir)):
            if prot is not None and (fd := _open_dir_if_present(prot, label=label)) is not None:
                stack.callback(os.close, fd)
                fds[label] = fd
        yield fds


def _collect_protected_ids(
    *, store_root: str | Path | None, runtime_state_dir: str | Path | None,
    protected_dir_fds: Mapping[str, int] | None = None,
) -> dict[tuple[int, int], str]:
    ids: dict[tuple[int, int], str] = {}
    for lbl, fd in (protected_dir_fds or {}).items():
        st = os.fstat(fd)
        ids[(st.st_dev, st.st_ino)] = lbl
    for lbl, prot in (("store_root", store_root), ("runtime_state_dir", runtime_state_dir)):
        if prot is not None and (pfd := _open_dir_if_present(prot, label=lbl)) is not None:
            try:
                st = os.fstat(pfd)
                ids.setdefault((st.st_dev, st.st_ino), lbl)
            finally:
                os.close(pfd)
    return ids


def _check_dirfd_outside_protected(
    parent_fd: int, out_name: str, *, protected_ids: Mapping[tuple[int, int], str]
) -> None:
    if not protected_ids:
        return
    for anc_id in _dir_ancestor_ids(parent_fd):
        if anc_id in protected_ids:
            raise ValueError(f"out: writing inside protected {protected_ids[anc_id]} is forbidden")
    try:
        tst = os.lstat(out_name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if (lbl := protected_ids.get((tst.st_dev, tst.st_ino))) is not None:
        raise ValueError(f"out: writing inside protected {lbl} is forbidden")


def _validate_out_path_parts(out_path: str | Path, *, label: str = "out") -> tuple[str, Path]:
    raw_str = coerce_nofollow_path_str(out_path, label=label)
    if raw_str.endswith("/"):
        raise ValueError(f"{label}: output path cannot end with '/'")
    out = Path(raw_str)
    if out.name in ("", ".", ".."):
        raise ValueError(f"{label}: invalid output file name")
    return raw_str, out


def _check_syntactic_out_path(raw_str: str, *, store_root: str | Path | None, runtime_state_dir: str | Path | None) -> None:
    out_norm = Path("/" + "/".join(_normalize_abs_parts(raw_str, label="out")))
    for label, prot in (("store_root", store_root), ("runtime_state_dir", runtime_state_dir)):
        if prot is not None:
            p_norm = Path("/" + "/".join(_normalize_abs_parts(coerce_nofollow_path_str(prot, label=label), label=label)))
            if out_norm == p_norm or out_norm.is_relative_to(p_norm):
                raise ValueError(f"out: writing inside protected {label} is forbidden")


def _preflight_out_impl(
    out_path: str | Path | None, *, allow_overwrite: bool | None,
    store_root: str | Path | None, runtime_state_dir: str | Path | None,
    protected_dir_fds: Mapping[str, int] | None,
) -> None:
    if out_path is None:
        return
    raw_str, out = _validate_out_path_parts(out_path)
    _check_syntactic_out_path(raw_str, store_root=store_root, runtime_state_dir=runtime_state_dir)
    protected_ids = _collect_protected_ids(
        store_root=store_root, runtime_state_dir=runtime_state_dir, protected_dir_fds=protected_dir_fds
    )
    if (parent_fd := _open_dir_if_present(out.parent, label="out.parent", protected_ids=protected_ids)) is not None:
        try:
            _check_dirfd_outside_protected(parent_fd, out.name, protected_ids=protected_ids)
            if allow_overwrite is not None:
                _check_existing_out_target(parent_fd, out.name, allow_overwrite=allow_overwrite, label=str(out))
        finally:
            os.close(parent_fd)


def reject_out_inside_protected_dirs(
    out_path: str | Path | None, *, store_root: str | Path | None = None,
    runtime_state_dir: str | Path | None = None, protected_dir_fds: Mapping[str, int] | None = None,
) -> None:
    """Reject `--out` paths located inside `--store-root` or `--runtime-state-dir`."""
    _preflight_out_impl(
        out_path, allow_overwrite=None, store_root=store_root,
        runtime_state_dir=runtime_state_dir, protected_dir_fds=protected_dir_fds,
    )


def preflight_b2_out(
    out_raw: str | None, *, allow_overwrite: bool,
    store_root: str | Path | None = None, runtime_state_dir: str | Path | None = None,
    protected_dir_fds: Mapping[str, int] | None = None,
) -> None:
    """Preflight `--out` path safety without creating missing parent directories."""
    _preflight_out_impl(
        out_raw, allow_overwrite=allow_overwrite, store_root=store_root,
        runtime_state_dir=runtime_state_dir, protected_dir_fds=protected_dir_fds,
    )


def _check_existing_out_target(parent_fd: int, out_name: str, *, allow_overwrite: bool, label: str) -> None:
    try:
        st = os.lstat(out_name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode): raise ValueError(f"out: symlink output path forbidden: {label}")
    if stat.S_ISDIR(st.st_mode): raise ValueError(f"out: directory output target forbidden: {label}")
    if not stat.S_ISREG(st.st_mode): raise ValueError(f"out: non-regular output target forbidden: {label}")
    if not allow_overwrite: raise ValueError(f"out: output already exists without --allow-overwrite: {label}")


def _write_commit_readback_via_dirfd(
    parent_fd: int, tmp_name: str, out_name: str, canonical: bytes, *, allow_overwrite: bool, label: str, private: bool
) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_fd = os.open(tmp_name, flags, 0o600 if private else 0o644, dir_fd=parent_fd)
    try:
        view, written = memoryview(canonical), 0
        while written < len(canonical):
            written += os.write(tmp_fd, view[written:])
        os.fsync(tmp_fd)
    finally:
        os.close(tmp_fd)
    if allow_overwrite:
        os.replace(tmp_name, out_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    else:
        try:
            os.link(tmp_name, out_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except FileExistsError as exc:
            raise ValueError(f"out: output already exists without --allow-overwrite: {label}") from exc
        os.unlink(tmp_name, dir_fd=parent_fd)
    os.fsync(parent_fd)
    rb_fd = os.open(out_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=parent_fd)
    try:
        require(stat.S_ISREG(os.fstat(rb_fd).st_mode) and read_fd_bytes(rb_fd) == canonical, f"out readback mismatch: {label}")
    finally:
        os.close(rb_fd)


def atomic_write_b2_json_out(
    out_raw: str | Path, payload: Mapping[str, Any], *, allow_overwrite: bool,
    store_root: str | Path | None = None, runtime_state_dir: str | Path | None = None,
    protected_dir_fds: Mapping[str, int] | None = None, private: bool = False,
) -> dict[str, Any]:
    """Atomically write canonical JCS JSON through a single validated `dir_fd`."""
    require(type(private) is bool, "private: expected bool")
    require(type(allow_overwrite) is bool, "allow_overwrite: expected bool")
    raw_str, out = _validate_out_path_parts(out_raw)
    _check_syntactic_out_path(raw_str, store_root=store_root, runtime_state_dir=runtime_state_dir)
    protected_ids = _collect_protected_ids(
        store_root=store_root, runtime_state_dir=runtime_state_dir, protected_dir_fds=protected_dir_fds
    )
    check_jcs_safe_ints(payload, label="out")
    canonical = canonicalize(dict(payload))
    parent_fd = open_dir_nofollow(out.parent, create=True, mode=0o755, label="out.parent", protected_ids=protected_ids)
    tmp_name, committed = f".b2-out.{os.getpid()}.{uuid.uuid4().hex}", False
    try:
        _check_dirfd_outside_protected(parent_fd, out.name, protected_ids=protected_ids)
        _check_existing_out_target(parent_fd, out.name, allow_overwrite=allow_overwrite, label=str(out))
        _write_commit_readback_via_dirfd(parent_fd, tmp_name, out.name, canonical, allow_overwrite=allow_overwrite, label=str(out), private=private)
        committed = True
    finally:
        if not committed:
            try: os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError: pass
        os.close(parent_fd)
    return {"path": str(out), "sha256": digest(canonical), "size_bytes": len(canonical)}


def emit_b2_cli_json_result(
    result: Mapping[str, Any], *, out_path: str | Path | None, allow_overwrite: bool,
    store_root: str | Path | None = None, runtime_state_dir: str | Path | None = None,
    protected_dir_fds: Mapping[str, int] | None = None, extra_meta: Mapping[str, Any] | None = None,
) -> int:
    """Write `result` atomically via `dir_fd` or print canonical JCS JSON to stdout."""
    out_obj = atomic_write_b2_json_out(
        out_path, result, allow_overwrite=allow_overwrite, store_root=store_root,
        runtime_state_dir=runtime_state_dir, protected_dir_fds=protected_dir_fds,
    ) if out_path is not None else dict(result)
    if extra_meta: out_obj.update(extra_meta)
    print(canonicalize(out_obj).decode("utf-8"))
    return 0


def make_clock_provider(
    *, clock_mode: str = "system-utc", lower_utc: str | None = None,
    upper_utc: str | None = None, max_clock_skew_seconds: int = 0,
) -> tuple[Callable[[], ClockInterval], str]:
    """Create a fresh-sampling authenticated clock callback and mode label."""
    if clock_mode in {"fixture", "explicit_fixture_interval"}:
        require(lower_utc is not None and upper_utc is not None, "clock: fixture mode requires lower_utc and upper_utc")
        interval = ClockInterval(lower_utc, upper_utc)
        interval.bounds()
        return (lambda: interval), "explicit_fixture_interval"
    if clock_mode in {"system-utc", "system_utc"}:
        safe_int(max_clock_skew_seconds, minimum=0, maximum=_MAX_CLOCK_SKEW_SECONDS, label="max_clock_skew_seconds")
        skew = timedelta(seconds=max_clock_skew_seconds)

        def _sys_clock() -> ClockInterval:
            try:
                raw_now = datetime.now(timezone.utc)
                lo = raw_now.replace(microsecond=0)
                hi = lo + timedelta(seconds=1) if raw_now.microsecond > 0 else lo
                return ClockInterval((lo - skew).strftime("%Y-%m-%dT%H:%M:%SZ"), (hi + skew).strftime("%Y-%m-%dT%H:%M:%SZ"))
            except OverflowError as exc:
                raise ValueError(f"clock: timestamp overflow: {exc}") from exc
        return _sys_clock, "system_utc"
    raise ValueError(f"clock: unsupported clock_mode {clock_mode!r}")


def verify_anchored_envelope(obj: Mapping[str, Any], cfg: Mapping[str, Any], profile: Mapping[str, Any]) -> None:
    """Verify closed P1 integrity, anchor/cell binding, validity window, and Ed25519 signature."""
    exact_fields(obj.get("integrity"), INTEGRITY, "P1 integrity")
    require(obj["trust_anchor_id"] == cfg["trust_anchor_id"] and obj["cell_id"] == cfg["cell_id"], "cell or anchor changed")
    validity(dict(cfg["validity"]), obj["issued_at_utc"])
    require(timestamp(obj["issued_at_utc"]) < timestamp(obj["valid_until_utc"]), "invalid proof validity")
    safe_int(obj["maximum_age_seconds"], minimum=1, label="maximum_age_seconds")
    p1.verify_envelope(dict(obj), profile["domain_prefix"], public_key(dict(cfg)))
