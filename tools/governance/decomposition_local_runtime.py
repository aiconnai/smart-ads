"""Dirfd-anchored, flock-synchronized local non-production ProtectedRuntime adapter."""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fcntl
import os
from pathlib import Path
import stat
from types import MappingProxyType
from typing import Any, Final, TypeVar
import uuid

from tools.governance import decomposition_governance, p1
from tools.governance.decomposition_d4_builders import (
    D4_ANCHOR_ACTIONS, NoFollowStore, _read_fd_bytes, read_store_object_nofollow,
    reject_private_key_fields, validate_config_against_pins, validate_strict_id,
)
from tools.governance.decomposition_governance import ANCHOR_PUBLIC, REPO_ROOT
from tools.governance.decomposition_runtime import (
    CHECKPOINT, COMMON, HEAD, INTEGRITY, REGISTRY, STATE, TIMES, ClockInterval, Floor, InstallationPins,
    exact_fields, fresh, hash_value, historical, integer, public_key, registry as verify_registry_obj,
    require, validity,
)
from tools.governance.gov1_d4_helpers import _verify_d4_registry_lineage_step
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, timestamp, validate_locator
from tools.governance.pr45_wheel_runner import (
    _check_non_symlink_ancestors, _coerce_path_input, validate_regular_non_symlink_path,
)

AUTHORITY_MODE: Final[str] = "local_file_runtime_non_production"
STATE_SCHEMA: Final[str] = "smart_ads/local_file_runtime_state/v1"
_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_PIN_STR_FIELDS: Final[tuple[str, ...]] = (
    "installation_authority", "cell_id", "head_register", "checkpoint_register",
    "decomposition_head_register", "owner_principal", "owner_tenant",
    "head_service_principal", "head_service_tenant",
)
_PIN_REQ_FIELDS: Final[frozenset[str]] = frozenset({"configuration_digest", *_PIN_STR_FIELDS})
_T = TypeVar("_T")


def _coerce_pre_head_locators(raw_pre: object) -> tuple[dict[str, Any], ...]:
    if raw_pre is None:
        return ()
    require(not isinstance(raw_pre, (str, bytes, bytearray)) and isinstance(raw_pre, Sequence), "invalid pre-head locators")
    checked = []
    for item in raw_pre:
        require(isinstance(item, Mapping), "pre-head registry locator must be Mapping")
        loc = copy.deepcopy(dict(item))
        validate_locator(loc, expected_type=REGISTRY)
        checked.append(loc)
    return tuple(checked)


@dataclass(frozen=True)
class B2InstallationPins(InstallationPins):
    """Out-of-band installation pins for Stage 4/5 local runtime verification."""

    decomposition_head_register: str
    head_service_principal: str
    head_service_tenant: str
    pinned_run_context_locator: dict[str, Any] | None = None
    pinned_pre_head_registry_locators: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        hash_value(self.configuration_digest)
        for attr in _PIN_STR_FIELDS:
            validate_strict_id(getattr(self, attr), field_name=f"B2InstallationPins.{attr}")
        require(len({self.head_register, self.checkpoint_register, self.decomposition_head_register}) == 3, "registers must be distinct")
        if self.pinned_run_context_locator is not None:
            require(isinstance(self.pinned_run_context_locator, Mapping), "pinned_run_context_locator must be Mapping")
            loc = copy.deepcopy(dict(self.pinned_run_context_locator))
            validate_locator(loc, expected_type=_RUN_CONTEXT_SCHEMA)
            object.__setattr__(self, "pinned_run_context_locator", loc)
        object.__setattr__(self, "pinned_pre_head_registry_locators", _coerce_pre_head_locators(self.pinned_pre_head_registry_locators))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> B2InstallationPins:
        """Parse closed pins JSON object, rejecting private key fields."""
        require(isinstance(data, Mapping), "pins must be a JSON object")
        reject_private_key_fields(data, label="pins")
        opt = {"pinned_run_context_locator", "pinned_pre_head_registry_locators"}
        if _PIN_REQ_FIELDS - set(data) or set(data) - (_PIN_REQ_FIELDS | opt):
            raise ValueError(f"pins: invalid keys (missing={sorted(_PIN_REQ_FIELDS - set(data))}, extra={sorted(set(data) - (_PIN_REQ_FIELDS | opt))})")
        return cls(**{k: data[k] for k in _PIN_REQ_FIELDS}, pinned_run_context_locator=data.get("pinned_run_context_locator"),
                   pinned_pre_head_registry_locators=_coerce_pre_head_locators(data.get("pinned_pre_head_registry_locators")))

    @classmethod
    def from_json_file(cls, path: str | Path) -> B2InstallationPins:
        """Load out-of-band pins from a regular non-symlink JSON file."""
        checked = validate_regular_non_symlink_path(path, expect_dir=False, label="pins")
        parsed = loads_strict(checked.read_text(encoding="utf-8"))
        require(isinstance(parsed, Mapping), "pins: expected JSON object")
        return cls.from_dict(parsed)

    def to_dict(self) -> dict[str, Any]:
        """Serialize pins to a plain dict for JCS / subprocess serialization."""
        out: dict[str, Any] = {k: getattr(self, k) for k in _PIN_REQ_FIELDS}
        if self.pinned_run_context_locator is not None:
            out["pinned_run_context_locator"] = copy.deepcopy(self.pinned_run_context_locator)
        if self.pinned_pre_head_registry_locators:
            out["pinned_pre_head_registry_locators"] = [copy.deepcopy(x) for x in self.pinned_pre_head_registry_locators]
        return out


def reject_out_inside_protected_dirs(
    out_path: str | Path | None, *, store_root: str | Path | None = None, runtime_state_dir: str | Path | None = None
) -> None:
    """Reject `--out` paths located inside `--store-root` or `--runtime-state-dir`."""
    if out_path is None:
        return
    out = _coerce_path_input(out_path, label="out")
    _check_non_symlink_ancestors(out, label="out")
    require(not out.is_symlink(), f"out: symlink output path forbidden: {out}")
    out_abs, out_res = Path(os.path.abspath(str(out))), out.resolve()
    for label, prot in (("store_root", store_root), ("runtime_state_dir", runtime_state_dir)):
        if prot is None:
            continue
        p = _coerce_path_input(prot, label=label)
        p_abs, p_res = Path(os.path.abspath(str(p))), p.resolve()
        if out_abs == p_abs or out_abs.is_relative_to(p_abs) or out_res == p_res or out_res.is_relative_to(p_res):
            raise ValueError(f"out: writing inside protected {label} is forbidden")


def make_clock_provider(
    *, clock_mode: str = "system-utc", lower_utc: str | None = None, upper_utc: str | None = None, max_clock_skew_seconds: int = 0
) -> tuple[Callable[[], ClockInterval], str]:
    """Create a fresh-sampling authenticated clock callback and mode label."""
    if clock_mode in {"fixture", "explicit_fixture_interval"}:
        require(lower_utc is not None and upper_utc is not None, "clock: fixture mode requires lower_utc and upper_utc")
        interval = ClockInterval(lower_utc, upper_utc)
        interval.bounds()
        return (lambda: interval), "explicit_fixture_interval"
    if clock_mode in {"system-utc", "system_utc"}:
        require(type(max_clock_skew_seconds) is int and max_clock_skew_seconds >= 0, "clock: invalid skew")
        skew = timedelta(seconds=max_clock_skew_seconds)
        def _sys_clock() -> ClockInterval:
            now = datetime.now(timezone.utc).replace(microsecond=0)
            return ClockInterval((now - skew).strftime("%Y-%m-%dT%H:%M:%SZ"), (now + skew).strftime("%Y-%m-%dT%H:%M:%SZ"))
        return _sys_clock, "system_utc"
    raise ValueError(f"clock: unsupported clock_mode {clock_mode!r}")


def _open_runtime_dir_fd(runtime_dir: str | Path, *, create: bool = False) -> int:
    path = _coerce_path_input(runtime_dir, label="runtime_state_dir")
    _check_non_symlink_ancestors(path, label="runtime_state_dir")
    if create and not path.exists() and not path.is_symlink():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
    require(not path.is_symlink(), f"runtime_state_dir: symlink forbidden: {path}")
    try:
        dir_fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise ValueError(f"runtime_state_dir: cannot open directory {path}: {exc}") from exc
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        os.close(dir_fd)
        raise ValueError("runtime_state_dir: must be uid-owned directory with mode 0o700")
    return dir_fd


def _locked_runtime_op(runtime_dir: str | Path, fn: Callable[[int], _T], *, create: bool = False) -> _T:
    dir_fd, lock_fd = _open_runtime_dir_fd(runtime_dir, create=create), -1
    try:
        lock_fd = os.open(".runtime.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        lst = os.fstat(lock_fd)
        require(stat.S_ISREG(lst.st_mode) and lst.st_uid == os.geteuid() and lst.st_nlink == 1 and (stat.S_IMODE(lst.st_mode) & 0o077) == 0, "invalid .runtime.lock")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        return fn(dir_fd)
    finally:
        if lock_fd >= 0:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        os.close(dir_fd)


def _read_state_from_dir_fd(dir_fd: int) -> dict[str, Any]:
    try:
        fd = os.open("state.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"runtime: cannot open state.json: {exc}") from exc
    try:
        fst = os.fstat(fd)
        require(stat.S_ISREG(fst.st_mode) and fst.st_uid == os.geteuid(), "invalid state.json owner or type")
        require(fst.st_nlink == 1, "state.json hardlink (nlink != 1) forbidden")
        require((stat.S_IMODE(fst.st_mode) & 0o077) == 0, "state.json exposes group/other bits")
        raw = _read_fd_bytes(fd)
    finally:
        os.close(fd)
    state = loads_strict(raw.decode("utf-8"))
    require(isinstance(state, dict) and state.get("$schema") == STATE_SCHEMA and state.get("authority_mode") == AUTHORITY_MODE, "invalid runtime state")
    return state


def _write_state_via_dir_fd(dir_fd: int, state: Mapping[str, Any]) -> None:
    canonical, tmp_name = canonicalize(dict(state)), f".state.tmp.{os.getpid()}.{uuid.uuid4().hex}"
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
    replaced = False
    try:
        view, written = memoryview(canonical), 0
        while written < len(canonical):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, "state.json", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _validate_pins_against_state(state: Mapping[str, Any], pins: B2InstallationPins) -> bytes:
    raw_cfg = base64.b64decode(state["config_bytes_b64"], validate=True)
    require(digest(raw_cfg) == pins.configuration_digest, "protected configuration digest mismatch")
    for field in ("cell_id", "installation_authority", "head_register", "checkpoint_register", "decomposition_head_register"):
        require(state.get(field) == getattr(pins, field), f"runtime {field} pin mismatch")
    return raw_cfg


def _floor_from_state(state: Mapping[str, Any]) -> Floor:
    fl = state["floor"]
    floor = Floor(fl["epoch"], fl["head_digest"], fl["version"])
    floor.validate()
    require(floor.version == f"v:{fl['seq']}", "corrupt floor sequence/version")
    return floor


def _verify_anchored_window(obj: dict[str, Any], cfg: dict[str, Any], profile: dict[str, Any]) -> None:
    exact_fields(obj.get("integrity"), INTEGRITY, "P1 integrity")
    require(obj["trust_anchor_id"] == cfg["trust_anchor_id"] and obj["cell_id"] == cfg["cell_id"], "cell/anchor mismatch")
    validity(cfg["validity"], obj["issued_at_utc"])
    require(timestamp(obj["issued_at_utc"]) < timestamp(obj["valid_until_utc"]), "invalid proof validity window")
    integer(obj["maximum_age_seconds"], 1)
    p1.verify_envelope(obj, profile["domain_prefix"], public_key(cfg))


def _verify_head_state_link(
    nf_store: NoFollowStore, head_loc: dict[str, Any], cfg: dict[str, Any], profiles: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    head = nf_store.get(head_loc, HEAD)
    exact_fields(head, COMMON | TIMES | {"epoch", "current_state_locator", "current_state_digest", "predecessor_head_locator", "predecessor_head_digest"}, "key_state_head")
    _verify_anchored_window(head, cfg, profiles[HEAD])
    require(head["current_state_locator"]["content_digest"] == head["current_state_digest"], "head/state digest mismatch")
    state = nf_store.get(head["current_state_locator"], STATE)
    exact_fields(state, COMMON | TIMES | {"epoch", "registry_locator", "predecessor_state_locator", "key_states"}, "key_state")
    _verify_anchored_window(state, cfg, profiles[STATE])
    require(state["epoch"] == head["epoch"] and state["issued_at_utc"] == head["issued_at_utc"], "head/state mismatch")
    reg = verify_registry_obj(nf_store, state["registry_locator"], cfg, profiles)
    expected_ks = [{"key_id": e["key_id"], "public_key_sha256": e["public_key_sha256"], "lifecycle_state": e["lifecycle_state"]} for e in reg["entries"]]
    require(canonicalize(state["key_states"]) == canonicalize(expected_ks), "key_states/registry mismatch")
    for obj, act in ((head, "current_key_state_head_issue"), (state, "current_key_state_issue")):
        require(canonicalize(obj["integrity"]["key_registry_snapshot_locator"]) == canonicalize(state["registry_locator"]), "head/state registry mismatch")
        historical(nf_store, obj, cfg, profiles, act, "trust_anchor", obj["issued_at_utc"])
    return head, state, reg


def _verify_contiguous_registry_chain(
    nf_store: NoFollowStore, head_regs: list[dict[str, Any]], pins: B2InstallationPins,
    cfg: dict[str, Any], profiles: dict[str, dict[str, Any]], clock: ClockInterval,
) -> tuple[dict[str, Any], Mapping[int, bytes]]:
    h1_ep, pre_locs = head_regs[0]["epoch"], pins.pinned_pre_head_registry_locators
    if not pre_locs and h1_ep > 1:
        require(cfg["public_key_base64"] == ANCHOR_PUBLIC and h1_ep <= 4, "pre-head registry locators required")
        ident = decomposition_governance.verified_run_context_identity(REPO_ROOT)
        pre_locs = (ident["gate2_registry_locator"], ident["run_registry_locator"], ident["prerequisite_epoch3_registry_locator"])[: h1_ep - 1]
    require(len(pre_locs) == h1_ep - 1, "pre-head registry locator count mismatch")
    regs_by_ep = {ep: verify_registry_obj(nf_store, loc, cfg, profiles) for ep, loc in enumerate(pre_locs, start=1)}
    for ep, r in regs_by_ep.items():
        require(r["epoch"] == ep, f"pre-head registry expected epoch {ep}")
    for a, b in zip(head_regs, head_regs[1:]):
        require(a["epoch"] <= b["epoch"], "registry epoch rollback along head chain")
    for r in head_regs:
        require(r["epoch"] >= h1_ep, "head registry epoch precedes head_1_reg")
        if r["epoch"] in regs_by_ep:
            require(canonicalize(regs_by_ep[r["epoch"]]) == canonicalize(r), "same-epoch registry fork")
        regs_by_ep[r["epoch"]] = r
    tip_ep = head_regs[-1]["epoch"]
    require(len(regs_by_ep) == tip_ep and all(1 <= k <= tip_ep for k in regs_by_ep), "non-contiguous D4 registry chain")
    for ep in range(1, tip_ep):
        _verify_d4_registry_lineage_step(regs_by_ep[ep], regs_by_ep[ep + 1], cfg)
    tip_reg = regs_by_ep[tip_ep]
    anchors = [e for e in tip_reg["entries"] if e["role"] == "trust_anchor" and e["public_key_base64"] == cfg["public_key_base64"]]
    require(len(anchors) == 1 and anchors[0]["lifecycle_state"] == "active", "trust_anchor absent or inactive")
    for sch, act in D4_ANCHOR_ACTIONS:
        require({"schema": sch, "action": act} in anchors[0]["allowed_actions"], f"anchor missing {act}")
    validity(anchors[0]["validity"], clock.lower_utc)
    validity(anchors[0]["validity"], clock.upper_utc)
    return tip_reg, MappingProxyType({ep: canonicalize(r) for ep, r in regs_by_ep.items()})


def verify_d4_key_state_chain(
    store: Store, *, cfg: dict[str, Any], profiles: dict[str, dict[str, Any]],
    pins: B2InstallationPins, checkpoint_locator: dict[str, Any], head_locator: dict[str, Any], clock: ClockInterval,
) -> dict[str, Any]:
    """Verify checkpoint, complete key-state head chain, and contiguous `1..tip` registries."""
    nf_store = NoFollowStore(store.root)
    validity(cfg["validity"], clock.lower_utc)
    validity(cfg["validity"], clock.upper_utc)
    ckpt = nf_store.get(checkpoint_locator, CHECKPOINT)
    exact_fields(ckpt, COMMON | TIMES | {"highest_seen_epoch", "head_digest"}, "checkpoint")
    require(ckpt["integrity"]["key_registry_snapshot_locator"] is None, "checkpoint requires null registry locator")
    _verify_anchored_window(ckpt, cfg, profiles[CHECKPOINT])
    ckpt_ep = integer(ckpt["highest_seen_epoch"], 0)
    require(ckpt["head_digest"] is None if ckpt_ep == 0 else bool(hash_value(ckpt["head_digest"])), "invalid checkpoint head_digest")
    fresh(ckpt, clock)
    cur_loc, head_regs_rev, head_locs_rev, newer = copy.deepcopy(head_locator), [], [], None
    tip_head, tip_state, found_ckpt = None, None, (ckpt_ep == 0)
    for _ in range(256):
        head, state, reg = _verify_head_state_link(nf_store, cur_loc, cfg, profiles)
        if tip_head is None:
            tip_head, tip_state = head, state
            require(head["epoch"] >= ckpt_ep, "head behind checkpoint")
            fresh(head, clock)
            fresh(state, clock)
        if newer is not None:
            require(head["epoch"] + 1 == newer[0]["epoch"] and timestamp(head["issued_at_utc"]) <= timestamp(newer[0]["issued_at_utc"]), "head order invalid")
            require(canonicalize(newer[1]["predecessor_state_locator"]) == canonicalize(head["current_state_locator"]), "state predecessor mismatch")
            require(reg["epoch"] <= newer[2]["epoch"] and (reg["epoch"] != newer[2]["epoch"] or canonicalize(reg) == canonicalize(newer[2])), "registry epoch rollback or fork")
        if head["epoch"] == ckpt_ep:
            require(cur_loc["content_digest"] == ckpt["head_digest"], "checkpoint head digest fork")
            found_ckpt = True
        head_regs_rev.append(reg)
        head_locs_rev.append(cur_loc)
        if head["epoch"] == 1:
            require(head["predecessor_head_locator"] is None and head["predecessor_head_digest"] is None and state["predecessor_state_locator"] is None and found_ckpt, "incomplete genesis head chain")
            tip_reg, by_ep = _verify_contiguous_registry_chain(nf_store, list(reversed(head_regs_rev)), pins, cfg, profiles, clock)
            return {"checkpoint": ckpt, "tip_head": tip_head, "tip_state": tip_state, "tip_reg": tip_reg,
                    "head_chain_locators": tuple(reversed(head_locs_rev)), "chain_registries_by_epoch": by_ep}
        prev_loc = head["predecessor_head_locator"]
        require(isinstance(prev_loc, dict) and prev_loc.get("content_digest") == head["predecessor_head_digest"], "head predecessor missing or digest mismatch")
        newer, cur_loc = (head, state, reg), prev_loc
    raise ValueError("admission: head chain exceeds 256 links")


class LocalFileProtectedRuntime:
    """Non-production dirfd-locked file-backed implementation of `ProtectedRuntime`."""

    AUTHORITY_MODE: Final[str] = AUTHORITY_MODE

    def __init__(
        self, runtime_state_dir: str | Path, pins: B2InstallationPins, *,
        clock_provider: Callable[[], ClockInterval] | None = None, clock_mode: str = "system_utc",
    ) -> None:
        require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
        self.runtime_state_dir, self.pins = _coerce_path_input(runtime_state_dir, label="runtime_state_dir"), pins
        self._clock_provider, self.clock_mode = make_clock_provider(clock_mode="system-utc") if clock_provider is None else (clock_provider, clock_mode)
        self._last_lower_dt: datetime | None = None
        self._raw_config = _validate_pins_against_state(self.read_runtime_snapshot(), pins)

    def _sample_clock(self, state_last_lower_utc: str | None = None) -> ClockInterval:
        clock = self._clock_provider()
        require(type(clock) is ClockInterval, "authenticated clock unavailable")
        lo, _ = clock.bounds()
        require(self._last_lower_dt is None or lo >= self._last_lower_dt, "authenticated clock moved backwards")
        require(state_last_lower_utc is None or lo >= timestamp(state_last_lower_utc), "clock precedes persisted floor")
        self._last_lower_dt = lo
        return clock

    def read_runtime_snapshot(self) -> dict[str, Any]:
        """Read and validate `state.json` under `flock`."""
        return _locked_runtime_op(self.runtime_state_dir, lambda d: _read_validated_state(d, self.pins))

    def configuration_bytes(self) -> bytes: return self._raw_config
    def installation_authority(self) -> str: return self.pins.installation_authority
    def authenticated_clock(self) -> ClockInterval: return self._sample_clock(self.read_runtime_snapshot().get("last_clock_lower_utc"))

    def read_head(self, register: str) -> dict[str, Any]:
        require(register == self.pins.head_register, "head register mismatch")
        return copy.deepcopy(self.read_runtime_snapshot()["key_state_head_locator"])

    def observe_head_and_clock(self, register: str) -> tuple[dict[str, Any], ClockInterval]:
        require(register == self.pins.head_register, "head register mismatch")
        def _op(dir_fd: int) -> tuple[dict[str, Any], ClockInterval]:
            state = _read_validated_state(dir_fd, self.pins)
            return copy.deepcopy(state["key_state_head_locator"]), self._sample_clock(state.get("last_clock_lower_utc"))
        return _locked_runtime_op(self.runtime_state_dir, _op)

    def read_checkpoint(self, register: str) -> tuple[dict[str, Any], Floor]:
        require(register == self.pins.checkpoint_register, "checkpoint register mismatch")
        state = self.read_runtime_snapshot()
        return copy.deepcopy(state["checkpoint_locator"]), _floor_from_state(state)

    def read_decomposition_head(self, register: str) -> tuple[dict[str, Any] | None, int]:
        """Read the current Stage-5 decomposition head locator and floor epoch."""
        require(register == self.pins.decomposition_head_register, "decomposition head register mismatch")
        state = self.read_runtime_snapshot()
        return copy.deepcopy(state["decomposition_head_locator"]), int(state["decomposition_floor_epoch"])

    def compare_and_swap(
        self, register: str, expected: Floor, new: Floor, head_register: str, expected_head_locator: dict[str, Any]
    ) -> bool:
        """Atomically advance the protected floor under `flock`."""
        require(register == self.pins.checkpoint_register and head_register == self.pins.head_register, "register mismatch")
        require(type(expected) is Floor and type(new) is Floor, "invalid Floor")
        new.validate()
        def _op(dir_fd: int) -> bool:
            state = _read_validated_state(dir_fd, self.pins)
            cur = _floor_from_state(state)
            require(new.epoch >= cur.epoch, "floor rollback rejected")
            require(not (new.epoch == cur.epoch and cur.head_digest is not None and new.head_digest != cur.head_digest), "floor same-epoch fork")
            if expected != cur or canonicalize(expected_head_locator) != canonicalize(state["key_state_head_locator"]):
                return False
            seq = int(state["floor"]["seq"]) + 1
            state["floor"] = {"epoch": new.epoch, "head_digest": new.head_digest, "seq": seq, "version": f"v:{seq}"}
            if self._last_lower_dt is not None:
                prev = timestamp(state["last_clock_lower_utc"]) if state.get("last_clock_lower_utc") else self._last_lower_dt
                state["last_clock_lower_utc"] = max(prev, self._last_lower_dt).strftime("%Y-%m-%dT%H:%M:%SZ")
            _write_state_via_dir_fd(dir_fd, state)
            return True
        return _locked_runtime_op(self.runtime_state_dir, _op)

    def compare_and_swap_decomposition_head(
        self, *, expected_floor: Floor, expected_key_head_locator: dict[str, Any],
        expected_decomposition_head_locator: dict[str, Any] | None, expected_decomposition_floor_epoch: int,
        new_decomposition_head_locator: dict[str, Any], new_decomposition_floor_epoch: int,
        post_lock_check: Callable[[dict[str, Any], ClockInterval], None] | None = None,
    ) -> dict[str, Any]:
        """Single atomic flock CAS for Stage-5 `decomposition_manifest_head/v1`."""
        validate_locator(new_decomposition_head_locator, expected_type="smart_ads/decomposition_manifest_head/v1")
        require(new_decomposition_floor_epoch == expected_decomposition_floor_epoch + 1, "non-monotonic Stage 5 floor")
        def _op(dir_fd: int) -> dict[str, Any]:
            state = _read_validated_state(dir_fd, self.pins)
            _assert_expected_cas_state(state, expected_floor, expected_key_head_locator, expected_decomposition_head_locator, expected_decomposition_floor_epoch)
            fresh_clock = self._sample_clock(state.get("last_clock_lower_utc"))
            if post_lock_check is not None:
                post_lock_check(copy.deepcopy(state), fresh_clock)
            seq = int(state["floor"]["seq"]) + 1
            state["floor"].update(seq=seq, version=f"v:{seq}")
            state.update(decomposition_head_locator=copy.deepcopy(new_decomposition_head_locator), decomposition_floor_epoch=new_decomposition_floor_epoch, last_clock_lower_utc=fresh_clock.lower_utc)
            _write_state_via_dir_fd(dir_fd, state)
            return {"swapped": True, "authority_mode": AUTHORITY_MODE, "clock_mode": self.clock_mode, "cas_version": f"v:{seq}",
                    "observed_clock": {"lower_utc": fresh_clock.lower_utc, "upper_utc": fresh_clock.upper_utc},
                    "decomposition_head_locator": copy.deepcopy(new_decomposition_head_locator), "decomposition_floor_epoch": new_decomposition_floor_epoch}
        return _locked_runtime_op(self.runtime_state_dir, _op)


def _read_validated_state(dir_fd: int, pins: B2InstallationPins) -> dict[str, Any]:
    state = _read_state_from_dir_fd(dir_fd)
    _validate_pins_against_state(state, pins)
    return state


def _assert_expected_cas_state(
    state: Mapping[str, Any], expected_floor: Floor, expected_key_head_locator: dict[str, Any],
    expected_decomposition_head_locator: dict[str, Any] | None, expected_decomposition_floor_epoch: int,
) -> None:
    if (
        _floor_from_state(state) != expected_floor
        or canonicalize(state["key_state_head_locator"]) != canonicalize(expected_key_head_locator)
        or canonicalize(state["decomposition_head_locator"]) != canonicalize(expected_decomposition_head_locator)
        or int(state["decomposition_floor_epoch"]) != expected_decomposition_floor_epoch
    ):
        raise ValueError("runtime: protected CAS conflict on decomposition head or floor")


def _sample_checked_clock(clock_provider: Callable[[], ClockInterval], min_lower_utc: str | None = None) -> ClockInterval:
    clock = clock_provider()
    require(type(clock) is ClockInterval, "authenticated clock unavailable")
    lo, _ = clock.bounds()
    require(min_lower_utc is None or lo >= timestamp(min_lower_utc), "authenticated clock moved backwards")
    return clock


def _runtime_op_result(status: str, clock_mode: str, state: Mapping[str, Any]) -> dict[str, Any]:
    fl = state["floor"]
    return {"status": status, "authority_mode": AUTHORITY_MODE, "clock_mode": clock_mode,
            "floor": {"epoch": fl["epoch"], "head_digest": fl["head_digest"], "version": fl["version"]},
            "key_state_head_locator": copy.deepcopy(state["key_state_head_locator"]),
            "decomposition_head_locator": copy.deepcopy(state["decomposition_head_locator"]),
            "decomposition_floor_epoch": int(state["decomposition_floor_epoch"])}


def _write_new_state_only(dir_fd: int, state: Mapping[str, Any]) -> None:
    try: os.close(os.open("state.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd))
    except FileNotFoundError: _write_state_via_dir_fd(dir_fd, state); return
    raise ValueError("runtime: state.json already initialized")


def init_local_d4_runtime(
    *, runtime_state_dir: str | Path, store: Store, pins: B2InstallationPins, config: Mapping[str, Any] | bytes,
    adr_bytes: bytes, checkpoint_locator: dict[str, Any], head_locator: dict[str, Any],
    clock_provider: Callable[[], ClockInterval], clock_mode: str = "system_utc", pre_bootstrap_floor: bool = False,
) -> dict[str, Any]:
    """Initialize local non-production D4 runtime state with Stage 5 at `(None, 0)`."""
    require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
    raw_cfg = config if type(config) is bytes else canonicalize(dict(config))
    cfg, profiles = validate_config_against_pins(raw_cfg, pins, adr_bytes)
    clock = _sample_checked_clock(clock_provider)
    verified = verify_d4_key_state_chain(store, cfg=cfg, profiles=profiles, pins=pins, checkpoint_locator=checkpoint_locator, head_locator=head_locator, clock=clock)
    if pre_bootstrap_floor:
        require(verified["checkpoint"]["highest_seen_epoch"] == 0, "pre_bootstrap_floor requires epoch-0 checkpoint")
        floor_obj = {"epoch": 0, "head_digest": None, "seq": 1, "version": "v:1"}
    else:
        floor_obj = {"epoch": verified["tip_head"]["epoch"], "head_digest": head_locator["content_digest"], "seq": 1, "version": "v:1"}
    state = {
        "$schema": STATE_SCHEMA, "authority_mode": AUTHORITY_MODE, "clock_mode": clock_mode,
        "config_bytes_b64": base64.b64encode(raw_cfg).decode("ascii"),
        **{f: getattr(pins, f) for f in ("cell_id", "installation_authority", "head_register", "checkpoint_register", "decomposition_head_register")},
        "checkpoint_locator": copy.deepcopy(checkpoint_locator), "key_state_head_locator": copy.deepcopy(head_locator),
        "floor": floor_obj, "decomposition_head_locator": None, "decomposition_floor_epoch": 0, "last_clock_lower_utc": clock.lower_utc,
    }
    _locked_runtime_op(runtime_state_dir, lambda dir_fd: _write_new_state_only(dir_fd, state), create=True)
    return _runtime_op_result("INITIALIZED", clock_mode, state)


def _apply_key_state_advance(
    dir_fd: int, store: Store, pins: B2InstallationPins, adr_bytes: bytes, checkpoint_locator: dict[str, Any],
    head_locator: dict[str, Any], clock_provider: Callable[[], ClockInterval], clock_mode: str,
) -> dict[str, Any]:
    state = _read_validated_state(dir_fd, pins)
    cfg, profiles = validate_config_against_pins(base64.b64decode(state["config_bytes_b64"], validate=True), pins, adr_bytes)
    clock = _sample_checked_clock(clock_provider, state.get("last_clock_lower_utc"))
    verified = verify_d4_key_state_chain(store, cfg=cfg, profiles=profiles, pins=pins, checkpoint_locator=checkpoint_locator, head_locator=head_locator, clock=clock)
    old_head, old_ckpt, new_head = read_store_object_nofollow(store, state["key_state_head_locator"], HEAD), read_store_object_nofollow(store, state["checkpoint_locator"], CHECKPOINT), verified["tip_head"]
    require(new_head["epoch"] >= old_head["epoch"], "key_state_head epoch rollback rejected")
    require(not (new_head["epoch"] == old_head["epoch"] and canonicalize(head_locator) != canonicalize(state["key_state_head_locator"])), "same-epoch head fork")
    require(any(canonicalize(loc) == canonicalize(state["key_state_head_locator"]) for loc in verified["head_chain_locators"]), "head continuity broken")
    require(verified["checkpoint"]["highest_seen_epoch"] >= old_ckpt["highest_seen_epoch"], "checkpoint rollback rejected")
    require(new_head["epoch"] >= _floor_from_state(state).epoch, "new key_state_head behind floor")
    seq = int(state["floor"]["seq"]) + 1
    state.update(key_state_head_locator=copy.deepcopy(head_locator), checkpoint_locator=copy.deepcopy(checkpoint_locator),
                 floor={"epoch": new_head["epoch"], "head_digest": head_locator["content_digest"], "seq": seq, "version": f"v:{seq}"}, last_clock_lower_utc=clock.lower_utc)
    _write_state_via_dir_fd(dir_fd, state)
    return _runtime_op_result("ADVANCED", clock_mode, state)


def advance_d4_key_state(
    *, runtime_state_dir: str | Path, store: Store, pins: B2InstallationPins, adr_bytes: bytes,
    checkpoint_locator: dict[str, Any], head_locator: dict[str, Any],
    clock_provider: Callable[[], ClockInterval], clock_mode: str = "system_utc",
) -> dict[str, Any]:
    """Monotonically advance `key_state_head_locator`, `checkpoint_locator`, and `Floor` under flock."""
    require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
    return _locked_runtime_op(runtime_state_dir, lambda d: _apply_key_state_advance(d, store, pins, adr_bytes, checkpoint_locator, head_locator, clock_provider, clock_mode))
