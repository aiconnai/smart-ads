"""Dirfd-anchored, flock-synchronized local non-production ProtectedRuntime adapter."""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
import copy
from datetime import datetime
import fcntl
import os
from pathlib import Path
import stat
from typing import Any, Final, TypeVar
import uuid

from tools.governance.decomposition_d4_builders import (
    B2InstallationPins,
    read_store_object_nofollow,
    validate_config_against_pins,
)
from tools.governance.decomposition_fs import (
    check_jcs_safe_ints,
    make_clock_provider,
    open_dir_nofollow,
    read_fd_bytes,
    reject_out_inside_protected_dirs,
    safe_int,
)
from tools.governance.decomposition_manifest_chain import (
    recheck_d4_freshness_and_validity,
    verify_d4_key_state_chain,
)
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    HEAD,
    ClockInterval,
    Floor,
    require,
)
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, timestamp, validate_locator

AUTHORITY_MODE: Final[str] = "local_file_runtime_non_production"
STATE_SCHEMA: Final[str] = "smart_ads/local_file_runtime_state/v1"
_T = TypeVar("_T")


def _open_runtime_dir_fd(runtime_dir: str | Path, *, create: bool = False) -> int:
    dir_fd = open_dir_nofollow(runtime_dir, create=create, mode=0o700, label="runtime_state_dir")
    st = os.fstat(dir_fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        os.close(dir_fd)
        raise ValueError("runtime_state_dir: must be uid-owned directory with mode 0o700")
    return dir_fd


def _locked_runtime_op_fd(
    dir_fd: int, fn: Callable[[int], _T], *, expected_dir_id: tuple[int, int] | None = None
) -> _T:
    st = os.fstat(dir_fd)
    if expected_dir_id is not None:
        require((st.st_dev, st.st_ino) == expected_dir_id, "runtime_state_dir descriptor mismatch")
    lock_fd = -1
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


def _locked_runtime_op(runtime_dir: str | Path, fn: Callable[[int], _T], *, create: bool = False) -> _T:
    dir_fd = _open_runtime_dir_fd(runtime_dir, create=create)
    try:
        return _locked_runtime_op_fd(dir_fd, fn)
    finally:
        os.close(dir_fd)


def _read_state_from_dir_fd(dir_fd: int) -> dict[str, Any]:
    try:
        fd = os.open("state.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"runtime: cannot open state.json: {exc}") from exc
    try:
        fst = os.fstat(fd)
        require(stat.S_ISREG(fst.st_mode) and fst.st_uid == os.geteuid(), "invalid state.json owner or type")
        require(fst.st_nlink == 1, "state.json hardlink (nlink != 1) forbidden")
        require((stat.S_IMODE(fst.st_mode) & 0o077) == 0, "state.json exposes group/other bits")
        raw = read_fd_bytes(fd)
    finally:
        os.close(fd)
    state = loads_strict(raw.decode("utf-8"))
    require(isinstance(state, dict) and state.get("$schema") == STATE_SCHEMA and state.get("authority_mode") == AUTHORITY_MODE, "invalid runtime state")
    check_jcs_safe_ints(state, label="runtime_state")
    return state


def _write_state_via_dir_fd(dir_fd: int, state: Mapping[str, Any]) -> None:
    check_jcs_safe_ints(state, label="runtime_state")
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
    if "allow_synthetic_dispositions" in state:
        allow_syn = state["allow_synthetic_dispositions"]
        require(type(allow_syn) is bool and allow_syn is pins.allow_synthetic_dispositions, "runtime allow_synthetic_dispositions pin mismatch")
    else:
        require(pins.allow_synthetic_dispositions is False, "runtime allow_synthetic_dispositions pin mismatch")
    safe_int(state.get("decomposition_floor_epoch"), minimum=0, label="decomposition_floor_epoch")
    if "key_state_head_epoch" in state:
        safe_int(state["key_state_head_epoch"], minimum=1, label="key_state_head_epoch")
    _floor_from_state(state)
    return raw_cfg


def _floor_from_state(state: Mapping[str, Any]) -> Floor:
    fl = state["floor"]
    require(isinstance(fl, Mapping), "invalid floor object")
    ep = safe_int(fl.get("epoch"), minimum=0, label="floor.epoch")
    seq = safe_int(fl.get("seq"), minimum=1, label="floor.seq")
    floor = Floor(ep, fl.get("head_digest"), fl.get("version"))
    floor.validate()
    require(floor.version == f"v:{seq}", "corrupt floor sequence/version")
    return floor


class LocalFileProtectedRuntime:
    """Non-production dirfd-locked file-backed implementation of `ProtectedRuntime`."""

    AUTHORITY_MODE: Final[str] = AUTHORITY_MODE

    def __init__(
        self, runtime_state_dir: str | Path, pins: B2InstallationPins, *,
        clock_provider: Callable[[], ClockInterval] | None = None, clock_mode: str = "system_utc",
    ) -> None:
        require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
        self.runtime_state_dir, self.pins = Path(str(runtime_state_dir)), pins
        self._dir_fd = _open_runtime_dir_fd(runtime_state_dir, create=False)
        st = os.fstat(self._dir_fd)
        self._dir_id = (st.st_dev, st.st_ino)
        self._clock_provider, self.clock_mode = make_clock_provider(clock_mode="system-utc") if clock_provider is None else (clock_provider, clock_mode)
        self._last_lower_dt: datetime | None = None
        try:
            self._raw_config = _validate_pins_against_state(self.read_runtime_snapshot(), pins)
        except BaseException:
            self.close()
            raise

    @property
    def state_dir_id(self) -> tuple[int, int]:
        """`(st_dev, st_ino)` of the directory opened at construction."""
        return self._dir_id

    def close(self) -> None:
        """Close the anchored `runtime_state_dir` directory descriptor."""
        fd = getattr(self, "_dir_fd", -1)
        if fd >= 0:
            self._dir_fd = -1
            os.close(fd)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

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
        return _locked_runtime_op_fd(self._dir_fd, lambda d: _read_validated_state(d, self.pins), expected_dir_id=self._dir_id)

    def configuration_bytes(self) -> bytes: return self._raw_config
    def installation_authority(self) -> str: return self.pins.installation_authority
    def authenticated_clock(self) -> ClockInterval: return self._sample_clock(self.read_runtime_snapshot().get("last_clock_lower_utc"))

    def read_head(self, register: str) -> dict[str, Any]:
        require(register == self.pins.head_register, "head register mismatch")
        return copy.deepcopy(self.read_runtime_snapshot()["key_state_head_locator"])

    def observe_head_and_clock(self, register: str) -> tuple[dict[str, Any], ClockInterval]:
        require(register == self.pins.head_register, "head register mismatch")
        snap = self.observe_coherent_state_and_clock()
        return snap["key_state_head_locator"], snap["clock"]

    def observe_coherent_state_and_clock(self) -> dict[str, Any]:
        """Read D4 + Stage-5 registers and sample clock atomically inside one lock."""
        def _op(dir_fd: int) -> dict[str, Any]:
            state = _read_validated_state(dir_fd, self.pins)
            clock = self._sample_clock(state.get("last_clock_lower_utc"))
            return {
                "clock": clock,
                "key_state_head_locator": copy.deepcopy(state["key_state_head_locator"]),
                "floor": _floor_from_state(state),
                "decomposition_head_locator": copy.deepcopy(state["decomposition_head_locator"]),
                "decomposition_floor_epoch": safe_int(state["decomposition_floor_epoch"], minimum=0, label="decomposition_floor_epoch"),
            }
        return _locked_runtime_op_fd(self._dir_fd, _op, expected_dir_id=self._dir_id)

    def read_checkpoint(self, register: str) -> tuple[dict[str, Any], Floor]:
        require(register == self.pins.checkpoint_register, "checkpoint register mismatch")
        state = self.read_runtime_snapshot()
        return copy.deepcopy(state["checkpoint_locator"]), _floor_from_state(state)

    def read_decomposition_head(self, register: str) -> tuple[dict[str, Any] | None, int]:
        """Read the current Stage-5 decomposition head locator and floor epoch."""
        require(register == self.pins.decomposition_head_register, "decomposition head register mismatch")
        state = self.read_runtime_snapshot()
        return copy.deepcopy(state["decomposition_head_locator"]), safe_int(state["decomposition_floor_epoch"], minimum=0, label="decomposition_floor_epoch")

    def compare_and_swap(
        self, register: str, expected: Floor, new: Floor, head_register: str, expected_head_locator: dict[str, Any]
    ) -> bool:
        """Atomically advance the protected floor under `flock`, bound to authoritative head."""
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
            head_dig = state["key_state_head_locator"]["content_digest"]
            if new.epoch > 0:
                require(new.head_digest == head_dig, "new floor head_digest must match authoritative head")
            if "key_state_head_epoch" in state:
                head_ep = safe_int(state["key_state_head_epoch"], minimum=1, label="key_state_head_epoch")
                require(new.epoch == head_ep, "new floor epoch must match authoritative head epoch")
            seq = safe_int(state["floor"]["seq"], minimum=1, label="floor.seq") + 1
            state["floor"] = {"epoch": new.epoch, "head_digest": new.head_digest, "seq": seq, "version": f"v:{seq}"}
            if self._last_lower_dt is not None:
                prev = timestamp(state["last_clock_lower_utc"]) if state.get("last_clock_lower_utc") else self._last_lower_dt
                state["last_clock_lower_utc"] = max(prev, self._last_lower_dt).strftime("%Y-%m-%dT%H:%M:%SZ")
            _write_state_via_dir_fd(dir_fd, state)
            return True
        return _locked_runtime_op_fd(self._dir_fd, _op, expected_dir_id=self._dir_id)

    def compare_and_swap_decomposition_head(
        self, *, expected_floor: Floor, expected_key_head_locator: dict[str, Any],
        expected_decomposition_head_locator: dict[str, Any] | None, expected_decomposition_floor_epoch: int,
        new_decomposition_head_locator: dict[str, Any], new_decomposition_floor_epoch: int,
        post_lock_check: Callable[[dict[str, Any], ClockInterval], None] | None = None,
        recheck_freshness_and_authority: Callable[[ClockInterval], None] | None = None,
    ) -> dict[str, Any]:
        """Single atomic flock CAS for Stage-5 `decomposition_manifest_head/v1`."""
        validate_locator(new_decomposition_head_locator, expected_type="smart_ads/decomposition_manifest_head/v1")
        exp_ep = safe_int(expected_decomposition_floor_epoch, minimum=0, label="expected_decomposition_floor_epoch")
        new_ep = safe_int(new_decomposition_floor_epoch, minimum=1, label="new_decomposition_floor_epoch")
        require(new_ep == exp_ep + 1, "non-monotonic Stage 5 floor")
        def _op(dir_fd: int) -> dict[str, Any]:
            state = _read_validated_state(dir_fd, self.pins)
            _assert_expected_cas_state(state, expected_floor, expected_key_head_locator, expected_decomposition_head_locator, exp_ep)
            fresh_clock = self._sample_clock(state.get("last_clock_lower_utc"))
            if post_lock_check is not None:
                post_lock_check(copy.deepcopy(state), fresh_clock)
            final_clock = self._sample_clock(fresh_clock.lower_utc)
            if recheck_freshness_and_authority is not None:
                recheck_freshness_and_authority(final_clock)
            seq = safe_int(state["floor"]["seq"], minimum=1, label="floor.seq") + 1
            state["floor"].update(seq=seq, version=f"v:{seq}")
            if "allow_synthetic_dispositions" not in state and self.pins.allow_synthetic_dispositions is False:
                state["allow_synthetic_dispositions"] = False
            state.update(decomposition_head_locator=copy.deepcopy(new_decomposition_head_locator), decomposition_floor_epoch=new_ep, last_clock_lower_utc=final_clock.lower_utc)
            _write_state_via_dir_fd(dir_fd, state)
            return {"swapped": True, "authority_mode": AUTHORITY_MODE, "clock_mode": self.clock_mode, "cas_version": f"v:{seq}",
                    "observed_clock": {"lower_utc": final_clock.lower_utc, "upper_utc": final_clock.upper_utc},
                    "decomposition_head_locator": copy.deepcopy(new_decomposition_head_locator), "decomposition_floor_epoch": new_ep}
        return _locked_runtime_op_fd(self._dir_fd, _op, expected_dir_id=self._dir_id)


def _read_validated_state(dir_fd: int, pins: B2InstallationPins) -> dict[str, Any]:
    state = _read_state_from_dir_fd(dir_fd)
    _validate_pins_against_state(state, pins)
    return state


def _assert_expected_cas_state(
    state: Mapping[str, Any], expected_floor: Floor, expected_key_head_locator: dict[str, Any],
    expected_decomposition_head_locator: dict[str, Any] | None, expected_decomposition_floor_epoch: int,
) -> None:
    cur_decomp_ep = safe_int(state["decomposition_floor_epoch"], minimum=0, label="decomposition_floor_epoch")
    if (
        _floor_from_state(state) != expected_floor
        or canonicalize(state["key_state_head_locator"]) != canonicalize(expected_key_head_locator)
        or canonicalize(state["decomposition_head_locator"]) != canonicalize(expected_decomposition_head_locator)
        or cur_decomp_ep != expected_decomposition_floor_epoch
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
            "allow_synthetic_dispositions": bool(state.get("allow_synthetic_dispositions", False)),
            "floor": {"epoch": fl["epoch"], "head_digest": fl["head_digest"], "version": fl["version"]},
            "key_state_head_locator": copy.deepcopy(state["key_state_head_locator"]),
            "decomposition_head_locator": copy.deepcopy(state["decomposition_head_locator"]),
            "decomposition_floor_epoch": safe_int(state["decomposition_floor_epoch"], minimum=0, label="decomposition_floor_epoch")}


def _write_new_state_only(dir_fd: int, state: Mapping[str, Any]) -> None:
    try: os.close(os.open("state.json", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd))
    except FileNotFoundError: _write_state_via_dir_fd(dir_fd, state); return
    raise ValueError("runtime: state.json already initialized")


def _upgrade_v1_state_fd(
    dir_fd: int, store: Store, pins: B2InstallationPins, adr_bytes: bytes,
    clock_provider: Callable[[], ClockInterval], clock_mode: str,
) -> dict[str, Any]:
    require(pins.allow_synthetic_dispositions is False, "v1 runtime upgrade requires non-synthetic pins")
    state = _read_validated_state(dir_fd, pins)
    cfg, profiles = validate_config_against_pins(base64.b64decode(state["config_bytes_b64"], validate=True), pins, adr_bytes)
    clock = _sample_checked_clock(clock_provider, state.get("last_clock_lower_utc"))
    verified = verify_d4_key_state_chain(
        store, cfg=cfg, profiles=profiles, pins=pins,
        checkpoint_locator=state["checkpoint_locator"], head_locator=state["key_state_head_locator"], clock=clock,
    )
    key_head_ep = safe_int(verified["tip_head"]["epoch"], minimum=1, label="tip_head.epoch")
    if "key_state_head_epoch" in state:
        require(state["key_state_head_epoch"] == key_head_ep, "v1 runtime key_state_head_epoch mismatch")
    decomp_ep = safe_int(state.get("decomposition_floor_epoch"), minimum=0, label="decomposition_floor_epoch")
    decomp_loc = state.get("decomposition_head_locator")
    if decomp_loc is None:
        require(decomp_ep == 0, "null decomposition_head_locator requires floor_epoch 0")
    else:
        validate_locator(decomp_loc, expected_type="smart_ads/decomposition_manifest_head/v1")
        require(decomp_ep >= 1, "published decomposition_head_locator requires floor_epoch >= 1")
    final_clock = _sample_checked_clock(clock_provider, clock.lower_utc)
    recheck_d4_freshness_and_validity(cfg, verified, final_clock)
    state.update(allow_synthetic_dispositions=False, key_state_head_epoch=key_head_ep, clock_mode=clock_mode, last_clock_lower_utc=final_clock.lower_utc)
    _write_state_via_dir_fd(dir_fd, state)
    return _runtime_op_result("UPGRADED_V1", clock_mode, state)


def upgrade_local_d4_runtime_v1(
    *, runtime_state_dir: str | Path, store: Store, pins: B2InstallationPins, adr_bytes: bytes,
    clock_provider: Callable[[], ClockInterval], clock_mode: str = "system_utc",
) -> dict[str, Any]:
    """Verify lineage and upgrade pre-hardening v1 `state.json` preserving published heads and floors."""
    require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
    return _locked_runtime_op(
        runtime_state_dir, lambda d: _upgrade_v1_state_fd(d, store, pins, adr_bytes, clock_provider, clock_mode), create=False
    )


def init_local_d4_runtime(
    *, runtime_state_dir: str | Path, store: Store, pins: B2InstallationPins, config: Mapping[str, Any] | bytes,
    adr_bytes: bytes, checkpoint_locator: dict[str, Any], head_locator: dict[str, Any],
    clock_provider: Callable[[], ClockInterval], clock_mode: str = "system_utc",
    pre_bootstrap_floor: bool = False, upgrade_v1: bool = False,
) -> dict[str, Any]:
    """Initialize local non-production D4 runtime state with Stage 5 at `(None, 0)` (or upgrade v1)."""
    require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
    raw_cfg = config if type(config) is bytes else canonicalize(dict(config))
    cfg, profiles = validate_config_against_pins(raw_cfg, pins, adr_bytes)
    if upgrade_v1:
        require(not pre_bootstrap_floor, "upgrade_v1 cannot be combined with pre_bootstrap_floor")
        return upgrade_local_d4_runtime_v1(
            runtime_state_dir=runtime_state_dir, store=store, pins=pins, adr_bytes=adr_bytes,
            clock_provider=clock_provider, clock_mode=clock_mode,
        )
    clock = _sample_checked_clock(clock_provider)
    verified = verify_d4_key_state_chain(store, cfg=cfg, profiles=profiles, pins=pins, checkpoint_locator=checkpoint_locator, head_locator=head_locator, clock=clock)
    ckpt_ep = safe_int(verified["checkpoint"]["highest_seen_epoch"], minimum=0, label="checkpoint.highest_seen_epoch")
    head_ep = safe_int(verified["tip_head"]["epoch"], minimum=1, label="tip_head.epoch")
    floor_obj = {"epoch": 0, "head_digest": None, "seq": 1, "version": "v:1"} if pre_bootstrap_floor else {"epoch": head_ep, "head_digest": head_locator["content_digest"], "seq": 1, "version": "v:1"}
    if pre_bootstrap_floor:
        require(ckpt_ep == 0, "pre_bootstrap_floor requires epoch-0 checkpoint")
    state = {
        "$schema": STATE_SCHEMA, "authority_mode": AUTHORITY_MODE, "clock_mode": clock_mode,
        "allow_synthetic_dispositions": pins.allow_synthetic_dispositions,
        "config_bytes_b64": base64.b64encode(raw_cfg).decode("ascii"),
        **{f: getattr(pins, f) for f in ("cell_id", "installation_authority", "head_register", "checkpoint_register", "decomposition_head_register")},
        "checkpoint_locator": copy.deepcopy(checkpoint_locator), "key_state_head_locator": copy.deepcopy(head_locator),
        "key_state_head_epoch": head_ep, "floor": floor_obj, "decomposition_head_locator": None, "decomposition_floor_epoch": 0,
    }
    def _commit(dir_fd: int) -> dict[str, Any]:
        final_clock = _sample_checked_clock(clock_provider, clock.lower_utc)
        recheck_d4_freshness_and_validity(cfg, verified, final_clock)
        state["last_clock_lower_utc"] = final_clock.lower_utc
        _write_new_state_only(dir_fd, state)
        return _runtime_op_result("INITIALIZED", clock_mode, state)
    return _locked_runtime_op(runtime_state_dir, _commit, create=True)


def _apply_key_state_advance(
    dir_fd: int, store: Store, pins: B2InstallationPins, adr_bytes: bytes, checkpoint_locator: dict[str, Any],
    head_locator: dict[str, Any], clock_provider: Callable[[], ClockInterval], clock_mode: str,
) -> dict[str, Any]:
    state = _read_validated_state(dir_fd, pins)
    cfg, profiles = validate_config_against_pins(base64.b64decode(state["config_bytes_b64"], validate=True), pins, adr_bytes)
    clock = _sample_checked_clock(clock_provider, state.get("last_clock_lower_utc"))
    verified = verify_d4_key_state_chain(store, cfg=cfg, profiles=profiles, pins=pins, checkpoint_locator=checkpoint_locator, head_locator=head_locator, clock=clock)
    old_head, old_ckpt, new_head = read_store_object_nofollow(store, state["key_state_head_locator"], HEAD), read_store_object_nofollow(store, state["checkpoint_locator"], CHECKPOINT), verified["tip_head"]
    new_ep, old_ep = safe_int(new_head["epoch"], 1, label="new_head.epoch"), safe_int(old_head["epoch"], 1, label="old_head.epoch")
    require(new_ep >= old_ep, "key_state_head epoch rollback rejected")
    require(not (new_ep == old_ep and canonicalize(head_locator) != canonicalize(state["key_state_head_locator"])), "same-epoch head fork")
    require(any(canonicalize(loc) == canonicalize(state["key_state_head_locator"]) for loc in verified["head_chain_locators"]), "head continuity broken")
    require(safe_int(verified["checkpoint"]["highest_seen_epoch"], 0) >= safe_int(old_ckpt["highest_seen_epoch"], 0), "checkpoint rollback rejected")
    require(new_ep >= _floor_from_state(state).epoch, "new key_state_head behind floor")
    final_clock = _sample_checked_clock(clock_provider, clock.lower_utc)
    recheck_d4_freshness_and_validity(cfg, verified, final_clock)
    seq = safe_int(state["floor"]["seq"], minimum=1, label="floor.seq") + 1
    if "allow_synthetic_dispositions" not in state and pins.allow_synthetic_dispositions is False:
        state["allow_synthetic_dispositions"] = False
    state.update(key_state_head_locator=copy.deepcopy(head_locator), key_state_head_epoch=new_ep, checkpoint_locator=copy.deepcopy(checkpoint_locator),
                 floor={"epoch": new_ep, "head_digest": head_locator["content_digest"], "seq": seq, "version": f"v:{seq}"}, last_clock_lower_utc=final_clock.lower_utc)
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


__all__ = [
    "AUTHORITY_MODE", "B2InstallationPins", "LocalFileProtectedRuntime", "STATE_SCHEMA",
    "advance_d4_key_state", "init_local_d4_runtime", "make_clock_provider",
    "reject_out_inside_protected_dirs", "upgrade_local_d4_runtime_v1", "verify_d4_key_state_chain",
]
