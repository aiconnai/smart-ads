"""PostgreSQL-backed ProtectedRuntime adapter for D4 (NON-PRODUCTION).

Implements the `ProtectedRuntime` protocol of `tools.governance.decomposition_runtime`
plus `observe_coherent_state_and_clock`. Everything trusted is INJECTED: the connection
factory, the installation pins and the authenticated-clock callback. Nothing is read
from the environment, a file or the network, and when a port is missing or the pins do
not match the factory returns `NOT_INSTALLED` -- it never falls back to a local adapter.

Guarantees (see RUNBOOK.md for the operating model and the limits):
  * pins are re-checked, and the configuration bytes re-hashed, on EVERY read;
  * the authenticated clock callback runs while the register row holds a SHARE lock, so no
    floor/head change can commit between the state read and the clock sample;
  * the restricted role advances the floor only through one atomic CAS that checks the live
    head locator and the full old floor (epoch, digest, version);
  * the clock lower bound never goes backwards in-process or against the persisted watermark;
  * the Stage-5 decomposition head advances only together with the floor version, in one CAS on
    the key-state head, the full floor and the old Stage-5 head, after the caller's verification
    and two clock samples ran under the exclusive row lock (needs sql/002_decomposition_head.sql).
Successful use authorizes no effect.
"""
from __future__ import annotations

import base64
from collections.abc import Callable
import copy
from dataclasses import dataclass
import threading
from datetime import datetime
from typing import Any, Final

from tools.d4_runtime.errors import (
    NOT_INSTALLED,
    NotInstalled,
    NotInstalledError,
    ProtectedRuntimeError,
    unchained,
)
from tools.d4_runtime.registers import (
    CallerCallbackError,
    Connection,
    DecompositionCas,
    PostgresRegisters,
    RegisterRow,
    TxEventRecorder,
)
from tools.governance.decomposition_d4_builders import (
    DECOMPOSITION_HEAD_SCHEMA,
    B2InstallationPins,
)
from tools.governance.decomposition_fs import safe_int
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, ClockInterval, Floor
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import digest, timestamp, validate_locator

AUTHORITY_MODE: Final[str] = "postgres_protected_runtime_non_production"
_TS_FORMAT: Final[str] = "%Y-%m-%dT%H:%M:%SZ"
_STAGE5_CONFLICT: Final[str] = "runtime: protected CAS conflict on decomposition head or floor"
PostLockCheck = Callable[[dict[str, Any], ClockInterval], None]
FinalRecheck = Callable[[ClockInterval], None]


def _locator(text: str | None, schema: str) -> dict[str, Any]:
    """Parse a stored canonical-JSON locator; reject anything not byte-canonical."""
    try:
        value = loads_strict(text) if text is not None else None
        validate_locator(value, expected_type=schema)
        canonical = canonicalize(value).decode("utf-8") == text
    except (ValueError, TypeError, UnicodeError):
        raise ProtectedRuntimeError("runtime: stored locator invalid") from None
    if not canonical:
        raise ProtectedRuntimeError("runtime: stored locator is not canonical")
    return value


def _floor_of(row: RegisterRow) -> Floor:
    floor = Floor(row.floor_epoch, row.floor_head_digest, f"v:{row.floor_seq}")
    try:
        floor.validate()
    except ValueError:
        raise ProtectedRuntimeError("runtime: stored floor invalid") from None
    return floor


def _locator_text(locator: object) -> str:
    try:
        return canonicalize(copy.deepcopy(locator)).decode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        raise ProtectedRuntimeError("runtime: invalid CAS arguments") from None


def _call(callback: Callable[..., None], *args: Any) -> None:
    """Run a caller callback; its failure leaves the transaction as a redacted domain error.

    An adapter error keeps its type and text, but not the (driver) error it was chained to.
    """
    try:
        callback(*args)
        return
    except ProtectedRuntimeError as exc:
        failure = unchained(exc)
    except Exception as exc:  # noqa: BLE001 - callback text may be sensitive
        failure = CallerCallbackError.of(exc)
    # Outside the handlers, so that the callback's error does not become `__context__`.
    raise failure from None


@dataclass(frozen=True)
class _Stage5Request:
    """Validated arguments of one Stage-5 CAS (locators as canonical JSON text)."""

    floor: Floor
    key_head: str
    old_head: str | None
    old_epoch: int
    new_head: str
    new_epoch: int

    @classmethod
    def build(
        cls, floor: object, key_head: object, old_head: object, old_epoch: object,
        new_head: object, new_epoch: object,
    ) -> "_Stage5Request":
        if type(floor) is not Floor:
            raise ProtectedRuntimeError("runtime: invalid Floor")
        try:
            validate_locator(new_head, expected_type=DECOMPOSITION_HEAD_SCHEMA)
            old, new = safe_int(old_epoch, minimum=0), safe_int(new_epoch, minimum=1)
        except (ValueError, TypeError):
            raise ProtectedRuntimeError("runtime: invalid CAS arguments") from None
        if new != old + 1:
            raise ProtectedRuntimeError("runtime: non-monotonic Stage 5 floor")
        old_text = None if old_head is None else _locator_text(old_head)
        return cls(floor, _locator_text(key_head), old_text, old, _locator_text(new_head), new)

    def check_expected(self, row: RegisterRow) -> None:
        """Floor, key-state head and Stage-5 head must ALL equal what the caller verified."""
        stored = (_floor_of(row), row.key_head_locator, row.decomposition_head_locator, row.decomposition_floor_epoch)
        if stored != (self.floor, self.key_head, self.old_head, self.old_epoch):
            raise ProtectedRuntimeError(_STAGE5_CONFLICT)


class PostgresProtectedRuntime:
    """Non-production `ProtectedRuntime` over injected PostgreSQL connections."""

    AUTHORITY_MODE: Final[str] = AUTHORITY_MODE

    def __init__(
        self, connection_factory: Callable[[], Connection], pins: B2InstallationPins, *,
        clock_provider: Callable[[], ClockInterval], clock_mode: str = "injected_authenticated",
        lock_timeout_ms: int = 5_000, statement_timeout_ms: int = 15_000,
        tx_event_recorder: TxEventRecorder | None = None,
    ) -> None:
        if not isinstance(pins, B2InstallationPins):
            raise NotInstalledError("runtime: installation pins not injected")
        if not callable(clock_provider):
            raise NotInstalledError("runtime: authenticated clock not injected")
        self.pins, self.clock_mode = pins, clock_mode
        self._clock_provider = clock_provider
        self._registers = PostgresRegisters(
            connection_factory, lock_timeout_ms=lock_timeout_ms,
            statement_timeout_ms=statement_timeout_ms, tx_event_recorder=tx_event_recorder,
        )
        self._mono = threading.Lock()
        self._last_lower: datetime | None = None
        self._observe(sample_clock=False)  # restart/startup: re-check pins and stored state

    def close(self) -> None:
        """No-op: connections are opened and closed per operation."""

    # -- verification of what the store returned ------------------------------------------
    def _verify_row(self, row: RegisterRow) -> None:
        pins = self.pins
        stored = (
            row.installation_authority, row.cell_id, row.head_register, row.checkpoint_register,
            row.decomposition_head_register, row.allow_synthetic_dispositions,
        )
        pinned = (
            pins.installation_authority, pins.cell_id, pins.head_register, pins.checkpoint_register,
            pins.decomposition_head_register, pins.allow_synthetic_dispositions,
        )
        if stored != pinned:
            raise NotInstalledError("runtime: installation pins mismatch")
        if digest(row.config_bytes) != pins.configuration_digest or row.config_digest != pins.configuration_digest:
            raise NotInstalledError("runtime: protected configuration digest mismatch")
        _floor_of(row)

    def _sample_clock(self, persisted_lower_utc: str | None) -> ClockInterval:
        """One checked sample. Errors are raised outside the handlers, so none keeps the provider's."""
        clock: ClockInterval | None = None
        try:
            clock = self._clock_provider()
        except Exception:  # noqa: BLE001 - callback text may be sensitive; `clock` stays None
            pass
        if type(clock) is not ClockInterval:
            raise ProtectedRuntimeError("runtime: authenticated clock unavailable") from None
        lower: datetime | None = None
        persisted: datetime | None = None
        try:
            persisted = timestamp(persisted_lower_utc) if persisted_lower_utc is not None else None
            lower, _ = clock.bounds()
        except ValueError:  # `lower` stays None
            pass
        if lower is None:
            raise ProtectedRuntimeError("runtime: malformed authenticated clock interval") from None
        with self._mono:
            if self._last_lower is not None and lower < self._last_lower:
                raise ProtectedRuntimeError("runtime: authenticated clock moved backwards")
            if persisted is not None and lower < persisted:
                raise ProtectedRuntimeError("runtime: clock precedes persisted floor")
            self._last_lower = lower
        return clock

    def _observe(self, *, sample_clock: bool) -> tuple[RegisterRow, ClockInterval | None]:
        """Read under a SHARE lock; sample the clock BEFORE the lock is released."""
        def under_lock(row: RegisterRow) -> ClockInterval | None:
            self._verify_row(row)
            return self._sample_clock(row.last_clock_lower_utc) if sample_clock else None
        row, clock = self._registers.observe(
            self.pins.installation_authority, self.pins.cell_id, under_lock
        )
        return row, clock

    def _register(self, register: str, expected: str) -> None:
        if register != expected:
            raise ProtectedRuntimeError("runtime: register mismatch")

    # -- ProtectedRuntime ----------------------------------------------------------------
    def configuration_bytes(self) -> bytes:
        return self._observe(sample_clock=False)[0].config_bytes

    def installation_authority(self) -> str:
        return self._observe(sample_clock=False)[0].installation_authority

    def authenticated_clock(self) -> ClockInterval:
        clock = self._observe(sample_clock=True)[1]
        if clock is None:
            raise ProtectedRuntimeError("runtime: authenticated clock unavailable")
        return clock

    def read_head(self, register: str) -> dict[str, Any]:
        self._register(register, self.pins.head_register)
        return _locator(self._observe(sample_clock=False)[0].key_head_locator, HEAD)

    def observe_head_and_clock(self, register: str) -> tuple[dict[str, Any], ClockInterval]:
        self._register(register, self.pins.head_register)
        snap = self.observe_coherent_state_and_clock()
        return snap["key_state_head_locator"], snap["clock"]

    def read_checkpoint(self, register: str) -> tuple[dict[str, Any], Floor]:
        self._register(register, self.pins.checkpoint_register)
        row = self._observe(sample_clock=False)[0]
        return _locator(row.checkpoint_locator, CHECKPOINT), _floor_of(row)

    def read_decomposition_head(self, register: str) -> tuple[dict[str, Any] | None, int]:
        self._register(register, self.pins.decomposition_head_register)
        row = self._observe(sample_clock=False)[0]
        locator = row.decomposition_head_locator
        parsed = None if locator is None else _locator(locator, DECOMPOSITION_HEAD_SCHEMA)
        return parsed, row.decomposition_floor_epoch

    def observe_coherent_state_and_clock(self) -> dict[str, Any]:
        """Head, floor, Stage-5 head and clock observed together under one SHARE lock."""
        row, clock = self._observe(sample_clock=True)
        if clock is None:
            raise ProtectedRuntimeError("runtime: authenticated clock unavailable")
        decomposition = None
        if row.decomposition_head_locator is not None:
            decomposition = _locator(row.decomposition_head_locator, DECOMPOSITION_HEAD_SCHEMA)
        return {
            "clock": clock,
            "key_state_head_locator": _locator(row.key_head_locator, HEAD),
            "floor": _floor_of(row),
            "decomposition_head_locator": decomposition,
            "decomposition_floor_epoch": row.decomposition_floor_epoch,
        }

    def compare_and_swap(
        self, register: str, expected: Floor, new: Floor, head_register: str,
        expected_head_locator: dict[str, Any],
    ) -> bool:
        """Atomically advance the floor iff the live head AND the full old floor still match."""
        pins = self.pins
        if register != pins.checkpoint_register or head_register != pins.head_register:
            raise ProtectedRuntimeError("runtime: register mismatch")
        if type(expected) is not Floor or type(new) is not Floor:
            raise ProtectedRuntimeError("runtime: invalid Floor")
        try:
            new.validate()
        except (ValueError, TypeError):
            raise ProtectedRuntimeError("runtime: invalid CAS arguments") from None
        head_text = _locator_text(expected_head_locator)
        try:
            expected.validate()
        except ValueError:
            return False  # a malformed expected floor can never equal the stored one
        with self._mono:
            lower = self._last_lower
        return self._registers.cas_floor(
            authority=pins.installation_authority, cell_id=pins.cell_id,
            checkpoint_register=register, head_register=head_register,
            old=(expected.epoch, expected.head_digest, expected.version),
            new=(new.epoch, new.head_digest), expected_head_locator=head_text,
            clock_lower=lower.strftime(_TS_FORMAT) if lower is not None else None,
        )

    def _stage5_state(self, row: RegisterRow) -> dict[str, Any]:
        """Detached state for `post_lock_check`, with the keys of the local runtime state."""
        head = row.decomposition_head_locator
        return {
            "authority_mode": AUTHORITY_MODE, "clock_mode": self.clock_mode,
            "allow_synthetic_dispositions": row.allow_synthetic_dispositions,
            "config_bytes_b64": base64.b64encode(row.config_bytes).decode("ascii"),
            "cell_id": row.cell_id, "installation_authority": row.installation_authority,
            "head_register": row.head_register, "checkpoint_register": row.checkpoint_register,
            "decomposition_head_register": row.decomposition_head_register,
            "checkpoint_locator": _locator(row.checkpoint_locator, CHECKPOINT),
            "key_state_head_locator": _locator(row.key_head_locator, HEAD),
            "key_state_head_epoch": row.key_head_epoch,
            "floor": {
                "epoch": row.floor_epoch, "head_digest": row.floor_head_digest,
                "seq": row.floor_seq, "version": f"v:{row.floor_seq}",
            },
            "decomposition_head_locator": None if head is None else _locator(head, DECOMPOSITION_HEAD_SCHEMA),
            "decomposition_floor_epoch": row.decomposition_floor_epoch,
            "last_clock_lower_utc": row.last_clock_lower_utc,
        }

    def _verify_stage5_under_lock(
        self, row: RegisterRow, request: _Stage5Request,
        post_lock_check: PostLockCheck | None, recheck: FinalRecheck | None,
    ) -> ClockInterval:
        """Pins, expected state, clock, caller checks and a second clock; returns the final clock."""
        self._verify_row(row)
        request.check_expected(row)
        state = self._stage5_state(row)
        clock = self._sample_clock(row.last_clock_lower_utc)
        if post_lock_check is not None:
            _call(post_lock_check, state, clock)
        final = self._sample_clock(clock.lower_utc)
        if recheck is not None:
            _call(recheck, final)
        return final

    def compare_and_swap_decomposition_head(
        self, *, expected_floor: Floor, expected_key_head_locator: dict[str, Any],
        expected_decomposition_head_locator: dict[str, Any] | None,
        expected_decomposition_floor_epoch: int,
        new_decomposition_head_locator: dict[str, Any], new_decomposition_floor_epoch: int,
        post_lock_check: PostLockCheck | None = None,
        recheck_freshness_and_authority: FinalRecheck | None = None,
    ) -> dict[str, Any]:
        """Publish one Stage-5 head atomically with the floor version, or raise and write nothing.

        As in the local file runtime, both callbacks run under the exclusive row lock and must not
        call this runtime. Their failures surface as `CallerCallbackError` (a `ValueError`): the
        text of a `ClosedValidationError`, or of a plain `ValueError` raised by `tools.governance`
        itself, is kept; any other exception is redacted.
        """
        request = _Stage5Request.build(
            expected_floor, expected_key_head_locator, expected_decomposition_head_locator,
            expected_decomposition_floor_epoch, new_decomposition_head_locator, new_decomposition_floor_epoch,
        )
        pins, published = self.pins, {}

        def prepare(row: RegisterRow) -> DecompositionCas:
            clock = self._verify_stage5_under_lock(row, request, post_lock_check, recheck_freshness_and_authority)
            published.update(clock=clock, version=f"v:{row.floor_seq + 1}")
            return DecompositionCas(
                decomposition_head_register=pins.decomposition_head_register,
                checkpoint_register=pins.checkpoint_register, head_register=pins.head_register,
                old_floor=(request.floor.epoch, request.floor.head_digest, request.floor.version),
                expected_head_locator=request.key_head, old_decomposition_head_locator=request.old_head,
                old_decomposition_floor_epoch=request.old_epoch,
                new_decomposition_head_locator=request.new_head,
                new_decomposition_floor_epoch=request.new_epoch, clock_lower=clock.lower_utc,
                entity_ref=f"{pins.decomposition_head_register}#epoch:{request.new_epoch}@{published['version']}",
            )
        if not self._registers.cas_decomposition_head(pins.installation_authority, pins.cell_id, prepare):
            raise ProtectedRuntimeError(_STAGE5_CONFLICT) from None
        return self._stage5_result(request, **published)

    def _stage5_result(self, request: _Stage5Request, clock: ClockInterval, version: str) -> dict[str, Any]:
        return {
            "swapped": True, "authority_mode": AUTHORITY_MODE, "clock_mode": self.clock_mode,
            "cas_version": version,
            "observed_clock": {"lower_utc": clock.lower_utc, "upper_utc": clock.upper_utc},
            "decomposition_head_locator": loads_strict(request.new_head),
            "decomposition_floor_epoch": request.new_epoch,
        }

    def observe_key_head_identity(self) -> tuple[int, str]:
        """Read the epoch and digest under the same lock, for injected authority observers."""
        row, _ = self._observe(sample_clock=False)
        locator = _locator(row.key_head_locator, HEAD)
        if row.key_head_epoch < 1 or locator["content_digest"] != row.key_head_digest:
            raise ProtectedRuntimeError("runtime: inconsistent key head")
        return row.key_head_epoch, row.key_head_digest


def open_protected_runtime(
    *, connection_factory: Callable[[], Connection] | None = None,
    pins: B2InstallationPins | None = None,
    clock_provider: Callable[[], ClockInterval] | None = None,
    tx_event_recorder: TxEventRecorder | None = None,
    **limits: int,
) -> PostgresProtectedRuntime | NotInstalled:
    """Factory: `NOT_INSTALLED` unless every injected port is present and the pins match."""
    if not callable(connection_factory) or not callable(clock_provider):
        return NOT_INSTALLED
    if not isinstance(pins, B2InstallationPins):
        return NOT_INSTALLED
    try:
        return PostgresProtectedRuntime(
            connection_factory, pins, clock_provider=clock_provider,
            tx_event_recorder=tx_event_recorder, **limits
        )
    except NotInstalledError:
        return NOT_INSTALLED
