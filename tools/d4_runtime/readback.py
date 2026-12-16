"""Read-only classification of a CAS whose commit outcome is unknown (NON-PRODUCTION).

After `CommitOutcomeUnknownError` the caller cannot tell whether the floor, or the Stage-5
decomposition head, advanced. This module answers that one question by READING the matching
registers once. It only informs: it issues no receipt, authorizes no effect, never calls a
compare-and-swap and never writes.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from typing import Any, Final

from tools.d4_runtime.errors import ProtectedRuntimeError
from tools.governance.decomposition_d4_builders import DECOMPOSITION_HEAD_SCHEMA
from tools.governance.decomposition_fs import safe_int
from tools.governance.decomposition_runtime import HEAD, Floor, ProtectedRuntime
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import validate_locator
from tools.runtime_readback import ReadbackObservation, ReadbackOutcome, observe_once

_VERSION: Final[re.Pattern[str]] = re.compile(r"v:([1-9][0-9]*)", re.ASCII)


class CasOutcome(enum.Enum):
    """What one read of the floor says about a CAS that was sent but not acknowledged."""

    NOT_APPLIED = "not_applied"
    APPLIED = "applied"
    DIVERGENT = "divergent"


_TO_CAS_OUTCOME: Final[dict[ReadbackOutcome, CasOutcome]] = {
    ReadbackOutcome.NOT_APPLIED: CasOutcome.NOT_APPLIED,
    ReadbackOutcome.APPLIED: CasOutcome.APPLIED,
    ReadbackOutcome.DIVERGENT: CasOutcome.DIVERGENT,
}
_FROM_CAS_OUTCOME: Final[dict[CasOutcome, ReadbackOutcome]] = {
    cas: shared for shared, cas in _TO_CAS_OUTCOME.items()
}


@dataclass(frozen=True)
class CasReadback:
    """Immutable observation: the classified state and the floor that was read as evidence."""

    outcome: CasOutcome
    observed: Floor

    @property
    def readback_outcome(self) -> ReadbackOutcome:
        """Shared read-only outcome corresponding to ``self.outcome``."""
        return _FROM_CAS_OUTCOME[self.outcome]


def _next_version(version: str) -> str | None:
    """Version after exactly one increment (`v:<seq>` -> `v:<seq + 1>`), or None if unparseable."""
    match = _VERSION.fullmatch(version) if type(version) is str else None
    return None if match is None else f"v:{int(match.group(1)) + 1}"


def _shared_outcome(observed: Floor, expected_old: Floor, proposed: Floor) -> ReadbackOutcome:
    if observed == expected_old:
        return ReadbackOutcome.NOT_APPLIED
    version = _next_version(expected_old.version)
    if version is not None and observed == Floor(proposed.epoch, proposed.head_digest, version):
        return ReadbackOutcome.APPLIED
    return ReadbackOutcome.DIVERGENT


def observe_cas_readback(
    runtime: ProtectedRuntime, checkpoint_register: str, expected_old: Floor, proposed: Floor,
) -> ReadbackObservation[Floor]:
    """Classify an unacknowledged floor CAS via the shared single read-only readback contract."""
    if type(expected_old) is not Floor or type(proposed) is not Floor:
        raise ProtectedRuntimeError("runtime: invalid Floor")

    def read() -> Floor:
        _, observed = runtime.read_checkpoint(checkpoint_register)
        if type(observed) is not Floor:
            raise ProtectedRuntimeError("runtime: invalid Floor")
        return observed

    return observe_once(
        read,
        lambda observed: ReadbackObservation(_shared_outcome(observed, expected_old, proposed), observed),
    )


def classify_cas_outcome(
    runtime: ProtectedRuntime, checkpoint_register: str, expected_old: Floor, proposed: Floor,
) -> CasReadback:
    """Classify an unacknowledged floor CAS using a single `read_checkpoint` and nothing else.

    * `NOT_APPLIED`: the observed floor equals `expected_old` (epoch, digest and version).
    * `APPLIED`: the observed floor has the epoch and digest of `proposed` and the version that
      follows `expected_old.version` by exactly one step. Both runtimes store the version as
      `v:<floor_seq>` and a CAS increments `floor_seq` by one; `proposed.version` is ignored,
      exactly as the CAS ignores it.
    * `DIVERGENT`: anything else, including an `expected_old.version` that is not `v:<seq>`.

    This function only informs. It issues no receipt, authorizes nothing, does not retry the CAS
    and performs no write; the result is a point-in-time observation that another writer may
    already have changed. `APPLIED` proves only where the floor is, not which release was
    verified nor that the final checks passed. Any other writer that advances the floor by one
    step to the same epoch and digest is indistinguishable from the CAS: an administrative
    `publish_key_state`, a `compare_and_swap_decomposition_head` (it bumps the version and keeps
    epoch and digest) or, in the local runtime, a key-state advance. Never retry automatically: any new
    attempt must repeat full verification (see RUNBOOK.md section 4).

    A read failure propagates the runtime's existing redacted exception, which may itself be
    `CommitOutcomeUnknownError` if the commit of this read is lost; it is never turned into a
    state. Works with any object that follows the `ProtectedRuntime` protocol.
    """
    observation = observe_cas_readback(runtime, checkpoint_register, expected_old, proposed)
    return CasReadback(_TO_CAS_OUTCOME[observation.outcome], observation.evidence)


@dataclass(frozen=True)
class DecompositionHeadState:
    """Stage-5 register value: canonical JSON of the head locator (or None) and its epoch."""

    locator_json: str | None
    epoch: int

    @classmethod
    def of(cls, locator: object, epoch: object) -> "DecompositionHeadState":
        """Validate one `(locator, epoch)` pair; epoch 0 means, and only means, no head."""
        try:
            number = safe_int(epoch, minimum=0)
            if locator is not None:
                validate_locator(locator, expected_type=DECOMPOSITION_HEAD_SCHEMA)
            text = None if locator is None else canonicalize(locator).decode("utf-8")
        except (ValueError, TypeError):
            raise ProtectedRuntimeError("runtime: invalid decomposition head state") from None
        if (text is None) != (number == 0):
            raise ProtectedRuntimeError("runtime: invalid decomposition head state")
        return cls(text, number)

    @property
    def locator(self) -> dict[str, Any] | None:
        """Fresh copy of the locator."""
        return None if self.locator_json is None else loads_strict(self.locator_json)


@dataclass(frozen=True)
class Stage5Observation:
    """Everything the Stage-5 CAS is conditional on: Stage-5 head, full floor and key-state head."""

    decomposition: DecompositionHeadState
    floor: Floor
    key_head_json: str

    @classmethod
    def of(cls, decomposition: object, floor: object, key_head_locator: object) -> "Stage5Observation":
        """Validate the three parts; the canonical key-head locator includes its content digest."""
        if type(decomposition) is not DecompositionHeadState:
            raise ProtectedRuntimeError("runtime: invalid decomposition head state")
        try:
            if type(floor) is not Floor:
                raise ValueError("floor")
            floor.validate()
        except (ValueError, TypeError):
            raise ProtectedRuntimeError("runtime: invalid Floor") from None
        try:
            validate_locator(key_head_locator, expected_type=HEAD)
            text = canonicalize(key_head_locator).decode("utf-8")
        except (ValueError, TypeError):
            raise ProtectedRuntimeError("runtime: invalid key-state head locator") from None
        return cls(decomposition, floor, text)

    @property
    def key_head_locator(self) -> dict[str, Any]:
        """Fresh copy of the key-state head locator."""
        return loads_strict(self.key_head_json)


@dataclass(frozen=True)
class DecompositionCasReadback:
    """Immutable observation: the classified state and the joint Stage-5 state that was read."""

    outcome: CasOutcome
    observed: Stage5Observation

    @property
    def readback_outcome(self) -> ReadbackOutcome:
        """Shared read-only outcome corresponding to ``self.outcome``."""
        return _FROM_CAS_OUTCOME[self.outcome]


def observe_decomposition_cas_readback(
    runtime: Any, decomposition_head_register: str,
    expected_old: DecompositionHeadState, proposed: DecompositionHeadState, *,
    expected_floor: Floor, expected_key_head_locator: dict[str, Any],
) -> ReadbackObservation[Stage5Observation]:
    """Classify an unacknowledged Stage-5 CAS via the shared single read-only readback contract."""
    before = Stage5Observation.of(expected_old, expected_floor, expected_key_head_locator)
    if type(proposed) is not DecompositionHeadState:
        raise ProtectedRuntimeError("runtime: invalid decomposition head state")
    if proposed.epoch != expected_old.epoch + 1:
        raise ProtectedRuntimeError("runtime: non-monotonic Stage 5 floor")
    if runtime.pins.decomposition_head_register != decomposition_head_register:
        raise ProtectedRuntimeError("runtime: register mismatch")
    version = _next_version(expected_floor.version)

    def read() -> Stage5Observation:
        snap = runtime.observe_coherent_state_and_clock()
        head = DecompositionHeadState.of(snap["decomposition_head_locator"], snap["decomposition_floor_epoch"])
        return Stage5Observation.of(head, snap["floor"], snap["key_state_head_locator"])

    def classify(observed: Stage5Observation) -> ReadbackObservation[Stage5Observation]:
        outcome = ReadbackOutcome.DIVERGENT
        if observed == before:
            outcome = ReadbackOutcome.NOT_APPLIED
        elif version is not None and observed == Stage5Observation(
            proposed, Floor(expected_floor.epoch, expected_floor.head_digest, version), before.key_head_json,
        ):
            outcome = ReadbackOutcome.APPLIED
        return ReadbackObservation(outcome, observed)

    return observe_once(read, classify)


def classify_decomposition_cas_outcome(
    runtime: Any, decomposition_head_register: str,
    expected_old: DecompositionHeadState, proposed: DecompositionHeadState, *,
    expected_floor: Floor, expected_key_head_locator: dict[str, Any],
) -> DecompositionCasReadback:
    """Classify an unacknowledged Stage-5 CAS using a single `observe_coherent_state_and_clock`.

    Pass the same expectations as the CAS. The Stage-5 head, the full floor (epoch, digest,
    version) and the key-state head are read together under one lock and compared as a whole:

    * `NOT_APPLIED`: all of them still equal what the CAS expected.
    * `APPLIED`: the Stage-5 head is exactly `proposed`, the key-state head is unchanged and the
      floor kept its epoch and digest with its version exactly one step after `expected_floor`.
      The locator is content-addressed, so this identifies the published head, but not which
      process published it.
    * `DIVERGENT`: anything else, including a proposed head that IS live but whose floor or
      key-state head moved afterwards. `observed` carries every field for the reconciliation.

    The limits of `classify_cas_outcome` apply: it authorizes nothing, never retries and never
    writes. The coherent read samples the authenticated clock, so a regressed clock makes the read
    fail with the runtime's own error and yields no outcome.
    """
    observation = observe_decomposition_cas_readback(
        runtime, decomposition_head_register, expected_old, proposed,
        expected_floor=expected_floor, expected_key_head_locator=expected_key_head_locator,
    )
    return DecompositionCasReadback(_TO_CAS_OUTCOME[observation.outcome], observation.evidence)
