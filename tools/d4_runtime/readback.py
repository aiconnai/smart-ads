"""Read-only classification of a floor CAS whose commit outcome is unknown (NON-PRODUCTION).

After `CommitOutcomeUnknownError` the caller cannot tell whether the floor advanced. This
module answers that one question by READING the checkpoint register. It only informs: it
issues no receipt, authorizes no effect, never calls `compare_and_swap` and never writes.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from typing import Final

from tools.d4_runtime.errors import ProtectedRuntimeError
from tools.governance.decomposition_runtime import Floor, ProtectedRuntime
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
    `publish_key_state`, or, in the local runtime, `compare_and_swap_decomposition_head` and a
    key-state advance. Never retry automatically: any new
    attempt must repeat full verification (see RUNBOOK.md section 4).

    A read failure propagates the runtime's existing redacted exception, which may itself be
    `CommitOutcomeUnknownError` if the commit of this read is lost; it is never turned into a
    state. Works with any object that follows the `ProtectedRuntime` protocol.
    """
    observation = observe_cas_readback(runtime, checkpoint_register, expected_old, proposed)
    return CasReadback(_TO_CAS_OUTCOME[observation.outcome], observation.evidence)
