"""NON-PRODUCTION. Durable start marks for the protected operations of the signed executor.

Each mark is one permanent effect of the writer fence, committed under the ceremony row lock right before the
operation. A revoked or replaced writer cannot commit a mark, and no generation can commit the same mark twice.
The mark is not atomic with the ledger, the provider or the object store. A start without its settling effect means
an unknown result, never permission to retry. No result here authorizes an effect. See ``TRANSITION_CUSTODY.md``.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import time
from typing import Any, Final

from tools.readiness_ops import postgres_fence as fence
from tools.readiness_ops.ceremony_identity import _digest

PUBLICATION_START: Final[str] = "transition:publication"
PUBLICATION_EFFECT: Final[str] = "publication:initial"
MAX_START_SECONDS: Final[float] = 5.0
# Points announced by ``LiveReservationService`` and ``LiveProviderExecutor``, outside any ledger transaction.
_POINTS: Final[dict[str, str]] = {
    "reservation.before_reserve": "reserve",
    "executor.after_second_check": "dispatch",
    "executor.after_response_marked": "response",
}


def transition_id(step: str, side: str) -> str:
    """Effect identifier of one step (reserve, credential, dispatch or response) of one side."""
    return f"transition:{step}:{side}"


def _chain() -> dict[str, str]:
    chain = {}
    for side in ("candidate", "reference"):
        steps = [transition_id(step, side) for step in ("reserve", "credential", "dispatch", "response")]
        chain.update(zip(steps, steps[1:], strict=False))
    return chain | {PUBLICATION_START: PUBLICATION_EFFECT}


# Each start, in execution order, with the later effect that proves its operation returned to a current writer.
SETTLED_BY: Final[dict[str, str]] = _chain()
_RECORDABLE: Final[frozenset[str]] = frozenset({*SETTLED_BY, *SETTLED_BY.values()} - {PUBLICATION_EFFECT})


@dataclass(frozen=True, slots=True, repr=False)
class TransitionCustody:
    """Writer side, bound to one lease, one head and one signed admission."""

    connect: Callable[[], Any]
    lease: fence.WriterLease
    head_digest: str
    admission_digest: str

    def record(self, transition: str) -> None:
        """Commit one mark. The operation may start only if this returns."""
        if transition not in _RECORDABLE:
            raise fence.FenceError("fence: unknown transition")
        payload = _digest(dict(transition=transition, admission=self.admission_digest))
        started = time.monotonic()
        fence.FencedWriter(self.connect, self.lease).write(self.head_digest, transition, payload, lambda cur: None)
        # A slow commit would let the preceding clock check grow old. The mark stays, so the result is in doubt.
        if transition in SETTLED_BY and time.monotonic() - started > MAX_START_SECONDS:
            raise fence.FenceError("fence: transition start took too long")

    def hook(self, side: str, before_fetch: Callable[[], None]) -> Callable[[str], None]:
        """Callback for the reservation service and the provider executor of one side."""
        def fire(point: str) -> None:
            if point == "executor.after_transport_built":
                before_fetch()
            step = _POINTS.get(point)
            if step is not None:
                self.record(transition_id(step, side))

        return fire


def inspect_transitions(connect: Callable[[], Any], ceremony_digest: str) -> dict[str, str]:
    """Supervisor readback after ``revoke``: ``not_started``, ``in_doubt`` or ``settled`` for each start.

    It waits for a mark being committed and refuses an active lease, whose state could still change.
    """
    fence._sha(ceremony_digest, "ceremony_digest")

    def work(cur: Any) -> dict[str, str]:
        fence._verify_schema(cur, fence._current_schema(cur))
        if fence._read(cur, ceremony_digest, lock=True).lease_state != "revoked":
            raise fence.FenceConflictError("fence: revoke the writer before inspecting transitions")
        found = {effect for effect in {*SETTLED_BY, *SETTLED_BY.values()}
                 if fence._find_effect(cur, ceremony_digest, effect) is not None}
        return {start: "settled" if start in found and end in found else
                "in_doubt" if start in found or end in found else "not_started"
                for start, end in SETTLED_BY.items()}

    return fence._run_tx(connect, work)
