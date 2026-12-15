"""Pre-I/O reservation: first freshness check, authorization binding, durable CAS (NON-PRODUCTION).

``LiveReservationService`` satisfies ``smart_ads.ports.cell_runtime.ReservationPort``. Order, per
ADR-0001 §5.3 L934–947 and §12.4: resolve the admitted collection, bind the authorization to it,
resolve the CURRENT Gate-3 selection, run the shared freshness equations against an authenticated
clock, observe the authority head, and only then CAS ``(authorization digest, nonce)`` to
``reserved``. Every failure here happens BEFORE any credential lookup: nothing is reserved and all
external I/O counters stay at zero.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import TypeVar

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.ports.cell_runtime import (
    ClockAttestationPort,
    EnvelopeSignerPort,
    ResolvedClockState,
    ResolvedGate3SelectionState,
)

from tools.provider_runtime.ports import (
    AdmittedCallResolverPort,
    AuthorityHead,
    AuthorityHeadPort,
    AuthorizationResolverPort,
    Gate3SelectionResolverPort,
    LiveCallError,
    ReservationConflictError,
    ReservationRefusedError,
    RestorationQuarantineError,
)
from tools.provider_runtime.reservation_ledger import FaultHook, ReservationFacts, ReservationLedger
from tools.provider_runtime.revalidation import (
    CheckFailure,
    FreshnessInputs,
    check_authorization_binding,
    check_freshness,
    expected_selection,
)
from tools.provider_runtime.sealing import seal_envelope

_T = TypeVar("_T")


def _guarded(name: str, action: Callable[[], _T]) -> _T:
    """Run a port call; collapse any failure into a redacted refusal (no exception text kept)."""
    try:
        return action()
    except LiveCallError:
        raise
    except Exception:
        raise ReservationRefusedError(f"{name}_failed") from None


def reservation_id_for(authorization: AuthorizationReceipt) -> str:
    """Deterministic, collision-resistant reservation id for one (authorization, nonce) pair."""
    seed = f"{authorization.locator().content_digest}|{authorization.single_use_nonce}"
    return "reservation-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


class LiveReservationService:
    """Creates the durable, call-bound ``reserved`` row and returns its typed locator."""

    def __init__(
        self,
        *,
        ledger: ReservationLedger,
        bundles: AdmittedCallResolverPort,
        authorizations: AuthorizationResolverPort,
        clock_port: ClockAttestationPort,
        selection_port: Gate3SelectionResolverPort,
        authority_port: AuthorityHeadPort,
        signer_port: EnvelopeSignerPort | None = None,
        fault_hook: FaultHook | None = None,
    ) -> None:
        self._ledger = ledger
        self._bundles = bundles
        self._authorizations = authorizations
        self._clock = clock_port
        self._selection = selection_port
        self._authority = authority_port
        self._signer = signer_port
        self._fault_hook = fault_hook

    def _fault(self, point: str) -> None:
        if self._fault_hook is not None:
            self._fault_hook(point)

    def reserve_admitted_call(
        self, *, admitted_collection_locator: ArtifactLocator, call_side: str
    ) -> ArtifactLocator:
        """Reserve one admitted live call; raises ``ReservationRefusedError`` with zero I/O."""
        if type(call_side) is not str or not isinstance(admitted_collection_locator, ArtifactLocator):
            raise ReservationRefusedError("invalid_reservation_arguments")
        bundle = self._resolve_bundle(admitted_collection_locator)
        authorization = self._resolve_authorization(bundle, call_side)
        clock_state = _guarded("clock", self._clock.get_authenticated_clock)
        selection, bounds_now = self._first_check(bundle, authorization, clock_state)
        head = _guarded("authority_head", self._authority.observe_authority_head)
        if type(head) is not AuthorityHead:
            raise ReservationRefusedError("invalid_authority_head")
        record = _build_record(authorization, clock_state)
        sealed, locator, _ = _guarded("sealing", lambda: seal_envelope(record, signer=self._signer))
        facts = ReservationFacts(
            head.epoch, head.digest, selection.locator.content_digest,
            selection.certification_fingerprint_digest, bounds_now[0], bounds_now[1],
        )
        self._fault("reservation.before_reserve")
        try:
            self._ledger.reserve(record=sealed, authorization=authorization, facts=facts)
        except RestorationQuarantineError as exc:
            raise ReservationRefusedError(exc.reason_code) from None
        except ReservationConflictError:
            raise ReservationRefusedError("reservation_conflict") from None
        return locator

    def _resolve_bundle(self, locator: ArtifactLocator) -> AdmittedCollectionBundle:
        bundle = _guarded("admitted_collection", lambda: self._bundles.resolve_admitted(locator))
        if type(bundle) is not AdmittedCollectionBundle or bundle.locator != locator:
            raise ReservationRefusedError("admitted_collection_mismatch")
        return bundle

    def _resolve_authorization(
        self, bundle: AdmittedCollectionBundle, call_side: str
    ) -> AuthorizationReceipt:
        authorization = _guarded(
            "authorization",
            lambda: self._authorizations.resolve_authorization(
                admitted_collection_locator=bundle.locator, call_side=call_side
            ),
        )
        if type(authorization) is not AuthorizationReceipt:
            raise ReservationRefusedError("invalid_authorization")
        try:
            check_authorization_binding(authorization, bundle, call_side)
        except CheckFailure as failure:
            raise ReservationRefusedError(failure.code) from None
        return authorization

    def _first_check(
        self,
        bundle: AdmittedCollectionBundle,
        authorization: AuthorizationReceipt,
        clock_state: ResolvedClockState,
    ) -> tuple[ResolvedGate3SelectionState, tuple[int, int]]:
        locator, role = _expected(bundle)
        selection = _guarded(
            "selection",
            lambda: self._selection.resolve_current_selection(
                selection_locator=locator, expected_role=role, recheck_keys=False
            ),
        )
        try:
            bounds = check_freshness(
                FreshnessInputs(
                    clock_state=clock_state,
                    selection=selection,
                    authorization=authorization,
                    bundle=bundle,
                    expected_selection_locator=locator,
                    expected_role=role,
                )
            )
        except CheckFailure as failure:
            raise ReservationRefusedError(failure.code) from None
        return selection, (bounds.lower_us, bounds.now_us)


def _expected(bundle: AdmittedCollectionBundle) -> tuple[ArtifactLocator, str]:
    try:
        return expected_selection(bundle)
    except CheckFailure as failure:
        raise ReservationRefusedError(failure.code) from None


def _build_record(
    authorization: AuthorizationReceipt, clock_state: ResolvedClockState
) -> AuthorizationReservationRecord:
    auth_loc = authorization.locator()
    return AuthorizationReservationRecord(
        reservation_id=reservation_id_for(authorization),
        migration_run_context_locator=authorization.migration_run_context_locator,
        authorization_locator=auth_loc,
        authorization_receipt_digest=auth_loc.content_digest,
        single_use_nonce=authorization.single_use_nonce,
        action=authorization.action,
        dag_slot=authorization.dag_slot,
        subject=authorization.subject,
        reservation_status="reserved",
        in_doubt_reason=None,
        reserved_at_utc=clock_state.attestation.now_utc,
    )


__all__ = ["LiveReservationService", "reservation_id_for"]
