"""Meta reference ``ProviderTransportPort`` and dual-sided 7B orchestration (NON-PRODUCTION).

``MetaReferenceTransportAdapter`` wraps ``MetaReferenceHarness`` behind the same
``ProviderTransportPort`` / ``TransportFactoryPort`` seam as ``PipeboardHttpTransport``. Before any request
it reads the durable ledger and requires the call's reservation to be ``reserved`` with its dispatch intent
persisted (phase 2) and bound to the same admission, query and side. Only ``LiveProviderExecutor`` moves a
row there: after ``LiveReservationService`` reserved the ``(authorization digest, nonce)`` pair, the executor
claimed it under the shared advisory lease, materialized the credential and persisted the intent. The time
spent on that read is charged to the dispatch deadline. Every failure after dispatch settles the reservation
``in_doubt`` and is never retried.

A direct ``fetch`` leaves the ledger phase unchanged, so each ``(authorization digest, nonce)`` pair is also
claimed once per process before its request, whatever adapter, factory, ledger instance or database asks: moving
or copying a ledger does not make its reservations dispatchable again. Across processes the guard is the
executor's atomic ledger claim.

``run_dual_7b_calls`` drives the candidate then the reference side through their own injected reservation
services / executors. Isolation is decided on the receipts the ledgers actually hold (authorizations, nonces,
provider targets, reservations, executions, consumptions, results), never on side labels alone, and
``reconcile_7b_outcomes`` re-reads those receipts before comparing facts. Results and receipts must be
P1-signed, because the external 7B verification rejects unsigned ones after the reservations are consumed.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import threading
import time
from typing import Any, Final

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.application.collection import LiveCallExecutionOutcome
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, ExecutionReceipt
from smart_ads.contracts.gate3 import MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.schemas import CanonicalQueryContract, CollectionResult
from smart_ads.ports.cell_runtime import EnvelopeSignerPort, ExpectedInventoryPort
from smart_ads.ports.provider import AdmittedProviderCall, ProviderObservationBatch
from smart_ads.reconciliation.bundle_executions import CANDIDATE_PROVIDER_TARGET_REF, REFERENCE_PROVIDER_TARGET_REF
from smart_ads.reconciliation.bundle_native import NativeRequestProjection
from smart_ads.reconciliation.bundle_reconcile import Reconciliation7BResult
from tools.provider_runtime.executor import FinalizedConsumption, LiveProviderExecutor, execute_live_call
from tools.provider_runtime.ports import (
    AuthorizationResolverPort,
    CredentialHandle,
    ProviderTransportPort,
    TransportFactoryPort,
)
from tools.provider_runtime.reservation_ledger import (
    PHASE_DISPATCH_STARTED,
    PHASE_RESERVED,
    ReservationKey,
    ReservationLedger,
    ReservationRow,
)
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.readiness_ops.meta_reference_harness import MetaReferenceHarness
from tools.readiness_ops.pipeboard_transport import BearerCredentialPort

_REFERENCE_SIDE: Final[str] = "reference"
_SIDES: Final[tuple[str, str]] = ("candidate", "reference")
_TARGETS: Final[Mapping[str, str]] = {"candidate": CANDIDATE_PROVIDER_TARGET_REF, "reference": REFERENCE_PROVIDER_TARGET_REF}
_REFERENCE_ACTION: Final[str] = "provider_call_7b_reference"
_RESERVATION_SCHEMA: Final[str] = "smart_ads/authorization_reservation_record/v1"

MAX_TRACKED_DISPATCH_CLAIMS: Final[int] = 262_144


class _DispatchClaims:
    """Bounded one-use registry of dispatched reservations; it never evicts and fails closed when full.

    The key is the ledger's own primary key, not its storage: an authorization and its nonce are single-use, so a
    database file reopened at another path, or the same receipt reserved in a second database, is refused too.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: set[ReservationKey] = set()

    def claim(self, key: ReservationKey) -> None:
        with self._lock:
            if key in self._seen:
                raise ClosedValidationError("meta_transport: reservation was already dispatched")
            if len(self._seen) >= MAX_TRACKED_DISPATCH_CLAIMS:
                raise ClosedValidationError("meta_transport: dispatch claim memory exhausted")
            self._seen.add(key)


_DISPATCH_CLAIMS: Final[_DispatchClaims] = _DispatchClaims()


class Dual7BIsolationError(ClosedValidationError):
    """Candidate and reference sides are not isolated (shared key, nonce, reservation or executor)."""


@dataclass(frozen=True, slots=True)
class MetaReferenceBinding:
    """Private reference-side binding: provider account id and provider id -> resource_ref map.

    ``repr`` is redacted so the account id never reaches logs or error text.
    """

    account_id: str = field(repr=False)
    provider_id_to_resource_ref: Mapping[str, str] = field(repr=False)
    currency: str = "BRL"

    def __post_init__(self) -> None:
        if type(self.account_id) is not str or not self.account_id:
            raise ClosedValidationError("meta_transport: account_id must be non-empty str")
        if not isinstance(self.provider_id_to_resource_ref, Mapping) or not self.provider_id_to_resource_ref:
            raise ClosedValidationError("meta_transport: provider_id_to_resource_ref must be non-empty Mapping")
        if type(self.currency) is not str or not self.currency:
            raise ClosedValidationError("meta_transport: currency must be non-empty str")


def _check_deadline(deadline_seconds: object) -> int:
    if type(deadline_seconds) is not int or not (1 <= deadline_seconds <= MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS):
        raise ClosedValidationError("meta_transport: invalid deadline_seconds")
    return deadline_seconds


class MetaReferenceTransportAdapter(ProviderTransportPort):
    """One-shot ``ProviderTransportPort`` for the 7B reference side over ``MetaReferenceHarness``."""

    def __init__(
        self,
        harness: MetaReferenceHarness,
        credential: BearerCredentialPort,
        *,
        ledger: ReservationLedger,
        binding: MetaReferenceBinding,
        retrieved_at_builder: Callable[[AdmittedProviderCall], str],
    ) -> None:
        if type(harness) is not MetaReferenceHarness:
            raise ClosedValidationError("meta_transport: expected MetaReferenceHarness")
        if not isinstance(ledger, ReservationLedger):
            raise ClosedValidationError("meta_transport: expected ReservationLedger")
        if not isinstance(credential, BearerCredentialPort):
            raise ClosedValidationError("meta_transport: expected BearerCredentialPort")
        if type(binding) is not MetaReferenceBinding:
            raise ClosedValidationError("meta_transport: expected MetaReferenceBinding")
        if not callable(retrieved_at_builder):
            raise ClosedValidationError("meta_transport: retrieved_at_builder must be callable")
        self._harness, self._cred, self._binding = harness, credential, binding
        self._ledger, self._retrieved_at_builder = ledger, retrieved_at_builder
        self._lock = threading.Lock()
        self._closed = False
        self._projection: NativeRequestProjection | None = None

    @property
    def native_request_projection(self) -> NativeRequestProjection | None:
        """Redacted ``native_request_projection/v1`` of the dispatched request (``None`` before fetch)."""
        return self._projection

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def _claim(self, call: object, deadline_seconds: object) -> tuple[AdmittedProviderCall, int, str]:
        with self._lock:
            if self._closed:
                raise ClosedValidationError("meta_transport: transport already closed")
            self._closed = True
        if type(call) is not AdmittedProviderCall:
            raise ClosedValidationError("meta_transport: expected AdmittedProviderCall")
        if call.call_side != _REFERENCE_SIDE:
            raise ClosedValidationError("meta_transport: reference transport only serves call_side='reference'")
        if call.reservation_locator.artifact_type != _RESERVATION_SCHEMA:
            raise ClosedValidationError("meta_transport: call is not bound to a reservation record")
        deadline = _check_deadline(deadline_seconds)
        try:
            retrieved_at = self._retrieved_at_builder(call)
        except Exception:  # noqa: BLE001 - never leak callback internals, whatever the exception type
            raise ClosedValidationError("meta_transport: retrieved_at_builder failed") from None
        if type(retrieved_at) is not str:
            raise ClosedValidationError("meta_transport: retrieved_at_builder must return str")
        _DISPATCH_CLAIMS.claim(self._require_dispatch_reservation(call))
        return call, deadline, retrieved_at

    def _require_dispatch_reservation(self, call: AdmittedProviderCall) -> ReservationKey:
        """The durable row, not the locator, proves the executor claimed this call and persisted its intent."""
        try:
            row = self._ledger.get(call.reservation_locator)
        except Exception:  # noqa: BLE001 - redact storage internals
            raise ClosedValidationError("meta_transport: reservation ledger unavailable") from None
        if row is None or row.reservation_locator != call.reservation_locator:
            raise ClosedValidationError("meta_transport: no reservation in the ledger for this call")
        if row.state != "reserved" or row.phase != PHASE_DISPATCH_STARTED:
            raise ClosedValidationError("meta_transport: reservation is not claimed for dispatch")
        subject = row.authorization.subject
        if (
            row.authorization.action != _REFERENCE_ACTION
            or subject.call_side != call.call_side
            or subject.provider_target_ref != _TARGETS[_REFERENCE_SIDE]
            or subject.admitted_collection_locator != call.admitted_collection_locator
            or subject.canonical_query_digest != call.canonical_query.canonical_query_digest
        ):
            raise ClosedValidationError("meta_transport: reservation is bound to another call")
        return row.key

    def fetch(self, call: AdmittedProviderCall, *, deadline_seconds: int) -> ProviderObservationBatch:
        """Run exactly one bounded Graph Insights request for a reserved reference call."""
        started = time.monotonic()
        checked, deadline, retrieved_at = self._claim(call, deadline_seconds)
        projection, batch = self._harness.fetch_reference_batch(
            checked,
            account_id=self._binding.account_id,
            credential=self._cred,
            deadline_seconds=deadline,
            provider_id_to_resource_ref=self._binding.provider_id_to_resource_ref,
            retrieved_at_utc=retrieved_at,
            currency=self._binding.currency,
            not_after_monotonic=started + deadline,
        )
        self._projection = projection
        return batch


class MetaReferenceTransportFactory(TransportFactoryPort):
    """``TransportFactoryPort`` building one ``MetaReferenceTransportAdapter`` per dispatch."""

    def __init__(
        self,
        harness: MetaReferenceHarness,
        *,
        ledger: ReservationLedger,
        binding: MetaReferenceBinding,
        retrieved_at_builder: Callable[[AdmittedProviderCall], str],
    ) -> None:
        if type(harness) is not MetaReferenceHarness:
            raise ClosedValidationError("meta_transport: expected MetaReferenceHarness")
        if not isinstance(ledger, ReservationLedger):
            raise ClosedValidationError("meta_transport: expected ReservationLedger")
        if type(binding) is not MetaReferenceBinding:
            raise ClosedValidationError("meta_transport: expected MetaReferenceBinding")
        if not callable(retrieved_at_builder):
            raise ClosedValidationError("meta_transport: retrieved_at_builder must be callable")
        self._harness, self._ledger, self._binding, self._builder = harness, ledger, binding, retrieved_at_builder
        self.built: list[MetaReferenceTransportAdapter] = []

    def build_transport(self, credential: CredentialHandle) -> ProviderTransportPort:
        if not isinstance(credential, BearerCredentialPort):
            raise ClosedValidationError("meta_transport: expected BearerCredentialPort")
        adapter = MetaReferenceTransportAdapter(
            self._harness, credential, ledger=self._ledger, binding=self._binding, retrieved_at_builder=self._builder
        )
        self.built.append(adapter)
        return adapter


@dataclass(frozen=True, slots=True)
class Live7BSide:
    """Injected ports for one 7B side; each side owns its reservation service and executor.

    ``ledger`` must be the instance both the reservation service and the executor were built on, and all three
    of ``signer_port``, the service's and the executor's signers are required.
    """

    call_side: str
    bundle: AdmittedCollectionBundle
    reservations: LiveReservationService
    authorizations: AuthorizationResolverPort
    executor: LiveProviderExecutor
    inventory_port: ExpectedInventoryPort
    ledger: ReservationLedger
    signer_port: EnvelopeSignerPort


@dataclass(frozen=True, slots=True)
class Live7BSideOutcome:
    """One consumed 7B side: the authorization its ledger reserved, reservation, signed result and consumption."""

    call_side: str
    authorization: AuthorizationReceipt
    reservation_locator: ArtifactLocator
    outcome: LiveCallExecutionOutcome
    finalized: FinalizedConsumption


@dataclass(frozen=True, slots=True)
class Dual7BOutcome:
    """Both consumed 7B sides (``effect_authorized`` stays ``False``: evidence only)."""

    candidate: Live7BSideOutcome
    reference: Live7BSideOutcome
    effect_authorized: bool = False


@dataclass(frozen=True, slots=True)
class _EffectiveReceipts:
    """Receipts read back from a side's ledger: what was really reserved, executed and consumed."""

    authorization: AuthorizationReceipt
    reservation_locator: ArtifactLocator
    execution: ExecutionReceipt
    consumption: AuthorizationConsumptionRecord


def _is_signed(envelope: Any) -> bool:
    integrity = envelope.integrity
    return type(integrity) is P1Integrity and integrity.is_signed


def _resolve_authorization(side: Live7BSide) -> AuthorizationReceipt:
    try:
        auth = side.authorizations.resolve_authorization(
            admitted_collection_locator=side.bundle.locator, call_side=side.call_side
        )
    except Exception:  # noqa: BLE001 - redacted
        raise Dual7BIsolationError(f"dual_7b: {side.call_side} authorization unresolved") from None
    if type(auth) is not AuthorizationReceipt:
        raise Dual7BIsolationError(f"dual_7b: {side.call_side} authorization not bound to its side")
    _check_authorization(side.call_side, auth)
    return auth


def _check_authorization(call_side: str, auth: AuthorizationReceipt) -> None:
    if auth.subject.call_side != call_side:
        raise Dual7BIsolationError(f"dual_7b: {call_side} authorization not bound to its side")
    if auth.subject.provider_target_ref != _TARGETS[call_side]:
        raise Dual7BIsolationError("dual_7b: candidate and reference must use distinct authorization ids and provider targets")
    if not _is_signed(auth):
        raise Dual7BIsolationError(f"dual_7b: {call_side} authorization must be P1-signed")


def _check_authorizations_isolated(c_auth: AuthorizationReceipt, r_auth: AuthorizationReceipt) -> None:
    if c_auth.locator() == r_auth.locator() or c_auth.single_use_nonce == r_auth.single_use_nonce:
        raise Dual7BIsolationError("dual_7b: candidate and reference must use distinct authorizations and nonces")
    if c_auth.authorization_id == r_auth.authorization_id or c_auth.subject.provider_target_ref == r_auth.subject.provider_target_ref:
        raise Dual7BIsolationError("dual_7b: candidate and reference must use distinct authorization ids and provider targets")
    if c_auth.migration_run_context_locator != r_auth.migration_run_context_locator:
        raise Dual7BIsolationError("dual_7b: candidate and reference must belong to one migration run")
    if c_auth.subject.canonical_query_digest != r_auth.subject.canonical_query_digest:
        raise Dual7BIsolationError("dual_7b: candidate and reference must share one canonical query")


def _check_wiring(side: Live7BSide) -> None:
    """Refuse, before any reservation, a side whose receipts would be unsigned or land in another ledger."""
    if not isinstance(side.ledger, ReservationLedger) or not isinstance(side.signer_port, EnvelopeSignerPort):
        raise Dual7BIsolationError(f"dual_7b: {side.call_side} requires a ReservationLedger and an EnvelopeSignerPort")
    for component in (side.reservations, side.executor):
        # provider_runtime exposes neither attribute publicly; a missing one fails closed.
        if getattr(component, "_ledger", None) is not side.ledger:
            raise Dual7BIsolationError(f"dual_7b: {side.call_side} reservation service and executor must use the side's ledger")
        if not isinstance(getattr(component, "_signer", None), EnvelopeSignerPort):
            raise Dual7BIsolationError(f"dual_7b: {side.call_side} reservation service and executor must sign their receipts")


def _check_sides(candidate: Live7BSide, reference: Live7BSide) -> tuple[AuthorizationReceipt, AuthorizationReceipt]:
    for side, expected in ((candidate, _SIDES[0]), (reference, _SIDES[1])):
        if type(side) is not Live7BSide or side.call_side != expected:
            raise Dual7BIsolationError(f"dual_7b: expected Live7BSide for call_side={expected!r}")
        if type(side.bundle) is not AdmittedCollectionBundle or side.bundle.admitted.collection_purpose != "live_verification_7b":
            raise Dual7BIsolationError("dual_7b: both sides require a live_verification_7b admission")
    if candidate.executor is reference.executor or candidate.reservations is reference.reservations:
        raise Dual7BIsolationError("dual_7b: candidate and reference must use distinct executors and reservation services")
    if candidate.bundle.admitted.canonical_query_digest != reference.bundle.admitted.canonical_query_digest:
        raise Dual7BIsolationError("dual_7b: candidate and reference must share one canonical query")
    _check_wiring(candidate)
    _check_wiring(reference)
    c_auth, r_auth = _resolve_authorization(candidate), _resolve_authorization(reference)
    _check_authorizations_isolated(c_auth, r_auth)
    return c_auth, r_auth


def _read_row(ledger: ReservationLedger, locator: ArtifactLocator, call_side: str) -> ReservationRow:
    try:
        row = ledger.get(locator)
    except Exception:  # noqa: BLE001 - redact storage internals
        raise Dual7BIsolationError(f"dual_7b: {call_side} reservation ledger unavailable") from None
    if row is None or row.reservation_locator != locator:
        raise Dual7BIsolationError(f"dual_7b: {call_side} reservation is not in its ledger")
    return row


def _reserve_side(side: Live7BSide, auth: AuthorizationReceipt) -> ArtifactLocator:
    """Reserve, then prove the ledger holds exactly the authorization the isolation check approved."""
    loc = side.reservations.reserve_admitted_call(admitted_collection_locator=side.bundle.locator, call_side=side.call_side)
    row = _read_row(side.ledger, loc, side.call_side)
    if row.authorization.locator() == auth.locator() and _is_signed(row.record) and (row.state, row.phase) == ("reserved", PHASE_RESERVED):
        return loc
    try:
        # Terminal before any claim: the unapproved reservation can never be dispatched.
        side.ledger.mark_in_doubt(row.key, reason="pre_dispatch_freshness_failure", failure_code="dual_7b_isolation_failure",
                                  phases=(PHASE_RESERVED,))
    except Exception:  # noqa: BLE001, S110 - the isolation refusal below must not be masked
        pass
    raise Dual7BIsolationError(f"dual_7b: {side.call_side} reserved receipt differs from the isolated authorization")


def _effective_receipts(ledger: ReservationLedger, side: Live7BSideOutcome) -> _EffectiveReceipts:
    """Read one side's receipts back from ``ledger`` and require the in-memory outcome to match them exactly."""
    name = side.call_side
    row = _read_row(ledger, side.reservation_locator, name)
    try:
        stored = ledger.get_consumption(row.key)
        if row.state != "consumed" or stored is None:
            raise Dual7BIsolationError(f"dual_7b: {name} reservation was not consumed")
        execution = ExecutionReceipt.from_dict(loads_strict_json(stored.execution_json), require_signed=True)
        consumption = AuthorizationConsumptionRecord.from_dict(loads_strict_json(stored.consumption_json), require_signed=True)
    except Dual7BIsolationError:
        raise
    except Exception:  # noqa: BLE001 - redact storage internals
        raise Dual7BIsolationError(f"dual_7b: {name} receipts are unsigned or unreadable") from None
    auth, result = row.authorization, side.outcome.result
    _check_authorization(name, auth)
    result_loc = ArtifactLocator.for_canonical_bytes(CollectionResult.SCHEMA, canonicalize_jcs(result.to_dict()))
    pairs = (
        (side.authorization.locator(), auth.locator()), (side.finalized.execution_locator, execution.locator()),
        (side.finalized.consumption_locator, consumption.locator()), (side.outcome.result_locator, result_loc),
        (execution.action_result_locator, result_loc), (execution.reservation_locator, row.reservation_locator),
        (result.admitted_collection_locator, auth.subject.admitted_collection_locator), (result.call_side, name),
    )
    if any(claimed != actual for claimed, actual in pairs):
        raise Dual7BIsolationError(f"dual_7b: {name} outcome differs from the receipts in its ledger")
    if not _is_signed(result) or not _is_signed(row.record):
        raise Dual7BIsolationError(f"dual_7b: {name} result and reservation must be P1-signed")
    return _EffectiveReceipts(auth, row.reservation_locator, execution, consumption)


def _check_receipts_isolated(cand: _EffectiveReceipts, ref: _EffectiveReceipts) -> None:
    _check_authorizations_isolated(cand.authorization, ref.authorization)
    for name, left, right in (
        ("reservation", cand.reservation_locator, ref.reservation_locator),
        ("execution", cand.execution.locator(), ref.execution.locator()),
        ("consumption", cand.consumption.locator(), ref.consumption.locator()),
        ("result", cand.execution.action_result_locator, ref.execution.action_result_locator),
    ):
        if left == right:
            raise Dual7BIsolationError(f"dual_7b: sides share one {name}")


def _run_side(side: Live7BSide, auth: AuthorizationReceipt) -> tuple[Live7BSideOutcome, _EffectiveReceipts]:
    loc = _reserve_side(side, auth)
    outcome, finalized = execute_live_call(
        executor=side.executor,
        bundle=side.bundle,
        call_side=side.call_side,
        reservation_locator=loc,
        inventory_port=side.inventory_port,
        signer_port=side.signer_port,
    )
    done = Live7BSideOutcome(side.call_side, auth, loc, outcome, finalized)
    return done, _effective_receipts(side.ledger, done)


def run_dual_7b_calls(*, candidate: Live7BSide, reference: Live7BSide) -> Dual7BOutcome:
    """Reserve+execute the candidate, then the reference, each via its own ``execute_live_call``.

    Wiring and isolation are checked before any reservation (zero I/O on refusal) and again on each reserved
    row before its dispatch. The reference side never starts unless the candidate side consumed its
    reservation; nothing is retried.
    """
    c_auth, r_auth = _check_sides(candidate, reference)
    cand, cand_receipts = _run_side(candidate, c_auth)
    ref, ref_receipts = _run_side(reference, r_auth)
    _check_receipts_isolated(cand_receipts, ref_receipts)
    return Dual7BOutcome(cand, ref)


def reconcile_7b_outcomes(
    dual: Dual7BOutcome,
    *,
    candidate_ledger: ReservationLedger,
    reference_ledger: ReservationLedger,
    harness: MetaReferenceHarness,
    tolerance_profiles: Mapping[str, Mapping[str, Any]],
    gate3_selection_locator: ArtifactLocator,
    canonical_query_contract: CanonicalQueryContract,
    authorized_certification_scope: str,
    migration_run_context_locator: ArtifactLocator,
) -> Reconciliation7BResult:
    """Reconcile candidate vs reference only after both ledgers confirm two isolated, consumed, signed calls."""
    if type(dual) is not Dual7BOutcome:
        raise ClosedValidationError("dual_7b: expected Dual7BOutcome")
    if (dual.candidate.call_side, dual.reference.call_side) != _SIDES:
        raise Dual7BIsolationError("dual_7b: outcome sides are swapped")
    if type(harness) is not MetaReferenceHarness:
        raise ClosedValidationError("dual_7b: expected MetaReferenceHarness")
    if not isinstance(candidate_ledger, ReservationLedger) or not isinstance(reference_ledger, ReservationLedger):
        raise ClosedValidationError("dual_7b: expected a ReservationLedger per side")
    if type(canonical_query_contract) is not CanonicalQueryContract:
        raise ClosedValidationError("dual_7b: expected CanonicalQueryContract")
    cand, ref = _effective_receipts(candidate_ledger, dual.candidate), _effective_receipts(reference_ledger, dual.reference)
    _check_receipts_isolated(cand, ref)
    if cand.authorization.migration_run_context_locator != migration_run_context_locator:
        raise Dual7BIsolationError("dual_7b: receipts belong to another migration run")
    if cand.authorization.subject.canonical_query_digest != canonical_query_contract.canonical_query_digest:
        raise Dual7BIsolationError("dual_7b: receipts authorize another canonical query")
    return harness.reconcile_candidate_vs_reference(
        candidate_result=dual.candidate.outcome.result,
        reference_result=dual.reference.outcome.result,
        tolerance_profiles=tolerance_profiles,
        gate3_selection_locator=gate3_selection_locator,
        canonical_query_contract=canonical_query_contract,
        authorized_certification_scope=authorized_certification_scope,
        migration_run_context_locator=migration_run_context_locator,
    )
