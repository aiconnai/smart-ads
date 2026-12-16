"""Live provider executor: claim, credential, durable dispatch intent, second check, finalize (NON-PRODUCTION).

``LiveProviderExecutor`` satisfies ``smart_ads.ports.provider.ProviderPort``. Lifecycle per
ADR-0001 §5.3 L934–950 and §12.4 for one reservation created by ``LiveReservationService``:

1. Bind the call to its durable reservation, admission and authorization (no state change on
   mismatch, counters zero).
2. Claim the reservation (phase 0 -> 1, exactly one executor wins) under a shared lease.
3. Materialize the credential, persist the phase 2 dispatch intent, then run the second freshness check against a fresh authenticated
   clock and the CURRENT Gate-3 selection. Failure => terminal ``in_doubt`` /
   ``pre_dispatch_freshness_failure`` with transport, socket and RPC counters still zero.
4. Build the transport immediately after the check, with no intervening ledger wait.
5. Any failure from here on => terminal ``in_doubt`` / ``ambiguous_external_effect``; never retried.
6. On a response, persist phase 3; ``finalize_consumption`` appends execution + consumption
   records and moves the row to ``consumed`` in one transaction.

The credential handle is zeroized on every path. Error messages are static codes only.
"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from typing import Final, TypeVar

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.application.collection import LiveCallExecutionOutcome, execute_admitted_call
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, ExecutionReceipt
from smart_ads.contracts.gate3 import (
    MAXIMUM_CLOCK_UNCERTAINTY_MS,
    MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from smart_ads.ports.cell_runtime import ClockAttestationPort, EnvelopeSignerPort, ExpectedInventoryPort
from smart_ads.ports.provider import (
    AdmittedProviderCall,
    ExternalIOCounters,
    ProviderObservationBatch,
)

from tools.provider_runtime.ports import (
    AdmittedCallResolverPort,
    AmbiguousExternalEffectError,
    AuthorityHead,
    AuthorityHeadPort,
    CredentialHandle,
    CredentialMaterializerPort,
    FinalizationError,
    Gate3SelectionResolverPort,
    LedgerTransitionError,
    PreDispatchFreshnessError,
    ReservationBindingError,
    ReservationUnavailableError,
    TransportFactoryPort,
)
from tools.provider_runtime.reservation_ledger import (
    PHASE_CLAIMED,
    PHASE_DISPATCH_STARTED,
    PHASE_RESERVED,
    PHASE_RESPONSE_RECEIVED,
    FaultHook,
    ReservationKey,
    ReservationLedger,
    ReservationRow,
    StoredConsumption,
)
from tools.provider_runtime.revalidation import (
    CheckFailure,
    ClockBounds,
    FreshnessInputs,
    check_call_binding,
    check_freshness,
    expected_selection,
)
from tools.provider_runtime.sealing import seal_envelope
from tools.runtime_readback import ReadbackObservation, ReadbackOutcome, observe_once

_T = TypeVar("_T")
_US_PER_S: Final[int] = 1_000_000
_IN_DOUBT_PRE_DISPATCH: Final[str] = "pre_dispatch_freshness_failure"
_IN_DOUBT_AMBIGUOUS: Final[str] = "ambiguous_external_effect"


class _NotInstalled:
    """Singleton returned when a required injected port is missing (never a local fallback)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "NOT_INSTALLED"

    def __bool__(self) -> bool:
        return False


NOT_INSTALLED: Final[_NotInstalled] = _NotInstalled()


class _Ambiguity(Exception):
    """Internal marker for a post-dispatch failure with a static code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class FinalizedConsumption:
    """Locators of the appended execution receipt and consumption record."""

    execution_locator: ArtifactLocator
    consumption_locator: ArtifactLocator
    executed_at_utc: str


def _io(*, sockets: int = 0, rpcs: int = 0, credentials: bool = True) -> ExternalIOCounters:
    looked_up = 1 if credentials else 0
    return ExternalIOCounters(
        credential_lookups=looked_up, token_decryptions=looked_up,
        socket_creations=sockets, provider_rpc_calls=rpcs,
    )


def _port(code: str, action: Callable[[], _T]) -> _T:
    """Call a zero-argument port callable; any failure becomes a static ``CheckFailure``."""
    try:
        return action()
    except CheckFailure:
        raise
    except Exception:
        raise CheckFailure(code) from None


def _zeroize(handle: CredentialHandle | None) -> None:
    if handle is None:
        return
    try:
        handle.zeroize()
    except Exception:  # noqa: S110 - zeroization is best effort and must not leak or mask
        pass


class LiveProviderExecutor:
    """Executes exactly one reserved live provider call; never retries."""

    def __init__(
        self,
        *,
        ledger: ReservationLedger,
        bundles: AdmittedCallResolverPort,
        clock_port: ClockAttestationPort,
        selection_port: Gate3SelectionResolverPort,
        authority_port: AuthorityHeadPort,
        credential_port: CredentialMaterializerPort,
        transport_factory: TransportFactoryPort,
        signer_port: EnvelopeSignerPort | None = None,
        fault_hook: FaultHook | None = None,
    ) -> None:
        self._ledger = ledger
        self._bundles = bundles
        self._clock = clock_port
        self._selection = selection_port
        self._authority = authority_port
        self._credentials = credential_port
        self._factory = transport_factory
        self._signer = signer_port
        self._fault_hook = fault_hook

    def _fault(self, point: str) -> None:
        if self._fault_hook is not None:
            self._fault_hook(point)

    def lease(self) -> AbstractContextManager[None]:
        """Shared lease: ``ReservationLedger.recover`` is refused while any lease is held."""
        return self._ledger.shared_lease()

    # ------------------------------------------------------------------ ProviderPort

    def fetch_observations(self, call: AdmittedProviderCall) -> ProviderObservationBatch:
        """Run the full pre-dispatch + dispatch lifecycle for ``call.reservation_locator``."""
        bundle, row = self._bind(call)
        with self._ledger.shared_lease():
            try:
                self._ledger.claim(row.key)
            except LedgerTransitionError:
                raise ReservationUnavailableError("reservation_already_claimed") from None
            handle, bounds = self._pre_dispatch(bundle, row)
            try:
                try:
                    return self._dispatch(call, row, handle, bounds)
                finally:
                    _zeroize(handle)
            except BaseException as exc:
                # Cancellation can interrupt close/zeroize after I/O but before
                # the caller receives the response. Only the claim owner is here.
                if not isinstance(exc, Exception):
                    self.abandon_after_dispatch(row.reservation_locator, failure_code="dispatch_interrupted")
                raise

    def _bind(self, call: object) -> tuple[AdmittedCollectionBundle, ReservationRow]:
        if type(call) is not AdmittedProviderCall:
            raise ReservationBindingError("invalid_call")
        row = self._ledger.get(call.reservation_locator)
        if row is None:
            raise ReservationUnavailableError("reservation_unknown")
        if row.state != "reserved":
            raise ReservationUnavailableError("reservation_terminal")
        if row.phase != PHASE_RESERVED:
            raise ReservationUnavailableError("reservation_already_claimed")
        try:
            bundle = self._bundles.resolve_admitted(call.admitted_collection_locator)
            if type(bundle) is not AdmittedCollectionBundle:
                raise CheckFailure("admitted_collection_mismatch")
            check_call_binding(
                call, bundle,
                reservation_locator=row.reservation_locator,
                authorization=row.authorization,
                record_subject_jcs=canonicalize_jcs(row.record.subject.to_dict()),
            )
        except CheckFailure as failure:
            raise ReservationBindingError(failure.code) from None
        except Exception:
            raise ReservationBindingError("admitted_collection_unresolved") from None
        return bundle, row

    # ------------------------------------------------------- credential + second check

    def _pre_dispatch(
        self, bundle: AdmittedCollectionBundle, row: ReservationRow
    ) -> tuple[CredentialHandle, ClockBounds]:
        handle: CredentialHandle | None = None
        credentials = False
        canonical = bundle.admitted.canonical_query_contract

        def materialize() -> CredentialHandle:
            return self._credentials.materialize(
                tenant_ref=canonical.tenant_ref,
                binding_ref=canonical.binding_ref,
                account_ref=canonical.account_ref,
            )

        try:
            self._fault("executor.after_claim")
            handle = _port("credential_materialization_failed", materialize)
            credentials = True
            if not isinstance(handle, CredentialHandle):
                raise CheckFailure("invalid_credential_handle")
            self._fault("executor.after_credential")
            self._ledger.mark_dispatch_started(row.key)
            self._fault("executor.after_dispatch_marked")
            bounds = self._second_check(bundle, row)
            self._fault("executor.after_second_check")
            return handle, bounds
        except BaseException as exc:
            code = exc.code if isinstance(exc, CheckFailure) else "pre_dispatch_unexpected_error"
            try:
                _zeroize(handle)
            finally:
                # Cancellation during cleanup must not strand the owner's claim.
                self._ledger.mark_in_doubt(
                    row.key, reason=_IN_DOUBT_PRE_DISPATCH, failure_code=code,
                    phases=(PHASE_CLAIMED, PHASE_DISPATCH_STARTED),
                )
            if isinstance(exc, Exception):
                raise PreDispatchFreshnessError(code, counters=_io(credentials=credentials)) from None
            raise

    def _second_check(self, bundle: AdmittedCollectionBundle, row: ReservationRow) -> ClockBounds:
        head = _port("authority_head_unavailable", self._authority.observe_authority_head)
        if type(head) is not AuthorityHead:
            raise CheckFailure("invalid_authority_head")
        pinned = row.facts
        if head.epoch < pinned.authority_epoch or (
            head.epoch == pinned.authority_epoch and head.digest != pinned.authority_digest
        ):
            raise CheckFailure("authority_head_rollback_or_fork")
        moved = head.epoch > pinned.authority_epoch
        locator, role = expected_selection(bundle)
        selection = _port("selection_resolution_failed", lambda: self._selection.resolve_current_selection(
            selection_locator=locator, expected_role=role, recheck_keys=moved,
        ))
        clock_state = _port("clock_unavailable", self._clock.get_authenticated_clock)
        return check_freshness(FreshnessInputs(
            clock_state=clock_state,  # type: ignore[arg-type]
            selection=selection,  # type: ignore[arg-type]
            authorization=row.authorization,
            bundle=bundle,
            expected_selection_locator=locator,
            expected_role=role,
            pinned_fingerprint_digest=pinned.fingerprint_digest,
            previous_lower_us=pinned.clock_lower_us,
            previous_now_us=pinned.clock_now_us,
        ))

    # ------------------------------------------------------------------ dispatch

    def _dispatch(
        self, call: AdmittedProviderCall, row: ReservationRow, handle: CredentialHandle, bounds: ClockBounds
    ) -> ProviderObservationBatch:
        transport = None
        stage = "transport_build"
        try:
            transport = self._factory.build_transport(handle)
            self._fault("executor.after_transport_built")
            stage = "transport_fetch"
            raw = transport.fetch(call, deadline_seconds=MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS)
            self._fault("executor.after_provider_response")
            stage = "response_validation"
            batch = _accept_batch(raw)
        except BaseException as exc:
            _close(transport)
            code = exc.code if isinstance(exc, _Ambiguity) else f"{stage}_failed"
            self._ledger.mark_in_doubt(
                row.key, reason=_IN_DOUBT_AMBIGUOUS, failure_code=code, phases=(PHASE_DISPATCH_STARTED,),
                recorded_at_us=bounds.now_us,
            )
            if isinstance(exc, Exception):
                raise AmbiguousExternalEffectError(code, counters=_io()) from None
            raise
        _close(transport)
        try:
            self._ledger.mark_response_received(
                row.key, response_digest=jcs_sha256(batch.to_dict()),
                dispatch_now_us=bounds.now_us, dispatch_lower_us=bounds.lower_us,
            )
            self._fault("executor.after_response_marked")
        except BaseException:
            self.abandon_after_dispatch(row.reservation_locator, failure_code="response_recording_failed")
            raise
        return batch

    # ---------------------------------------------------------------- finalization

    def abandon_after_dispatch(self, reservation_locator: ArtifactLocator, *, failure_code: str) -> None:
        """Result production failed after a response: terminal ``in_doubt`` (no-op if not dispatched)."""
        row = self._ledger.get(reservation_locator)
        if row is None or row.state != "reserved":
            return
        try:
            self._ledger.mark_in_doubt(
                row.key, reason=_IN_DOUBT_AMBIGUOUS, failure_code=failure_code,
                phases=(PHASE_DISPATCH_STARTED, PHASE_RESPONSE_RECEIVED),
            )
        except LedgerTransitionError:
            return

    def finalize_consumption(
        self, *, reservation_locator: ArtifactLocator, result_locator: ArtifactLocator
    ) -> FinalizedConsumption:
        """Append execution + consumption and move ``reserved(phase 3) -> consumed`` atomically.

        If the ledger write fails ambiguously, the stored chain is read back exactly once. Only a
        verified, byte-identical chain counts as this call's commit; the write is never repeated.
        """
        row = self._ledger.get(reservation_locator)
        if row is None or row.state != "reserved" or row.phase != PHASE_RESPONSE_RECEIVED:
            raise FinalizationError("reservation_not_finalizable", counters=_io())
        submitted: tuple[bytes, bytes] | None = None
        try:
            executed_at = self._executed_at(row)
            execution, consumption = self._build_records(row, result_locator, executed_at)
            submitted = (execution[2], consumption[2])
            self._ledger.finalize_consumed(
                row.key,
                execution_json=execution[2],
                consumption_json=consumption[2],
            )
        except CheckFailure as failure:
            self.abandon_after_dispatch(reservation_locator, failure_code=failure.code)
            raise FinalizationError(failure.code, counters=_io()) from None
        except Exception:
            if not self._confirm_or_abandon(row.key, reservation_locator, submitted):
                raise FinalizationError("finalization_failed", counters=_io()) from None
        return FinalizedConsumption(execution[1], consumption[1], executed_at)

    def _confirm_or_abandon(
        self, key: ReservationKey, reservation_locator: ArtifactLocator, submitted: tuple[bytes, bytes] | None
    ) -> bool:
        """Read-only check after an ambiguous write; anything but an exact match is abandoned as before."""
        confirmed = False
        try:
            confirmed = submitted is not None and self._stored_chain_matches(key, *submitted)
        finally:
            if not confirmed:
                self.abandon_after_dispatch(reservation_locator, failure_code="finalization_failed")
        return confirmed

    def observe_consumption(
        self, key: ReservationKey, *, execution_json: bytes, consumption_json: bytes
    ) -> ReadbackObservation[StoredConsumption | None]:
        """Single read-only check of stored consumption bytes against submitted bytes; never writes."""
        def classify(stored: StoredConsumption | None) -> ReadbackObservation[StoredConsumption | None]:
            if stored is None:
                return ReadbackObservation(ReadbackOutcome.NOT_APPLIED, None)
            if (
                type(stored) is StoredConsumption
                and stored.execution_json == execution_json
                and stored.consumption_json == consumption_json
            ):
                return ReadbackObservation(ReadbackOutcome.APPLIED, stored)
            return ReadbackObservation(ReadbackOutcome.DIVERGENT, stored)

        return observe_once(lambda: self._ledger.get_consumption(key), classify)

    def _stored_chain_matches(self, key: ReservationKey, execution_json: bytes, consumption_json: bytes) -> bool:
        try:
            return self.observe_consumption(
                key, execution_json=execution_json, consumption_json=consumption_json,
            ).outcome is ReadbackOutcome.APPLIED
        except Exception:
            return False

    def _executed_at(self, row: ReservationRow) -> str:
        if row.dispatch_now_us is None or row.dispatch_lower_us is None:
            raise CheckFailure("dispatch_clock_missing")
        clock_state = _port("clock_unavailable", self._clock.get_authenticated_clock)
        try:
            attestation = clock_state.attestation  # type: ignore[attr-defined]
            lower_us, _ = attestation.verify_freshness(
                configured_max_uncertainty_ms=min(
                    clock_state.configured_max_uncertainty_ms,  # type: ignore[attr-defined]
                    MAXIMUM_CLOCK_UNCERTAINTY_MS,
                )
            )
            now_us = parse_timestamp_utc_micros(attestation.now_utc, field_name="clock.now_utc")
        except (AttributeError, TypeError, ClosedValidationError):
            raise CheckFailure("clock_freshness_failed") from None
        valid_until = parse_timestamp_utc_micros(
            row.authorization.valid_until_utc, field_name="authorization.valid_until_utc",
            allow_whole_seconds=True,
        )
        if now_us < row.dispatch_now_us:
            raise CheckFailure("clock_now_regressed")
        if lower_us < row.dispatch_lower_us:
            raise CheckFailure("clock_lower_bound_regressed")
        if now_us >= valid_until:
            raise CheckFailure("authorization_expired_before_finalization")
        return str(attestation.now_utc)

    def _build_records(
        self, row: ReservationRow, result_locator: ArtifactLocator, executed_at: str
    ) -> tuple[tuple[object, ArtifactLocator, bytes], tuple[object, ArtifactLocator, bytes]]:
        digest = row.reservation_locator.content_digest.split(":", 1)[1][:32]
        record = row.record
        execution = ExecutionReceipt(
            execution_id=f"execution-{digest}",
            migration_run_context_locator=record.migration_run_context_locator,
            authorization_locator=record.authorization_locator,
            reservation_locator=row.reservation_locator,
            single_use_nonce=record.single_use_nonce,
            action=record.action,
            dag_slot=record.dag_slot,
            subject=record.subject,
            execution_status="succeeded",
            action_result_locator=result_locator,
            executed_at_utc=executed_at,
        )
        sealed_exec = seal_envelope(execution, signer=self._signer)
        consumption = AuthorizationConsumptionRecord(
            consumption_id=f"consumption-{digest}",
            migration_run_context_locator=record.migration_run_context_locator,
            authorization_locator=record.authorization_locator,
            authorization_receipt_digest=record.authorization_receipt_digest,
            reservation_locator=row.reservation_locator,
            execution_locator=sealed_exec[1],
            single_use_nonce=record.single_use_nonce,
            action=record.action,
            dag_slot=record.dag_slot,
            consumption_status="consumed",
            consumed_at_utc=executed_at,
        )
        return sealed_exec, seal_envelope(consumption, signer=self._signer)


def _accept_batch(raw: object) -> ProviderObservationBatch:
    """Validate the transport batch and stamp executor-observed credential counters onto it."""
    if type(raw) is not ProviderObservationBatch:
        raise _Ambiguity("invalid_provider_batch")
    if not raw.transport_outcome.network_ok:
        raise _Ambiguity("transport_network_failure")
    merged = _io(sockets=raw.io_counters.socket_creations, rpcs=raw.io_counters.provider_rpc_calls)
    return replace(raw, io_counters=merged)


def _close(transport: object) -> None:
    if transport is None:
        return
    try:
        transport.close()  # type: ignore[attr-defined]
    except Exception:  # noqa: S110 - close failures must not mask the dispatch outcome
        pass


@dataclass(slots=True)
class _CallAttempt:
    """Track only a response returned to this invocation, even on a shared executor."""

    executor: LiveProviderExecutor
    received: bool = False

    def fetch_observations(self, call: AdmittedProviderCall) -> ProviderObservationBatch:
        batch = self.executor.fetch_observations(call)
        self.received = True
        return batch


def execute_live_call(
    *,
    executor: LiveProviderExecutor,
    bundle: AdmittedCollectionBundle,
    call_side: str,
    reservation_locator: ArtifactLocator,
    inventory_port: ExpectedInventoryPort,
    signer_port: EnvelopeSignerPort | None = None,
) -> tuple[LiveCallExecutionOutcome, FinalizedConsumption]:
    """``execute_admitted_call`` + durable consumption under one shared lease.

    A failure after the provider answered (reduction/signing) settles the reservation as
    ``in_doubt``. A lost finalization acknowledgement gets one read-only check of the stored
    chain; any other storage failure requires exclusive recovery before resuming.
    """
    with executor.lease():
        attempt = _CallAttempt(executor)
        try:
            outcome = execute_admitted_call(
                bundle=bundle,
                call_side=call_side,  # type: ignore[arg-type]
                reservation_locator=reservation_locator,
                provider_port=attempt,
                inventory_port=inventory_port,
                signer_port=signer_port,
            )
        except BaseException:
            if attempt.received:
                executor.abandon_after_dispatch(reservation_locator, failure_code="result_production_failed")
            raise
        finalized = executor.finalize_consumption(
            reservation_locator=reservation_locator, result_locator=outcome.result_locator
        )
    return outcome, finalized


def create_live_provider_executor(
    *,
    ledger: ReservationLedger | None = None,
    bundles: AdmittedCallResolverPort | None = None,
    clock_port: ClockAttestationPort | None = None,
    selection_port: Gate3SelectionResolverPort | None = None,
    authority_port: AuthorityHeadPort | None = None,
    credential_port: CredentialMaterializerPort | None = None,
    transport_factory: TransportFactoryPort | None = None,
    signer_port: EnvelopeSignerPort | None = None,
    fault_hook: FaultHook | None = None,
) -> LiveProviderExecutor | _NotInstalled:
    """Build the executor, or return ``NOT_INSTALLED`` unless every trusted port is injected."""
    required = (
        (ledger, ReservationLedger),
        (bundles, AdmittedCallResolverPort),
        (clock_port, ClockAttestationPort),
        (selection_port, Gate3SelectionResolverPort),
        (authority_port, AuthorityHeadPort),
        (credential_port, CredentialMaterializerPort),
        (transport_factory, TransportFactoryPort),
    )
    if any(port is None or not isinstance(port, kind) for port, kind in required):
        return NOT_INSTALLED
    if signer_port is not None and not isinstance(signer_port, EnvelopeSignerPort):
        return NOT_INSTALLED
    return LiveProviderExecutor(
        ledger=ledger,  # type: ignore[arg-type]
        bundles=bundles,  # type: ignore[arg-type]
        clock_port=clock_port,  # type: ignore[arg-type]
        selection_port=selection_port,  # type: ignore[arg-type]
        authority_port=authority_port,  # type: ignore[arg-type]
        credential_port=credential_port,  # type: ignore[arg-type]
        transport_factory=transport_factory,  # type: ignore[arg-type]
        signer_port=signer_port,
        fault_hook=fault_hook,
    )


__all__ = [
    "NOT_INSTALLED",
    "FinalizedConsumption",
    "LiveProviderExecutor",
    "create_live_provider_executor",
    "execute_live_call",
]
