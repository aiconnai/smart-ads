"""Injected ports, value types and redacted errors for the live provider lifecycle (P0.2).

NON-PRODUCTION: reference implementation of ADR-0001 §5.3 (two freshness checks) and §12.4
(one-way anti-replay) over fake-able ports. Nothing here reads environment variables, wall
clocks, the network or real credentials; every trusted input arrives through a constructor.

Error policy: public error messages carry only a static ``reason_code``; they never embed
exception text, credential material, URLs or provider payloads.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError, validate_sha256_prefixed
from smart_ads.ports.cell_runtime import ResolvedGate3SelectionState
from smart_ads.ports.provider import (
    AdmittedProviderCall,
    ExternalIOCounters,
    ProviderObservationBatch,
)


class LiveCallError(ClosedValidationError):
    """Base redacted error. ``counters`` are executor-observed lower bounds, never exact."""

    reason_code: str
    counters: ExternalIOCounters

    def __init__(
        self, reason_code: str, *, counters: ExternalIOCounters | None = None
    ) -> None:
        self.reason_code = reason_code
        self.counters = ExternalIOCounters.zero() if counters is None else counters
        super().__init__(f"{type(self).__name__}: {reason_code}")


class ReservationRefusedError(LiveCallError):
    """Reservation was not created (pre-reservation failure); all counters are zero."""


class ReservationBindingError(LiveCallError):
    """Call does not match its reservation/admission; no state change, counters zero."""


class ReservationUnavailableError(LiveCallError):
    """Reservation unknown, already claimed or terminal; no state change, counters zero."""


class PreDispatchFreshnessError(LiveCallError):
    """Second check failed: reservation is now terminal ``in_doubt`` with zero transport."""


class AmbiguousExternalEffectError(LiveCallError):
    """Failure at or after dispatch: reservation is terminal ``in_doubt``; never retried."""


class FinalizationError(LiveCallError):
    """Consumption could not be finalized (reservation state is reported by the ledger)."""


class ReservationConflictError(ClosedValidationError):
    """The (authorization digest, nonce) pair or nonce is already reserved."""


class LedgerTransitionError(ClosedValidationError):
    """A one-way transition lost its compare-and-set (row not in the expected state)."""


class LedgerIntegrityError(ClosedValidationError):
    """Stored ledger bytes/schema do not verify; callers must fail closed."""


class RecoveryBlockedError(ClosedValidationError):
    """Exclusive recovery lock is unavailable because executors are running."""


class SealingError(ClosedValidationError):
    """Signer output did not match the unsigned envelope."""


class RestorationQuarantineError(ClosedValidationError):
    """Reservation or reconciliation blocked by restoration quarantine (ADR-0002 §3.7)."""

    reason_code: str

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(f"RestorationQuarantineError: {reason_code}")


@dataclass(frozen=True, slots=True)
class AuthorityHead:
    """Opaque protected authority head (epoch, digest) observed through ``AuthorityHeadPort``."""

    epoch: int
    digest: str

    def __post_init__(self) -> None:
        if type(self.epoch) is not int or self.epoch < 0:
            raise ClosedValidationError("authority_head.epoch: expected non-negative int")
        validate_sha256_prefixed(self.digest, field_name="authority_head.digest")


@runtime_checkable
class CredentialHandle(Protocol):
    """Opaque credential handle; ``zeroize`` must be idempotent and never raise secrets."""

    def zeroize(self) -> None: ...


@runtime_checkable
class CredentialMaterializerPort(Protocol):
    """Materializes the credential for a binding; invoked only after reservation + claim."""

    def materialize(
        self, *, tenant_ref: str, binding_ref: str, account_ref: str
    ) -> CredentialHandle: ...


@runtime_checkable
class Gate3SelectionResolverPort(Protocol):
    """Resolves the CURRENT Gate-3 selection state for a named selection locator.

    Implementations verify signature/current-key, supersession, role, profile and (for
    ``operational_renewal``) the referenced certification selection, per ADR-0001 §5.3.
    ``recheck_keys=True`` demands re-verification of every key in the chain.
    """

    def resolve_current_selection(
        self,
        *,
        selection_locator: ArtifactLocator,
        expected_role: str,
        recheck_keys: bool,
    ) -> ResolvedGate3SelectionState: ...


@runtime_checkable
class AuthorityHeadPort(Protocol):
    """Observes the protected authority head through a trusted installation."""

    def observe_authority_head(self) -> AuthorityHead: ...


@dataclass(frozen=True, slots=True)
class AuthorityHeadReader:
    """Bind a trusted atomic read, e.g. PostgresProtectedRuntime.observe_key_head_identity."""

    read_identity: Callable[[], tuple[int, str]]

    def observe_authority_head(self) -> AuthorityHead:
        epoch, digest = self.read_identity()
        return AuthorityHead(epoch=epoch, digest=digest)


@runtime_checkable
class ProviderTransportPort(Protocol):
    """One-shot transport. ``deadline_seconds`` is the cumulative active dispatch budget."""

    def fetch(
        self, call: AdmittedProviderCall, *, deadline_seconds: int
    ) -> ProviderObservationBatch: ...

    def close(self) -> None: ...


@runtime_checkable
class TransportFactoryPort(Protocol):
    """Builds a transport bound to a credential handle; called only after dispatch is durable."""

    def build_transport(self, credential: CredentialHandle) -> ProviderTransportPort: ...


@runtime_checkable
class AdmittedCallResolverPort(Protocol):
    """Resolves the immutable admitted collection bundle addressed by its locator."""

    def resolve_admitted(self, locator: ArtifactLocator) -> AdmittedCollectionBundle: ...


@runtime_checkable
class AuthorizationResolverPort(Protocol):
    """Returns the verified, current ``AuthorizationReceipt`` for an admitted call."""

    def resolve_authorization(
        self, *, admitted_collection_locator: ArtifactLocator, call_side: str
    ) -> AuthorizationReceipt: ...


__all__ = [
    "AdmittedCallResolverPort",
    "AmbiguousExternalEffectError",
    "AuthorityHead",
    "AuthorityHeadPort",
    "AuthorityHeadReader",
    "AuthorizationResolverPort",
    "CredentialHandle",
    "CredentialMaterializerPort",
    "FinalizationError",
    "Gate3SelectionResolverPort",
    "LedgerIntegrityError",
    "LedgerTransitionError",
    "LiveCallError",
    "PreDispatchFreshnessError",
    "ProviderTransportPort",
    "RecoveryBlockedError",
    "ReservationBindingError",
    "ReservationConflictError",
    "ReservationRefusedError",
    "ReservationUnavailableError",
    "RestorationQuarantineError",
    "SealingError",
    "TransportFactoryPort",
]
