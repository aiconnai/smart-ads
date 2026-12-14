"""World builder: REAL ``admit_collection`` bundles + fakes for the live lifecycle tests.

Reuses the read-only fixtures of ``tests/unit/test_application_and_ports.py`` (admission, registry,
Gate-3 state, observation batch, expected inventory) so admission bindings are the production ones.
All time is an explicit integer-microsecond timeline; the wall clock is never read.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from smart_ads.application.admission import AdmittedCollectionBundle, admit_collection
from smart_ads.contracts.effects import AuthorizationReceipt, ProviderCallTarget
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import parse_timestamp_utc_micros
from smart_ads.ports.cell_runtime import (
    CellRuntimePorts,
    ClockAttestation,
    ResolvedClockState,
    ResolvedGate3SelectionState,
)
from smart_ads.ports.provider import AdmittedProviderCall

from tests.provider_runtime._fakes import (
    FakeCredentials,
    FakeTransportFactory,
    ScriptedAuthority,
    ScriptedClock,
    ScriptedSelection,
    StaticAuthorizations,
    StaticBundles,
)
from tests.provider_runtime._support import ProviderBackendSpec, open_ledger
from tests.unit import test_application_and_ports as _app
from tools.provider_runtime.executor import LiveProviderExecutor
from tools.provider_runtime.ports import AuthorityHead
from tools.provider_runtime.reservation_ledger import FaultHook, ReservationLedger
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.provider_runtime.revalidation import action_spec_for_side

RUN_LOC = ArtifactLocator.from_digest("smart_ads/migration_run_context/v1", "sha256:" + "1" * 64)
HEAD0 = AuthorityHead(epoch=7, digest="sha256:" + "a" * 64)
HEAD1 = AuthorityHead(epoch=8, digest="sha256:" + "b" * 64)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def us(timestamp: str) -> int:
    """Microseconds since epoch of a canonical UTC timestamp."""
    return parse_timestamp_utc_micros(timestamp, allow_whole_seconds=True)


def ts6(micros: int) -> str:
    dt = _EPOCH + timedelta(microseconds=micros)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}Z"


def ts0(micros: int) -> str:
    return (_EPOCH + timedelta(microseconds=micros)).strftime("%Y-%m-%dT%H:%M:%SZ")


T_RES = us("2026-11-11T15:00:10Z")
T_EXEC = us("2026-11-11T15:00:20Z")
T_FIN = us("2026-11-11T15:00:25Z")


def make_clock(
    now_us: int, *, uncertainty_ms: int = 500, att_id: str = "clock:t-0001", configured: int = 1000
) -> ResolvedClockState:
    """Authenticated-clock fixture whose interval always satisfies ``verify_freshness``."""
    lower, upper = now_us - uncertainty_ms * 1000, now_us + uncertainty_ms * 1000
    attestation = ClockAttestation(
        attestation_id=att_id,
        now_utc=ts6(now_us),
        uncertainty_ms=uncertainty_ms,
        issued_at_utc=ts0((lower // 1_000_000) * 1_000_000 - 2_000_000),
        valid_until_utc=ts0(-(-upper // 1_000_000) * 1_000_000 + 2_000_000),
        maximum_age_seconds=60,
    )
    locator = ArtifactLocator.for_canonical_bytes(ClockAttestation.SCHEMA, canonicalize_jcs(attestation.to_dict()))
    return ResolvedClockState(locator=locator, attestation=attestation, configured_max_uncertainty_ms=configured)


def make_bundle(purpose: str = "operational_read") -> tuple[AdmittedCollectionBundle, ResolvedGate3SelectionState]:
    """Real admission through ``admit_collection``; returns the bundle and its Gate-3 state."""
    prereq = _app._make_prereq_bundle(purpose)
    ports = CellRuntimePorts(
        clock_port=_app.StaticClockPort(_app._make_clock_state()),
        timezone_port=_app.StaticTimezonePort(_app._make_sao_paulo_tz_rules()),
        registry_port=_app.StaticRegistryPort(_app._make_registry_state()),
        prerequisite_port=_app.StaticPrerequisitePort(prereq),
    )
    bundle = admit_collection(_app._make_request(purpose), ports, admission_id="admission:live-001")
    return bundle, prereq.gate3_selection


def make_authorization(
    bundle: AdmittedCollectionBundle,
    call_side: str,
    *,
    nonce: str = "nonce-0001",
    issued: str = "2026-11-11T14:58:00Z",
    valid_until: str = "2026-11-11T15:30:00Z",
) -> AuthorizationReceipt:
    spec = action_spec_for_side(call_side)
    adm = bundle.admitted
    subject = ProviderCallTarget(
        migration_run_context_locator=RUN_LOC,
        admitted_collection_locator=bundle.locator,
        call_side=call_side,
        provider_target_ref="provider:pipeboard",
        canonical_query_digest=adm.canonical_query_digest,
        registry_snapshot_locator=adm.registry_snapshot_locator,
        tenant_ref=adm.tenant_ref,
        binding_ref=adm.binding_ref,
        account_ref=adm.account_ref,
        resource_scope_ref=adm.resource_scope_ref,
        delegation_context_locator=adm.purpose_prerequisite_locators.delegation_context_locator,
    )
    return AuthorizationReceipt(
        authorization_id=f"auth-{nonce}",
        migration_run_context_locator=RUN_LOC,
        action=spec.action,
        dag_slot=spec.dag_slot,
        subject=subject,
        parameters_digest="sha256:" + "e" * 64,
        predecessor_locators=(),
        approving_principal_ref="principal:ops-1",
        issued_at_utc=issued,
        valid_until_utc=valid_until,
        single_use_nonce=nonce,
    )


def make_call(bundle: AdmittedCollectionBundle, call_side: str, reservation_locator: ArtifactLocator) -> AdmittedProviderCall:
    adm = bundle.admitted
    return AdmittedProviderCall(
        admitted_collection_locator=bundle.locator,
        admitted_collection_digest=bundle.locator.content_digest,
        call_side=call_side,
        driver_id=adm.driver_id,
        driver_contract_digest=adm.driver_contract_digest,
        canonical_query=adm.canonical_query_contract,
        reservation_locator=reservation_locator,
    )


@dataclass
class World:
    """Everything one lifecycle test needs; all ports are fakes with inspectable counters."""

    bundle: AdmittedCollectionBundle
    gate3: ResolvedGate3SelectionState
    authorization: AuthorizationReceipt
    call_side: str
    ledger: ReservationLedger
    clock: ScriptedClock
    selection: ScriptedSelection
    authority: ScriptedAuthority
    credentials: FakeCredentials
    transport: FakeTransportFactory
    service: LiveReservationService
    executor: LiveProviderExecutor

    def reserve(self) -> ArtifactLocator:
        return self.service.reserve_admitted_call(
            admitted_collection_locator=self.bundle.locator, call_side=self.call_side
        )

    def call_for(self, reservation_locator: ArtifactLocator) -> AdmittedProviderCall:
        return make_call(self.bundle, self.call_side, reservation_locator)

    def inventory(self) -> Any:
        loc = self.bundle.admitted.registry_snapshot_locator
        return _app.SpyInventoryPort(_app._make_expected_inventory(registry_snapshot_locator=loc))


def build_world(
    db_path: Path | str | ProviderBackendSpec,
    *,
    purpose: str = "operational_read",
    call_side: str = "operational",
    nonce: str = "nonce-0001",
    auth_valid_until: str = "2026-11-11T15:30:00Z",
    clocks: tuple[Any, ...] | None = None,
    selections: tuple[Any, ...] | None = None,
    heads: tuple[Any, ...] | None = None,
    transport_mode: str = "ok",
    log_path: str | None = None,
    credentials_fail: bool = False,
    fault_hook: FaultHook | None = None,
) -> World:
    bundle, gate3 = make_bundle(purpose)
    authorization = make_authorization(bundle, call_side, nonce=nonce, valid_until=auth_valid_until)
    ledger = open_ledger(db_path, fault_hook=fault_hook)
    clock = ScriptedClock(*(clocks or (make_clock(T_RES, att_id="clock:res-1"),
                                       make_clock(T_EXEC, att_id="clock:exec-1"),
                                       make_clock(T_FIN, att_id="clock:fin-1"))))
    selection = ScriptedSelection(*(selections or (gate3,)))
    authority = ScriptedAuthority(*(heads or (HEAD0,)))
    credentials = FakeCredentials(fail=credentials_fail, log_path=log_path)
    down = _app._make_default_live_batch()
    down = replace(down, transport_outcome=_app._ok_transport_outcome(network_ok=False, http_status=None))
    transport = FakeTransportFactory(
        batch=_app._make_default_live_batch(), mode=transport_mode, log_path=log_path, network_down_batch=down
    )
    bundles = StaticBundles(bundle)
    service = LiveReservationService(
        ledger=ledger, bundles=bundles, authorizations=StaticAuthorizations(**{call_side: authorization}),
        clock_port=clock, selection_port=selection, authority_port=authority, fault_hook=fault_hook,
    )
    executor = LiveProviderExecutor(
        ledger=ledger, bundles=bundles, clock_port=clock, selection_port=selection,
        authority_port=authority, credential_port=credentials, transport_factory=transport,
        fault_hook=fault_hook,
    )
    return World(bundle, gate3, authorization, call_side, ledger, clock, selection, authority,
                 credentials, transport, service, executor)
