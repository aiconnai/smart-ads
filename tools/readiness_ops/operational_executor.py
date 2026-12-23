"""NON-PRODUCTION operational composition of the 7B runner, for a future homologation. Disabled by default.

Nothing runs without a signed ``operational_admission/v2`` whose key is pinned apart from the ceremony registry.
No readiness report, v3 decision, dict or boolean replaces it. The gate revalidates admission, custody and time
before each reservation, credential, dispatch and publication, and then commits a permanent start mark under custody.
This release has no credential source, no network candidate and accepts only a numeric loopback reference.
See ``OPERATIONAL_EXECUTOR.md`` and ``TRANSITION_CUSTODY.md``.
"""
from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from time import monotonic
from typing import Any, Final

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.contracts.gate3 import Gate3SelectionReceipt, MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.ports.cell_runtime import (
    ClockAttestation, ClockAttestationPort, EnvelopeSignerPort, ExpectedInventoryPort, ResolvedClockState,
    ResolvedGate3SelectionState,
)
from smart_ads.ports.provider import ProviderObservationBatch
from smart_ads.ports.storage import EnumerableCellObjectStorePort
from tools.governance.journal_fs import _exclusive, _snapshot
import tools.governance.p1 as p1
from tools.provider_runtime.executor import LiveProviderExecutor, create_live_provider_executor
from tools.provider_runtime.ports import (
    AdmittedCallResolverPort, AuthorityHead, AuthorityHeadPort, AuthorizationResolverPort, Gate3SelectionResolverPort,
    TransportFactoryPort,
)
from tools.provider_runtime.reservation_ledger import ReservationLedger
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.readiness_ops import ceremony, ci_bundle, operational_composition as composition, postgres_fence as fence
from tools.readiness_ops.acceptance_report import _json
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.cert7b_external_verify import (
    Full7BSubject, Full7BVerdict, RegistryPinnedEd25519Verifier, verify_7b_externally,
)
from tools.readiness_ops.certification_recovery import ConsumedPairRecovery, ConsumedSide
from tools.readiness_ops.certification_runner import CertificationRunner, OfflinePair, OfflineSteps, Publication
from tools.readiness_ops.execution_host import _bind_side, _pg_namespace
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.live_certification_service import External7BPolicy, LiveCertificationHeadService
from tools.readiness_ops.meta_transport_adapter import Live7BSide, MetaReferenceTransportFactory, _check_sides
from tools.readiness_ops.operational_host import HostContract
from tools.readiness_ops.pipeboard_transport import ZeroizableCredentialHandle
from tools.readiness_ops.release_admission import assess_admission
from tools.readiness_ops.publication_closure import resume_head
from tools.readiness_ops.reobservation import _authenticate, reobserve
from tools.readiness_ops.transition_custody import (
    MAX_START_SECONDS, PUBLICATION_EFFECT, PUBLICATION_START, TransitionCustody, transition_id,
)

ADMISSION_SCHEMA: Final[str] = "smart_ads/operational_admission/v2"
ADMISSION_DOMAIN: Final[str] = "SMART-ADS:OPERATIONAL-ADMISSION:V2\n"
ENVIRONMENT: Final[str] = "synthetic_homologation"
ACTIONS: Final[tuple[str, str]] = ("run", "resume")
COMMANDS: Final[tuple[str, ...]] = ("preflight", "run", "resume", "verify", "status")
SYNTHETIC_CREDENTIAL: Final[bytes] = b"synthetic-loopback-only"
_SCHEDULE: Final[frozenset[str]] = frozenset({"finalized_at", "issued_at", "valid_until", "published_at"})
_FIELDS: Final[frozenset[str]] = frozenset({
    "$schema", "environment", "action", "ceremony_digest", "head_digest", "writer_generation", "evidence_digest",
    "pins_digest", "release_pin_digest", "closure_tip", "time_floor", "publication", "issued_at_utc", "valid_until_utc", "integrity",
})

_require = ceremony._require


@dataclass(frozen=True, slots=True)
class RecordedCandidate:
    """The only candidate transport of this release. It replays one batch and has no network code."""

    batch: ProviderObservationBatch

    def build_transport(self, credential: Any) -> RecordedCandidate:
        return self

    def fetch(self, call: Any, *, deadline_seconds: int) -> ProviderObservationBatch:
        return self.batch

    def close(self) -> None:
        pass


@dataclass(frozen=True, slots=True, repr=False)
class SidePorts:
    """Trusted ports of one side. Clock and credentials are absent because the gate supplies both."""

    call_side: str
    bundle: AdmittedCollectionBundle
    bundles: AdmittedCallResolverPort
    authorizations: AuthorizationResolverPort
    selection: Gate3SelectionResolverPort
    authority: AuthorityHeadPort
    transport: TransportFactoryPort
    inventory: ExpectedInventoryPort
    ledger: ReservationLedger
    signer: EnvelopeSignerPort


@dataclass(frozen=True, slots=True, repr=False)
class Custody:
    """One PostgreSQL holding both the fence and the certification head, plus this writer's lease."""

    connect: Callable[[], Any]
    lease: fence.WriterLease


@dataclass(frozen=True, slots=True, repr=False)
class CertificationPorts:
    """Evidence store, builder and signers. A prebuilt head service is not accepted."""

    store: EnumerableCellObjectStorePort
    policy: External7BPolicy
    tolerance_profiles: Mapping[str, Mapping[str, Any]]
    seal: Callable[[Any, Any], Full7BSubject]
    transition_signer: Callable[[dict[str, Any]], Mapping[str, Any]]
    head_signer: Callable[[dict[str, Any]], Mapping[str, Any]]


@dataclass(frozen=True, slots=True)
class Outcome:
    """Sanitized result. ``time_floor`` belongs in the next signed admission."""

    status: str
    effect_authorized: bool = False
    head_digest: str | None = None
    observation_digest: str | None = None
    time_floor: dict[str, int] | None = None


def verify_admission(document: dict, public_key: dict) -> dict:
    """Return a captured copy of a closed, signed admission. A decision report never has this shape."""
    saved = loads_strict_json(canonicalize_jcs(document))
    _require(set(saved) == _FIELDS and saved["$schema"] == ADMISSION_SCHEMA)
    _require(set(saved["integrity"]) == {"key_id", "content_digest", "signature_base64"})
    p1.verify_envelope(saved, ADMISSION_DOMAIN, p1.decode_public_key_entry(public_key, "admission"))
    tip = saved["closure_tip"]
    _require(tip is None or (type(tip) is str and re.fullmatch("sha256:[a-f0-9]{64}", tip) is not None))
    _require(saved["environment"] == ENVIRONMENT and saved["action"] in ACTIONS)
    _require(set(saved["publication"]) == _SCHEDULE and set(saved["time_floor"]) == {"instant_us", "lower_us"})
    _require(all(type(value) is int for value in (*saved["time_floor"].values(), saved["writer_generation"])))
    return saved


def _confined(candidate: SidePorts, reference: SidePorts) -> None:
    """Release barrier. Removing it requires a new reviewed release, not a configuration change."""
    _require(type(candidate) is SidePorts and type(reference) is SidePorts)
    _require(type(candidate.transport) is RecordedCandidate)
    _require(type(candidate.transport.batch) is ProviderObservationBatch)
    factory = reference.transport
    _require(type(factory) is MetaReferenceTransportFactory and factory._ledger is reference.ledger)
    harness = factory._harness
    _require(harness._scheme == "http" and harness._host in ("127.0.0.1", "::1"))
    _require(type(harness._port) is int and harness._port > 0)


def _held(custody: Custody, head_digest: str) -> fence.FenceStatus:
    """Ask the database, under its row lock, whether this exact lease and head are current."""
    def work(cur: Any) -> fence.FenceStatus:
        fence._verify_schema(cur, fence._current_schema(cur))
        return fence._hold(cur, custody.lease, head_digest)

    return fence._run_tx(custody.connect, work)


class _Gate:
    """Clock port of both sides. Every sample proves custody and raises the durable time floor before any use."""

    def __init__(self, admission: dict, evidence: dict, pins: dict, clock: ClockAttestationPort, custody: Custody):
        self.release_expiry: int | None = None
        self.admission, self.evidence, self.pins = admission, evidence, pins
        self._clock, self._custody = clock, custody
        self.transitions = TransitionCustody(custody.connect, custody.lease, admission["head_digest"],
                                             admission["integrity"]["content_digest"])
        self.floor = dict(admission["time_floor"])
        self.head: dict[str, Any] = {}
        self._sample: tuple[float, ClockAttestation] | None = None
        self._recorded: fence.TimeFloor | None = None

    def _join_floor(self, stored: fence.TimeFloor) -> None:
        """Keep the highest of the admitted and stored floors. A sample from another process proves its signature."""
        if stored.attestation is not None and stored != self._recorded:
            _authenticate(self.evidence, self.pins, stored.attestation)
        self.floor = {key: max(value, getattr(stored, key)) for key, value in self.floor.items()}

    def _raise_floor(self, attestation: ClockAttestation, instant_us: int, lower_us: int) -> None:
        """Commit the authenticated sample under custody. Without that commit the sample is never returned."""
        _require(instant_us >= self.floor["instant_us"] and lower_us >= self.floor["lower_us"])
        writer = fence.FencedWriter(self._custody.connect, self._custody.lease)
        self._recorded = writer.record_time_floor(self.admission["head_digest"], attestation)
        self.floor = dict(instant_us=instant_us, lower_us=lower_us)

    def get_authenticated_clock(self) -> ResolvedClockState:
        # Custody first, so a lost lease never reaches the clock. Recording the sample proves custody again.
        status = _held(self._custody, self.admission["head_digest"])
        self.head = status.checkpoint
        self._join_floor(status.time_floor)
        started = monotonic()
        state = self._clock.get_authenticated_clock()
        _require(type(state) is ResolvedClockState)
        attestation = state.attestation
        lower, upper = attestation.verify_freshness(
            configured_max_uncertainty_ms=min(state.configured_max_uncertainty_ms, MAXIMUM_CLOCK_UNCERTAINTY_MS))
        _authenticate(self.evidence, self.pins, attestation)
        instant = ceremony._us(attestation.now_utc)
        _require(instant >= self.head["instant_us"] and lower >= self.head["lower_us"])
        _require(ceremony._us(self.admission["issued_at_utc"]) <= lower)
        _require(upper < ceremony._us(self.admission["valid_until_utc"]))
        self._raise_floor(attestation, instant, lower)
        self._sample = started, attestation
        return state

    def admit(self) -> ResolvedClockState:
        """Full inventory at a new instant, with the dispatch margin also applied to the admission."""
        state = self.get_authenticated_clock()
        self._check_windows(state.attestation.now_utc, state.attestation.uncertainty_ms)
        return state

    def before_fetch(self) -> None:
        """Budget the whole interval since the second check, including building the transport and locking."""
        if self._sample is None:
            raise ValueError("missing dispatch clock")
        started, sample = self._sample
        self._sample = None
        # Project expiry checks only. Never persist the projection as an authenticated observation.
        latest = datetime.fromisoformat(sample.now_utc.replace("Z", "+00:00")) + timedelta(seconds=MAX_START_SECONDS)
        at = latest.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        upper = ceremony._us(at) + sample.uncertainty_ms * 1000
        _require(upper <= ceremony._us(sample.valid_until_utc))
        _require(upper - ceremony._us(sample.issued_at_utc) <= sample.maximum_age_seconds * 1_000_000)
        self._check_windows(at, sample.uncertainty_ms)
        status = _held(self._custody, self.admission["head_digest"])
        _require(status.time_floor == self._recorded and 0 <= monotonic() - started <= MAX_START_SECONDS)

    def _check_windows(self, at: str, uncertainty_ms: int) -> None:
        clock = dict(at=at, uncertainty_ms=uncertainty_ms)
        report = ceremony.assess(self.evidence, self.pins, **clock)
        _require(report["status"] == "PASS" and report["effect_authorized"] is False)
        _require(all(report[key] == self.admission[key] for key in ("evidence_digest", "pins_digest")))
        ceremony._Inventory(self.evidence, self.pins, **clock).window(self.admission)
        schedule = self.admission["publication"]
        final, issued, published, expiry = (ceremony._us(schedule[key]) for key in
                                            ("finalized_at", "issued_at", "published_at", "valid_until"))
        _require(final <= issued <= published < expiry)
        _require(ceremony._Inventory(self.evidence, self.pins, **clock).deadline < expiry)
        if self.release_expiry is not None:
            _require(ceremony._Inventory(self.evidence, self.pins, **clock).deadline < self.release_expiry)


@dataclass(frozen=True, slots=True)
class _SyntheticCredentials:
    """No lookup exists here. The handle is a fixed public value, issued only through the gate."""

    gate: _Gate
    side: str

    def materialize(self, *, tenant_ref: str, binding_ref: str, account_ref: str) -> ZeroizableCredentialHandle:
        self.gate.admit()
        self.gate.transitions.record(transition_id("credential", self.side))
        return ZeroizableCredentialHandle(SYNTHETIC_CREDENTIAL)


def _side(ports: SidePorts, gate: _Gate) -> Live7BSide:
    shared: dict[str, Any] = dict(
        ledger=ports.ledger, bundles=ports.bundles, clock_port=gate, selection_port=ports.selection,
        authority_port=ports.authority, signer_port=ports.signer,
        fault_hook=gate.transitions.hook(ports.call_side, gate.before_fetch))
    executor = create_live_provider_executor(
        credential_port=_SyntheticCredentials(gate, ports.call_side), transport_factory=ports.transport, **shared)
    _require(type(executor) is LiveProviderExecutor)
    reservations = LiveReservationService(authorizations=ports.authorizations, **shared)
    return Live7BSide(ports.call_side, ports.bundle, reservations, ports.authorizations, executor,
                      ports.inventory, ports.ledger, ports.signer)


def _separate_ledgers(candidate: Live7BSide, reference: Live7BSide) -> None:
    left, right = candidate.ledger, reference.ledger
    _require(left is not right and left.dialect == right.dialect)
    if left.dialect.name == "sqlite":
        _require(not Path(left._path).samefile(right._path))
    else:
        _require(_pg_namespace(candidate) != _pg_namespace(reference))


@dataclass(frozen=True, slots=True, repr=False)
class OperationalExecutor:
    """Everything here is injected by the deployment. ``admission_key`` and the ports are the trust roots."""

    admission: dict | None
    admission_key: dict
    pins: dict
    release_dir: Path
    release_pin: dict
    contract: HostContract
    composition: composition.Composition
    clock: ClockAttestationPort
    custody: Custody
    candidate: SidePorts
    reference: SidePorts
    certification: CertificationPorts
    closure_ledger: Path

    def execute(self, command: str) -> Outcome:
        """Admit, reobserve, then hand one command to ``CertificationRunner``. Any refusal is ``blocked``."""
        try:
            return _start(self, command).execute(command)
        except Exception:
            return Outcome("blocked")


def _check_release(config: OperationalExecutor, packet: dict, pins: dict, state: ResolvedClockState) -> int:
    """Release admission and the v2 PostgreSQL acceptance receipt, both at the current instant."""
    directory = config.release_dir
    current = dict(packet, at=state.attestation.now_utc, uncertainty_ms=state.attestation.uncertainty_ms)
    report = assess_admission(**current, pins=pins, archive=(directory / "artifact.zip").read_bytes(),
                              wheel=(directory / "candidate.whl").read_bytes())
    _require(report["status"] == "PASS" and report["effect_authorized"] is False)
    receipt = ci_bundle._postgres(directory, current, pins, config.release_pin)
    return min(ceremony._us(item["expires_at"]) for item in (packet["ci"], receipt))


def _observe(config: OperationalExecutor, gate: _Gate, state: ResolvedClockState) -> dict:
    """Reobserve the fence head. The signed ceremony digest pins the binding, only the sample is new."""
    contract, base = config.contract, config.composition
    args = (base.candidate, base.reference, state, base.candidate_credential_ref, base.reference_credential_ref)
    expected = composition.composition_digest(
        *args, run_digest=contract.run_digest, candidate_target=contract.candidate_target,
        reference_target=contract.reference_target)
    result = reobserve(contract, gate.evidence, gate.pins, composition.Composition(*args, expected), head=gate.head,
                       trusted_head_digest=gate.admission["head_digest"],
                       trusted_checkpoint_digest=gate.head["snapshot"])
    _require(result["status"] == "PASS" and result["effect_authorized"] is False)
    seen = result["observation"]
    _require(seen["ceremony_digest"] == gate.admission["ceremony_digest"])
    _require((gate.admission["action"] == "run") == (seen["stage"] == "new"))
    return result


def _start(config: OperationalExecutor, command: str) -> _Session:
    """Pure checks come first. A missing or invalid admission reaches no port, file, clock or database."""
    _require(command in COMMANDS and config.admission is not None)
    admission = verify_admission(config.admission, config.admission_key)
    _require(command not in ACTIONS or admission["action"] == command)
    _confined(config.candidate, config.reference)
    lease = config.custody.lease
    _require(type(lease) is fence.WriterLease and lease.generation == admission["writer_generation"])
    _require(lease.ceremony_digest == admission["ceremony_digest"])
    pins = loads_strict_json(canonicalize_jcs(config.pins))
    packet = _json(config.release_dir / "packet.json")
    evidence = packet["evidence"]
    for value, key in ((evidence, "evidence_digest"), (pins, "pins_digest"), (config.release_pin, "release_pin_digest")):
        _require(_digest(value) == admission[key])
    # The approver must not hold any key that signs evidence of this ceremony.
    _require(all(entry["key_id"] != admission["integrity"]["key_id"] for entry in evidence["registry"]["entries"]))
    approver = admission["integrity"]["key_id"]
    _require(approver != evidence["registry"]["integrity"]["key_id"])
    for name in ("cert7a_registry", "gov1_registry"):
        if name in evidence:
            _require(all(entry["key_id"] != approver for entry in evidence[name]["entries"]))
    gate = _Gate(admission, evidence, pins, config.clock, config.custody)
    state = gate.admit()
    gate.release_expiry = _check_release(config, packet, pins, state)
    return _Session(config, gate, _observe(config, gate, state),
                    _side(config.candidate, gate), _side(config.reference, gate))


@dataclass(frozen=True, slots=True, repr=False)
class _Session:
    """One admitted command, bound to the existing runner."""

    config: OperationalExecutor
    gate: _Gate
    observed: dict
    candidate: Live7BSide
    reference: Live7BSide

    @property
    def run(self) -> ArtifactLocator:
        return ArtifactLocator.from_dict(self.gate.evidence["gate3"]["migration_run_context_locator"])

    @property
    def selection(self) -> ArtifactLocator:
        return ceremony._loc(self.gate.evidence["gate3"])

    def execute(self, command: str) -> Outcome:
        contract = self.config.contract
        with _exclusive(contract.journal, contract.run_digest) as directory:
            # Nothing may have changed between the observation and this lock.
            _require(_snapshot(directory, contract.run_digest) == self.observed["observation"]["snapshot"])
            expected = resume_head(self.config.closure_ledger, directory, contract,
                                   self.observed["observation"]["snapshot"], self.gate.admission["closure_tip"],
                                   self.gate.floor["lower_us"])
            report = getattr(self._runner(expected), command)()
        return Outcome(report.status, head_digest=report.head_digest,
                       observation_digest=self.observed["observation_digest"], time_floor=dict(self.gate.floor))

    def _runner(self, expected: str | None) -> CertificationRunner:
        def checked_head(subject):
            observed = self._read_head(subject)
            if expected is not None:
                _require(observed is not None and observed.removeprefix("sha256:") == expected)
            return observed

        steps = OfflineSteps(self._ready, self._collect, self._recover, self._verify, self._publish, checked_head,
                             prepare_publication=lambda subject: self._recover() == subject,
                             check_journal=self._check_journal)
        return CertificationRunner(self.config.contract.journal, self.config.contract.run_digest, steps)

    def _inventory(self) -> dict[str, str]:
        return {key: self.gate.admission[key + "_digest"].removeprefix("sha256:") for key in ("evidence", "pins")}

    def _check_journal(self, collected: bool) -> None:
        saved = CertificationRunner(self.config.contract.journal, self.config.contract.run_digest)._read(
            "inventory", "evidence", "pins")
        if not collected:
            _require(saved is None)
            return
        _require(saved is not None and all(saved[key] == value for key, value in self._inventory().items()))

    def _policy(self) -> tuple[External7BPolicy, RegistryPinnedEd25519Verifier]:
        """The pinned registry verifies everything, whatever verifier the injected policy carried."""
        policy, evidence, pins = self.config.certification.policy, self.gate.evidence, self.gate.pins
        registry = ceremony._loc(evidence["registry"])
        _require(type(policy) is External7BPolicy and policy.anchors.trusted_key_registry_locator == registry)
        _require(policy.expected_reference_digests.wheel_digest == evidence["cert7a"]["wheel_digest"])
        _require(policy.expected_fingerprint.digest() == pins["fingerprint_digest"])
        verifier = RegistryPinnedEd25519Verifier(trust_anchor_public_key=pins["trust_anchor_public_key"],
                                                 trusted_key_registry_locator=registry)
        return replace(policy, registry_anchor_check=verifier.verify_registry_anchor), verifier

    def _publication(self, subject: Full7BSubject) -> Publication:
        """Build the head service here, so its store can only commit together with the fence effect."""
        ports, custody, admission = self.config.certification, self.config.custody, self.gate.admission
        policy, verifier = self._policy()
        payload = _digest(dict(record=subject.record_locator.to_dict(), publication=admission["publication"]))
        connect = fence.fenced_connection_factory(
            custody.connect, custody.lease, expected_head_digest=admission["head_digest"],
            effect_id=PUBLICATION_EFFECT, payload_digest=payload)
        service = LiveCertificationHeadService(
            LiveCertHeadStore(connect, POSTGRESQL_HEAD_DIALECT), store=ports.store, signature_verifier=verifier,
            transition_signer=ports.transition_signer, head_signer=ports.head_signer, external_7b=policy)
        return Publication(service, ports.store, verifier, policy, **admission["publication"])

    def _bind(self) -> None:
        evidence, store = self.gate.evidence, self.config.certification.store
        receipt = Gate3SelectionReceipt.from_dict(evidence["gate3"], require_signed=True)
        _require(isinstance(store, EnumerableCellObjectStorePort) and store.has_object(self.run.object_ref))
        _require(store.get_json_artifact(self.selection) == evidence["gate3"])
        version = self.config.reference.transport._harness._config.selected_meta_api_version
        _require(version == receipt.certification_fingerprint.selected_meta_api_version)
        _separate_ledgers(self.candidate, self.reference)
        selection = ResolvedGate3SelectionState(**receipt.to_resolved_state_dict(self.selection))
        head = AuthorityHead(evidence["head"]["epoch"], ceremony._loc(evidence["head"]).content_digest)
        sides = (self.candidate, self.reference)
        for side, auth in zip(sides, _check_sides(*sides), strict=True):
            _require(auth.to_dict() == evidence[side.call_side])
            _bind_side(side, auth, selection, head)

    def _ready(self) -> bool:
        self._bind()
        self._policy()
        LiveCertHeadStore(self.config.custody.connect, POSTGRESQL_HEAD_DIALECT).verify_schema()
        self.gate.admit()
        contract = self.config.contract
        if CertificationRunner(contract.journal, contract.run_digest)._state() == "sealed":
            published = ceremony._us(self.gate.admission["publication"]["published_at"])
            _require(published <= self.gate.floor["lower_us"])
        return True

    def _collect(self) -> Full7BSubject:
        contract, ports = self.config.contract, self.config.certification
        CertificationRunner(contract.journal, contract.run_digest)._write("inventory", **self._inventory())
        return OfflinePair(
            self.candidate, self.reference, self.config.reference.transport._harness, ports.tolerance_profiles,
            self.selection, self.gate.evidence["gate3"]["authorized_certification_scope"], self.run, ports.seal,
            ports.store).collect()

    def _verify(self, subject: Full7BSubject) -> Full7BVerdict:
        _require(subject.migration_run_context_locator == self.run and subject.gate3_selection_locator == self.selection)
        policy, verifier = self._policy()
        return verify_7b_externally(
            store=self.config.certification.store, signature_verifier=verifier, anchors=policy.anchors, subject=subject,
            expected_fingerprint=policy.expected_fingerprint, registry_anchor_check=policy.check_anchor,
            expected_reference_digests=policy.expected_reference_digests)

    def _recover(self) -> Full7BSubject | None:
        """Read existing receipts only. An uncertain collection is never repeated."""
        locators = self.gate.pins["locators"]
        sides = [ConsumedSide(side.ledger, ArtifactLocator.from_dict(locators[side.call_side]))
                 for side in (self.candidate, self.reference)]
        return ConsumedPairRecovery(self.config.certification.store, self.run, self.selection, *sides,
                                    self._verify).recover()

    def _publish(self, subject: Full7BSubject) -> str:
        state = self.gate.admit()
        schedule = self.gate.admission["publication"]
        now = ceremony._us(state.attestation.now_utc)
        _require(ceremony._us(schedule["published_at"]) <= now - 1000 * state.attestation.uncertainty_ms)
        # Signing and object writes precede the fenced head transaction, so they need their own start mark.
        self.gate.transitions.record(PUBLICATION_START)
        return self._publication(subject).publish(subject)

    def _read_head(self, subject: Full7BSubject) -> str | None:
        return self._publication(subject).read_head(subject)


def main(argv: Sequence[str] | None = None, *, executor: OperationalExecutor | None = None) -> int:
    """The command line cannot select an executor, key, URL or environment. Without injection it is blocked."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=COMMANDS)
    command = parser.parse_args(argv).command
    result = executor.execute(command) if type(executor) is OperationalExecutor else Outcome("blocked")
    print(canonicalize_jcs(asdict(result)).decode())
    return int(result.status in {"blocked", "collection_in_doubt", "publication_in_doubt"})


if __name__ == "__main__":
    raise SystemExit(main())
