"""NON-PRODUCTION 7B host for a synthetic, local rehearsal. Never authorizes a live effect.

Callbacks, expected digests and private directories are supplied by the trusted test host.
The candidate has no network adapter. Reference traffic is restricted to numeric loopback.
"""
from __future__ import annotations

import argparse
import hashlib
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.gate3 import Gate3SelectionReceipt
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.schemas import compute_schema_bundle_digest
from smart_ads.ports.cell_runtime import ResolvedGate3SelectionState
from smart_ads.ports.provider import ProviderObservationBatch
from smart_ads.ports.storage import EnumerableCellObjectStorePort
from tools.provider_runtime.executor import LiveProviderExecutor
from tools.provider_runtime.ports import AuthorityHead
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.provider_runtime.revalidation import check_authorization_binding, expected_selection
from tools.readiness_ops import ceremony
from tools.readiness_ops.cert7b_external_verify import (
    Full7BSubject, Full7BVerdict, RegistryPinnedEd25519Verifier, verify_7b_externally,
)
from tools.readiness_ops.certification_recovery import ConsumedPairRecovery, ConsumedSide
from tools.readiness_ops.certification_runner import CertificationRunner, OfflinePair, OfflineSteps, Publication, Report
from tools.readiness_ops.meta_reference_harness import MetaReferenceHarness
from tools.readiness_ops.meta_transport_adapter import Live7BSide, MetaReferenceTransportFactory, _check_sides
from tools.readiness_ops.pipeboard_transport import ZeroizableCredentialHandle


@dataclass(frozen=True, slots=True)
class FixtureCredentials:
    """Fixed disposable sentinel understood only by the local fixture server."""

    def materialize(self, *, tenant_ref: str, binding_ref: str, account_ref: str) -> ZeroizableCredentialHandle:
        return ZeroizableCredentialHandle(b"synthetic-loopback-only")


@dataclass(frozen=True, slots=True)
class FixtureCandidate:
    batch: ProviderObservationBatch

    def build_transport(self, credential: Any) -> FixtureCandidate:
        return self

    def fetch(self, call: Any, *, deadline_seconds: int) -> ProviderObservationBatch:
        return self.batch

    def close(self) -> None:
        pass


def _require(ok: bool) -> None:
    if not ok:
        raise ValueError("offline binding refused")


def _pg_namespace(side: Live7BSide) -> tuple[str, str]:
    db = side.ledger.raw_connection()
    try:
        with db.cursor() as cursor:
            cursor.execute("SELECT current_database(), current_schema()")
            database, schema = cursor.fetchone()
        _require(bool(database and schema))
        return database, schema
    finally:
        db.close()


def _local_pair(pair: OfflinePair) -> None:
    _require(type(pair) is OfflinePair and isinstance(pair.store, EnumerableCellObjectStorePort))
    cand, ref = pair.candidate, pair.reference
    for side in (cand, ref):
        _require(type(side.executor) is LiveProviderExecutor and type(side.reservations) is LiveReservationService)
        _require(type(side.executor._credentials) is FixtureCredentials)
        _require(side.reservations._authorizations is side.authorizations)
    _require(type(cand.executor._factory) is FixtureCandidate)
    factory = ref.executor._factory
    _require(type(factory) is MetaReferenceTransportFactory and factory._ledger is ref.ledger)
    _require(type(pair.harness) is MetaReferenceHarness and factory._harness is pair.harness)
    _require(pair.harness._scheme == "http" and pair.harness._host in ("127.0.0.1", "::1"))
    _require(pair.harness._port is not None and pair.harness._port > 0)
    _require(cand.ledger is not ref.ledger and cand.ledger.dialect == ref.ledger.dialect)
    if cand.ledger.dialect.name == "sqlite":
        _require(not Path(cand.ledger._path).samefile(ref.ledger._path))
    else:
        _require(_pg_namespace(cand) != _pg_namespace(ref))


def _bind_side(side: Live7BSide, auth: AuthorizationReceipt, selection: ResolvedGate3SelectionState,
               head: AuthorityHead) -> None:
    check_authorization_binding(auth, side.bundle, side.call_side)
    _require(expected_selection(side.bundle) == (selection.locator, "certification"))
    admitted = side.bundle.admitted
    _require(admitted.driver_contract_digest == selection.candidate_driver_contract_digest)
    _require(admitted.canonical_query_digest == selection.canonical_query_digest)
    _require(admitted.resource_scope_ref == selection.authorized_certification_scope)
    _require(side.bundle.registry_snapshot.resource_mapping_contract_digest == selection.resource_mapping_contract_digest)
    _require(selection.schema_bundle_digest == compute_schema_bundle_digest())
    for adapter in (side.reservations, side.executor):
        _require(adapter._bundles.resolve_admitted(side.bundle.locator) == side.bundle)
        _require(adapter._authority.observe_authority_head() == head)
        current = adapter._selection.resolve_current_selection(
            selection_locator=selection.locator, expected_role="certification", recheck_keys=True,
        )
        _require(current == selection)


@dataclass(frozen=True)
class OfflineHost:
    """Inject only local fixtures. Set synthetic explicitly after isolating both stores and the signer."""

    journal: Path
    pair: OfflinePair
    publication: Publication
    inventory: Callable[[], tuple[dict, dict]]
    instant: Callable[[], tuple[str, int]]
    evidence_digest: str
    pins_digest: str
    synthetic: bool = False

    def _admit(self) -> dict:
        _require(self.synthetic is True)
        _local_pair(self.pair)
        evidence, pins = self.inventory()
        at, uncertainty = self.instant()
        report = ceremony.assess(evidence, pins, at=at, uncertainty_ms=uncertainty)
        _require(report["status"] == "PASS" and report["effect_authorized"] is False)
        _require(report["evidence_digest"] == self.evidence_digest and report["pins_digest"] == self.pins_digest)
        pair, publication = self.pair, self.publication
        _require(type(publication) is Publication and pair.store is publication.store)
        policy = publication.policy
        _require(policy.anchors.trusted_key_registry_locator == ceremony._loc(evidence["registry"]))
        _require(policy.expected_reference_digests.wheel_digest == evidence["cert7a"]["wheel_digest"])
        receipt = Gate3SelectionReceipt.from_dict(evidence["gate3"], require_signed=True)
        _require(receipt.certification_fingerprint == policy.expected_fingerprint)
        _require(receipt.migration_run_context_locator == pair.run and receipt.authorized_certification_scope == pair.scope)
        _require(pair.harness._config.selected_meta_api_version == receipt.certification_fingerprint.selected_meta_api_version)
        _require(pair.store.has_object(pair.run.object_ref))
        _require(pair.store.get_json_artifact(pair.selection) == evidence["gate3"])
        selection = ResolvedGate3SelectionState(**receipt.to_resolved_state_dict(pair.selection))
        head = AuthorityHead(evidence["head"]["epoch"], ceremony._loc(evidence["head"]).content_digest)
        auths = _check_sides(pair.candidate, pair.reference)
        for side, auth in zip((pair.candidate, pair.reference), auths, strict=True):
            _require(auth.to_dict() == evidence[side.call_side])
            _require(side.bundle.admitted.registry_snapshot_locator.to_dict()
                     == evidence["cert7a"]["capability"]["registry_snapshot_locator"])
            _bind_side(side, auth, selection, head)
        publication.service.head_store.verify_schema()
        return pins

    def preflight(self) -> bool:
        try:
            self._admit()
            return True
        except Exception:
            return False

    def _verification_pins(self) -> dict:
        # A durable publish intent permits readback only. Do not apply the
        # dispatch deadline to historical receipts, or accept replacement pins.
        journal = CertificationRunner(self.journal, self.pair.run.content_digest)
        if journal.status().status not in ("publication_in_doubt", "recorded"):
            return self._admit()
        self._checkpoint(claim=False)
        _require(self.synthetic is True and self.pair.store is self.publication.store)
        evidence, pins = self.inventory()
        for value, digest in ((evidence, self.evidence_digest), (pins, self.pins_digest)):
            _require("sha256:" + hashlib.sha256(canonicalize_jcs(value)).hexdigest() == digest)
        policy = self.publication.policy
        _require(policy.anchors.trusted_key_registry_locator == ceremony._loc(evidence["registry"]))
        _require(policy.expected_reference_digests.wheel_digest == evidence["cert7a"]["wheel_digest"])
        _require(ceremony._loc(evidence["gate3"]) == self.pair.selection)
        _require(policy.expected_fingerprint.digest() == pins["fingerprint_digest"])
        return pins

    def _verify(self, subject: Full7BSubject) -> Full7BVerdict:
        pins = self._verification_pins()
        policy = self.publication.policy
        _require(subject.migration_run_context_locator == self.pair.run and subject.gate3_selection_locator == self.pair.selection)
        verifier = RegistryPinnedEd25519Verifier(
            trust_anchor_public_key=pins["trust_anchor_public_key"],
            trusted_key_registry_locator=policy.anchors.trusted_key_registry_locator,
        )
        return verify_7b_externally(
            store=self.pair.store, signature_verifier=verifier, anchors=policy.anchors,
            subject=subject, expected_fingerprint=policy.expected_fingerprint,
            expected_reference_digests=policy.expected_reference_digests,
            registry_anchor_check=verifier.verify_registry_anchor,
        )

    def _checkpoint(self, *, claim: bool) -> None:
        journal = CertificationRunner(self.journal, self.pair.run.content_digest)
        expected = dict(evidence=self.evidence_digest.removeprefix("sha256:"), pins=self.pins_digest.removeprefix("sha256:"))
        if claim:
            journal._write("inventory", **expected)
        saved = journal._read("inventory", *expected)
        _require(saved is not None and all(saved[k] == v for k, v in expected.items()))

    def _check_journal(self, collected: bool) -> None:
        if collected:
            self._checkpoint(claim=False)
        else:
            journal = CertificationRunner(self.journal, self.pair.run.content_digest)
            _require(journal._read("inventory", "evidence", "pins") is None)

    def _read_head(self, subject: Full7BSubject) -> str | None:
        pins = self._verification_pins()
        policy = self.publication.policy
        verifier = RegistryPinnedEd25519Verifier(
            trust_anchor_public_key=pins["trust_anchor_public_key"],
            trusted_key_registry_locator=policy.anchors.trusted_key_registry_locator,
        )
        reader = replace(self.publication, verifier=verifier,
                         policy=replace(policy, registry_anchor_check=verifier.verify_registry_anchor))
        return reader.read_head(subject)

    def _recover(self) -> Full7BSubject | None:
        self._checkpoint(claim=False)
        pins = self._verification_pins()
        pair = self.pair
        return ConsumedPairRecovery(
            pair.store, pair.run, pair.selection,
            ConsumedSide(pair.candidate.ledger, ArtifactLocator.from_dict(pins["locators"]["candidate"])),
            ConsumedSide(pair.reference.ledger, ArtifactLocator.from_dict(pins["locators"]["reference"])),
            self._verify,
        ).recover()

    def _collect(self) -> Full7BSubject:
        self._admit()
        self._checkpoint(claim=True)
        return self.pair.collect()

    def _prepare_publication(self, subject: Full7BSubject) -> bool:
        return self._recover() == subject

    def runner(self) -> CertificationRunner:
        steps = OfflineSteps(self.preflight, self._collect, self._recover, self._verify,
                             self.publication.publish, self._read_head,
                             prepare_publication=self._prepare_publication, check_journal=self._check_journal)
        return CertificationRunner(self.journal, self.pair.run.content_digest, steps)


def main(argv: Sequence[str] | None = None, *, host: OfflineHost | None = None) -> int:
    """No host selected by environment, module name, URL or command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preflight", "simulate", "run", "resume", "verify", "status"))
    command = parser.parse_args(argv).command
    try:
        if type(host) is not OfflineHost or host.synthetic is not True:
            raise ValueError
        result = getattr(host.runner(), command)()
    except Exception:
        result = Report("blocked")
    print(canonicalize_jcs(asdict(result)).decode())
    return int(result.status in {"blocked", "collection_in_doubt", "publication_in_doubt"})


if __name__ == "__main__":
    raise SystemExit(main())
