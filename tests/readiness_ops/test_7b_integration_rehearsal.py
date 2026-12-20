"""NON-PRODUCTION. Dual synthetic collection through a verified head with isolated S3 and durable ledgers."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.jcs import loads_strict_json
from tests.provider_runtime._support import ProviderBackendSpec, open_ledger, postgres_provider_schema
from tests.readiness_ops import _signed_7b_world as world
from tests.provider_runtime._world import us
from tests.readiness_ops import test_clock_issuer_and_strict_clock as clocks
from tests.readiness_ops import test_live_certification_service as heads
from tests.readiness_ops.test_dual_7b_end_to_end import CLOCKS, _admitted_bundle, collect_signed_pair
from tests.runtime_host.conftest import http_loopback as http_loopback
from tests.runtime_host.test_tigris_store import tigris as tigris
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, ExecutionReceipt
from tools.governance.decomposition_fs import atomic_write_b2_json_out
from tools.readiness_ops.certification_runner import Publication
from tools.readiness_ops import ClockReading
from tools.readiness_ops.cert7b_external_verify import (
    FULL_7B_STATUS,
    External7BVerificationError,
    Full7BSubject,
    Full7BVerdict,
)
from tools.readiness_ops.live_certification_db import LiveCertHeadConflictError, LiveCertHeadError, LiveCertHeadStore

backend = heads.backend
SIDES = ("candidate", "reference")


@dataclass
class Rehearsal:
    """Reopen ledgers, S3 client and head service at each step. Trust pins come from the signed fixture."""

    root: Path
    seed: SimpleNamespace
    build_store: Callable[[], Any]
    specs: dict[str, ProviderBackendSpec]
    db: heads.Backend

    @property
    def run_digest(self) -> str:
        return self.seed.run_loc.content_digest.removeprefix("sha256:")

    def _evidence(self, subject: Full7BSubject) -> SimpleNamespace:
        return SimpleNamespace(**{**vars(self.seed), "subject": subject, "store": self.build_store()})

    def _open(self, subject: Full7BSubject) -> heads.World:
        ev = self._evidence(subject)
        db = LiveCertHeadStore(self.db.connect, self.db.dialect)
        return heads.World(ev, heads._service(ev, db), db)

    def preflight(self) -> bool:
        self._open(self.seed.subject).heads.verify_schema()
        ev = self._evidence(self.seed.subject)
        admitted = _admitted_bundle(ev).admitted
        selection = ev.store.get_json_artifact(self.seed.subject.gate3_selection_locator)
        return (
            ev.store.has_object(self.seed.run_loc.object_ref)
            and selection["canonical_query_digest"] == admitted.canonical_query_digest
            and selection["candidate_driver_contract_digest"] == admitted.driver_contract_digest
        )

    def collect(self) -> Full7BSubject:
        ledgers = {side: open_ledger(spec) for side, spec in self.specs.items()}
        evidence = self._evidence(self.seed.subject)
        key = clocks._Key(self.root)
        registry = clocks._registry(evidence.store, key.key_id)
        readings = [ClockReading(us(timestamp), 500) for side in SIDES for timestamp in CLOCKS[side]]
        issuer = clocks._issuer(key, registry, *readings)
        with clocks._IssuerServer(lambda nonce: canonicalize_jcs(issuer.issue(challenge_nonce=nonce))) as server:
            challenges = iter(f"rehearsal-challenge-{i:04d}" for i in range(len(readings)))
            clock = clocks._strict_adapter(server, evidence.store, registry, key, challenge_supplier=lambda: next(challenges))
            subject, _ = collect_signed_pair(evidence, self.root, ledgers, clock=clock)
            assert len(set(server.seen_challenges)) == len(readings) == key.sign_calls
        locators = {key: loc.to_dict() for key, loc in (
            ("record_locator", subject.record_locator),
            ("candidate_effect_proof_locator", subject.candidate_effect_proof_locator),
            ("reference_effect_proof_locator", subject.reference_effect_proof_locator),
        )}
        atomic_write_b2_json_out(self.root / "selection.json", locators, allow_overwrite=False)
        return subject

    def recover(self) -> Full7BSubject | None:
        checkpoint = self.root / "selection.json"
        if not checkpoint.exists():
            return None
        locators = loads_strict_json(checkpoint.read_bytes())
        fields = {"record_locator", "candidate_effect_proof_locator", "reference_effect_proof_locator"}
        if type(locators) is not dict or set(locators) != fields:
            raise ValueError("incomplete or unexpected rehearsal evidence")
        subject = replace(self.seed.subject, **{k: ArtifactLocator.from_dict(v) for k, v in locators.items()})
        store = self.build_store()
        for side in SIDES:
            proof = store.get_json_artifact(getattr(subject, f"{side}_effect_proof_locator"))
            ledger = open_ledger(self.specs[side])
            row = ledger.get(world.loc_of(proof, "reservation_locator"))
            if row is None or row.state != "consumed":
                raise ValueError("missing consumed reservation")
            stored = ledger.get_consumption(row.key)
            if stored is None:
                raise ValueError("missing consumption")
            execution = ExecutionReceipt.from_dict(loads_strict_json(stored.execution_json), require_signed=True)
            consumption = AuthorizationConsumptionRecord.from_dict(
                loads_strict_json(stored.consumption_json), require_signed=True)
            if (row.authorization.locator() != world.loc_of(proof, "authorization_locator")
                    or execution.locator() != world.loc_of(proof, "execution_locator")
                    or consumption.locator() != world.loc_of(proof, "consumption_locator")
                    or execution.action_result_locator != world.loc_of(proof, "action_result_locator")):
                raise ValueError("proof differs from consumed receipts")
        return subject

    def _publication(self, state: heads.World) -> Publication:
        ev = state.ev
        return Publication(state.service, ev.store, ev.verifier, world.policy_for(ev),
                           heads.FIN1, heads.ISS1, heads.UNTIL, heads.PUB1)

    def verify(self, subject: Full7BSubject) -> Full7BVerdict:
        return self._publication(self._open(subject)).verify(subject)

    def publish(self, subject: Full7BSubject) -> str:
        return self._publication(self._open(subject)).publish(subject)

    def read_head(self, subject: Full7BSubject) -> str | None:
        state = self._open(subject)
        digest = self._publication(state).read_head(subject)
        if digest is None:
            return None
        history = [h.head_digest for h in state.service.list_history(state.identity)]
        if history != [digest]:
            raise ValueError("unexpected publication history")
        return digest


@pytest.fixture
def rehearsal(backend: heads.Backend, tigris, tmp_path: Path) -> Iterator[Rehearsal]:
    with ExitStack() as stack:
        specs = {
            side: stack.enter_context(postgres_provider_schema()) if backend.kind == "postgresql"
            else ProviderBackendSpec("sqlite", str(tmp_path / f"{side}.db"))
            for side in SIDES
        }
        seed = world.build_signed_7b_world(world.seed_signed_base(world.generate_role_keys(tmp_path), tmp_path))
        _, _, build = tigris
        remote = build()
        for ref in seed.store.iter_object_refs():
            assert remote.put_bytes(seed.store.get_bytes(ref)) == ref
        del seed.store
        assert LiveCertHeadStore(backend.connect, backend.dialect).install_schema()
        yield Rehearsal(tmp_path, seed, build, specs, backend)


def test_reopen_consumed_pair_publish_once_and_reverify(rehearsal: Rehearsal) -> None:
    assert rehearsal.preflight() and rehearsal.recover() is None
    subject = rehearsal.collect()
    assert rehearsal.recover() == subject
    checkpoint = rehearsal.root / "selection.json"
    saved = checkpoint.read_bytes()
    different = loads_strict_json(saved)
    different["candidate_effect_proof_locator"] = rehearsal.seed.subject.candidate_effect_proof_locator.to_dict()
    checkpoint.write_bytes(canonicalize_jcs(different))
    with pytest.raises(ValueError, match="missing consumed reservation|proof differs"):
        rehearsal.recover()
    for truncated in (b"{}", canonicalize_jcs({"record_locator": subject.record_locator.to_dict()})):
        checkpoint.write_bytes(truncated)
        with pytest.raises(ValueError, match="incomplete or unexpected"):
            rehearsal.recover()
    checkpoint.write_bytes(saved)
    assert rehearsal.recover() == subject
    verdict = rehearsal.verify(subject)
    assert verdict.status == FULL_7B_STATUS and verdict.effect_authorized is False
    assert rehearsal.read_head(subject) is None
    # A competing publisher prepared against the same empty predecessor.
    stale = rehearsal._open(subject)
    prepared = heads._prepare(stale, None, heads.FIN2, heads.ISS2)
    digest = rehearsal.publish(subject)
    assert rehearsal.read_head(subject) == digest
    with pytest.raises(LiveCertHeadConflictError, match="CAS lost"):
        heads._cas(stale, None, *prepared, heads.PUB2)
    assert rehearsal.read_head(subject) == digest
    assert rehearsal.recover() == subject


def test_mixed_proofs_and_missing_external_evidence_block_release(rehearsal: Rehearsal, tigris) -> None:
    subject = rehearsal.collect()
    mixed = replace(subject, reference_effect_proof_locator=rehearsal.seed.subject.reference_effect_proof_locator)
    with pytest.raises(External7BVerificationError):
        rehearsal.verify(mixed)
    with pytest.raises(LiveCertHeadError, match="effect proofs differ"):
        rehearsal.publish(mixed)
    assert rehearsal.read_head(subject) is None

    # A head row alone must never substitute for its transitive evidence.
    digest = rehearsal.publish(subject)
    mock, _, _ = tigris
    proof_hash = subject.candidate_effect_proof_locator.content_digest.removeprefix("sha256:")
    key, = [k for k in mock.objects if k.endswith(proof_hash)]
    blob = mock.objects.pop(key)
    with pytest.raises(External7BVerificationError):
        rehearsal.read_head(subject)
    mock.objects[key] = blob
    assert rehearsal.recover() == subject
    assert rehearsal.read_head(subject) == digest


def test_dual_rehearsal_survives_lost_publication_response(rehearsal, tmp_path):
    from dataclasses import replace
    from unittest.mock import Mock

    from tools.readiness_ops.certification_runner import CertificationRunner, OfflineSteps

    def lost_reply(subject):
        rehearsal.publish(subject)
        raise TimeoutError("simulated lost acknowledgement")

    steps = OfflineSteps(
        preflight=rehearsal.preflight, collect=Mock(wraps=rehearsal.collect),
        recover=rehearsal.recover, verify=rehearsal.verify,
        publish=Mock(side_effect=lost_reply), read_head=rehearsal.read_head,
    )
    journal = tmp_path / "journal"
    journal.mkdir(mode=0o700)
    runner = CertificationRunner(journal, rehearsal.run_digest, steps)
    assert runner.simulate().status == "ready"
    steps.collect.assert_not_called()
    assert runner.run().status == "publication_in_doubt"
    fresh = CertificationRunner(journal, rehearsal.run_digest, replace(steps))
    result = fresh.resume()
    assert result.status == "complete" and result.effect_authorized is False
    assert result.head_digest == rehearsal.read_head(rehearsal.recover()).removeprefix("sha256:")
    assert fresh.verify() == fresh.run() == result
    steps.collect.assert_called_once()
    steps.publish.assert_called_once()


@pytest.mark.parametrize("divergent", [True, False])
def test_recovery_distinguishes_divergence_from_lost_collection(rehearsal, tmp_path, monkeypatch, divergent):
    from unittest.mock import Mock
    from tests.readiness_ops import test_dual_7b_end_to_end as dual
    from tools.readiness_ops.certification_runner import CertificationRunner, OfflineSteps

    if divergent:
        body = dual._graph_body().replace(b'"500.00"', b'"999.00"')
        monkeypatch.setattr(dual, "_graph_body", lambda: body)

    def interrupted():
        rehearsal.collect()
        raise TimeoutError("simulated lost response to collection")

    steps = OfflineSteps(rehearsal.preflight, Mock(side_effect=interrupted), rehearsal.recover,
                         rehearsal.verify, Mock(wraps=rehearsal.publish), rehearsal.read_head)
    journal = tmp_path / "retry"
    journal.mkdir(mode=0o700)
    first = CertificationRunner(journal, rehearsal.run_digest, steps)
    result = first.run()
    reopened = CertificationRunner(journal, rehearsal.run_digest, steps)
    if divergent:
        assert result.status == reopened.status().status == reopened.resume().status == "blocked"
        steps.publish.assert_not_called()
    else:
        assert result.status == "collection_in_doubt"
        assert reopened.verify().status == "verified"
        steps.publish.assert_not_called()
        assert reopened.resume().status == "complete"
        steps.publish.assert_called_once()
    steps.collect.assert_called_once()
