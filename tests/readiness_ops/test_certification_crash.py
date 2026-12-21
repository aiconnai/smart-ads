"""Kill the actual offline runner, leaving only its durable journal, ledgers and S3 evidence."""
from __future__ import annotations

from dataclasses import replace
import multiprocessing
import os
import signal
from unittest.mock import Mock, patch

import pytest

from tests.provider_runtime._support import _pg_connect
from tests.readiness_ops import test_7b_integration_rehearsal as integration
from tests.readiness_ops import test_live_certification_service as heads
from tests.runtime_host.test_tigris_store import FIXED_TIME
from tools.readiness_ops.certification_runner import CertificationRunner, OfflineSteps
from tools.runtime_host.tigris_store import TigrisS3CellObjectStore

backend, rehearsal = integration.backend, integration.rehearsal
http_loopback, tigris = integration.http_loopback, integration.tigris


def _kill_worker(root, seed, config, specs, head_spec, authorizations, stage):
    if head_spec is None:
        db = heads.Backend("sqlite", heads._sqlite_connect(root / "heads.sqlite3"), heads.SQLITE_HEAD_DIALECT)
    else:
        db = heads.Backend("postgresql", lambda: _pg_connect(head_spec), heads.POSTGRESQL_HEAD_DIALECT)

    def build():
        return TigrisS3CellObjectStore(config, utc_now=lambda: FIXED_TIME)

    def kill():
        os.kill(os.getpid(), signal.SIGKILL)

    host = integration.Rehearsal(root, seed, build, specs, db, authorizations)

    def collect():
        if stage == "before-selection":
            def interrupt(path, *args, **kwargs):
                assert path == root / "selection.json"
                kill()
            with patch.object(integration, "atomic_write_b2_json_out", interrupt):
                return host.collect()
        return host.collect()

    def publish(subject):
        if stage == "before-cas":
            kill()
        host.publish(subject)
        kill()

    steps = OfflineSteps(host.preflight, collect, host.recover, host.verify, publish, host.read_head)
    result = CertificationRunner(root / "journal", host.run_digest, steps).run()
    raise AssertionError(f"worker did not reach interruption: {result.status}")


def _head_spec(host):
    if host.db.kind == "sqlite":
        return None
    with host.db.connect() as cx:
        schema, = cx.execute("SELECT current_schema()").fetchone()
    return replace(host.specs["candidate"], schema=schema)


@pytest.mark.parametrize("stage", ["before-selection", "before-cas", "after-cas"])
def test_process_death_does_not_redispatch_or_republish(stage, rehearsal, tigris):
    root = rehearsal.root
    journal = root / "journal"
    journal.mkdir(mode=0o700)
    process = multiprocessing.get_context("spawn").Process(
        target=_kill_worker,
        args=(root, rehearsal.seed, tigris[1], rehearsal.specs, _head_spec(rehearsal), rehearsal.authorizations, stage),
    )
    process.start()
    process.join(timeout=90)
    if process.is_alive():
        process.kill()
        process.join()
        pytest.fail("worker did not reach the crash point")
    assert process.exitcode == -signal.SIGKILL
    process.close()
    assert (root / "selection.json").exists() == (stage != "before-selection")
    steps = OfflineSteps(rehearsal.preflight, Mock(side_effect=AssertionError("replayed collection")),
                         rehearsal.recover, rehearsal.verify, Mock(wraps=rehearsal.publish), rehearsal.read_head)
    fresh = CertificationRunner(journal, rehearsal.run_digest, steps)
    assert fresh.status().status == ("collection_in_doubt" if stage == "before-selection" else "publication_in_doubt")
    if stage == "before-cas":
        assert fresh.resume().status == fresh.run().status == "publication_in_doubt"
        assert rehearsal.read_head(rehearsal.recover()) is None
    else:
        first = fresh.verify()
        assert first.status == ("verified" if stage == "before-selection" else "complete")
        steps.publish.assert_not_called()
        result = fresh.resume()
        assert result.status == "complete" and not result.effect_authorized
        assert fresh.run() == result
        assert rehearsal.read_head(rehearsal.recover()).removeprefix("sha256:") == result.head_digest
    steps.collect.assert_not_called()
    assert steps.publish.call_count == int(stage == "before-selection")


def test_lost_selection_reconstructs_unique_proof_and_refuses_ambiguity(rehearsal, monkeypatch):
    """Regression: a failed selection write used to strand an otherwise sealed pair."""
    save = Mock(side_effect=OSError("interrupt before selection.json"))
    monkeypatch.setattr(integration, "atomic_write_b2_json_out", save)
    journal = rehearsal.root / "journal"
    journal.mkdir(mode=0o700)
    steps = OfflineSteps(rehearsal.preflight, Mock(wraps=rehearsal.collect), rehearsal.recover,
                         rehearsal.verify, Mock(wraps=rehearsal.publish), rehearsal.read_head)

    def reopen():
        return CertificationRunner(journal, rehearsal.run_digest, steps)

    assert reopen().run().status == "collection_in_doubt"
    save.assert_called_once()
    assert not (rehearsal.root / "selection.json").exists()
    # Opaque attachments can start with a brace. They are not 7B records.
    rehearsal.build_store().put_bytes(b"{opaque-non-json")
    assert reopen().verify().status == "verified"
    subject = rehearsal.recover()
    evidence = rehearsal._evidence(subject)
    doc = evidence.store.get_json_artifact(subject.record_locator)
    # A second signed proof identifier for the same consumed receipts gives a
    # different record. Both verify individually. Recovery may choose neither.
    proof = evidence.store.get_json_artifact(subject.candidate_effect_proof_locator)
    proof["effect_proof_id"] = "proof:alternate-candidate"
    other_proof = integration.world.put_as(evidence, proof, "readiness_builder")
    doc["candidate_execution"]["effect_proof_locator"] = other_proof.to_dict()
    other_record = integration.world.put_as(evidence, doc, "certification_7b_record")
    other = replace(subject, candidate_effect_proof_locator=other_proof, record_locator=other_record)
    assert rehearsal.verify(other).status == integration.FULL_7B_STATUS
    with pytest.raises(ValueError, match="ambiguous consumed pair"):
        rehearsal.recover()
    assert reopen().resume().status == reopen().verify().status == "blocked"
    assert rehearsal.read_head(subject) is None
    steps.collect.assert_called_once()
    steps.publish.assert_not_called()


def test_damaged_record_is_not_ignored_as_an_attachment(rehearsal):
    from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA

    rehearsal.collect()
    rehearsal.build_store().put_bytes(b'{"$schema":"' + CERTIFICATION_7B_RECORD_SCHEMA.encode("ascii") + b'"')
    with pytest.raises(ValueError, match="loads_strict_json"):
        rehearsal.recover()
