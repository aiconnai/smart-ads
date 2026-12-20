"""Offline runner regressions. Exercise the actual signature verifier, CAS and readback first."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from unittest.mock import Mock

import pytest

from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops.test_live_certification_service import (
    FIN1, ISS1, PUB1, UNTIL, Backend, SQLITE_HEAD_DIALECT, _make_world, _sqlite_connect,
)
from tools.readiness_ops.cert7b_external_verify import Full7BVerdict
from tools.readiness_ops.certification_runner import CertificationRunner, OfflineSteps, Publication, main

role_keys, signed_base = world.role_keys, world.signed_base


def test_lost_cas_ack_reopens_signed_chain_with_no_second_publication(tmp_path, signed_base):
    ev = world.build_signed_7b_world(signed_base)
    backend = Backend("sqlite", _sqlite_connect(tmp_path / "head.db"), SQLITE_HEAD_DIALECT)
    service = _make_world(backend, ev).service
    publication = Publication(service, ev.store, ev.verifier, world.policy_for(ev), FIN1, ISS1, UNTIL, PUB1)

    def lose_ack(subject):
        publication.publish(subject)
        raise TimeoutError("lost ack")

    digest = ev.run_loc.content_digest
    steps = OfflineSteps(lambda: True, Mock(return_value=ev.subject), lambda: ev.subject,
                         publication.verify, Mock(side_effect=lose_ack), publication.read_head)
    first = CertificationRunner(tmp_path, digest, steps)
    assert first.run().status == "publication_in_doubt"
    reopened = replace(publication, service=_make_world(backend, ev).service)
    second = CertificationRunner(tmp_path, digest, replace(steps, read_head=reopened.read_head))
    report = second.resume()
    assert report.status == "complete" and report.effect_authorized is False
    assert report.head_digest == publication.read_head(ev.subject).removeprefix("sha256:")
    assert second.status().status == "recorded"
    assert second.verify() == second.run() == report
    steps.publish.assert_called_once()
    steps.collect.assert_called_once()


@pytest.fixture
def rig(tmp_path, signed_base):
    subject = world.build_signed_7b_world(signed_base).subject
    verdict = Full7BVerdict(subject.record_locator, subject.gate3_selection_locator, subject.candidate_effect_proof_locator,
                            subject.reference_effect_proof_locator, "sha256:" + "0" * 64, 1, 2)
    published = []
    steps = OfflineSteps(Mock(return_value=True), Mock(return_value=subject), Mock(return_value=subject),
                         Mock(return_value=verdict), Mock(side_effect=lambda _: published.append("1" * 64) or published[-1]),
                         Mock(side_effect=lambda _: published[-1] if published else None))
    return CertificationRunner(tmp_path, subject.migration_run_context_locator.content_digest, steps)


def test_command_surfaces_no_host_no_writes(rig, tmp_path, capsys):
    args = ["--run-digest", rig.run_digest, "--journal", str(tmp_path)]
    assert main(["status", *args]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "new"
    assert main(["run", *args]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"
    assert main(["simulate", *args], steps=rig.steps) == 0
    assert json.loads(capsys.readouterr().out)["effect_authorized"] is False
    assert rig.resume().status == "blocked"
    assert not list(tmp_path.iterdir())
    rig.steps.collect.assert_not_called()


@pytest.mark.parametrize("result", [False, None, 1])
def test_preflight_refuses_missing_expired_or_nonboolean_grants(rig, result):
    rig.steps.preflight.return_value = result
    assert rig.preflight().status == rig.run().status == "blocked"
    assert rig.status().status == "new"
    rig.steps.collect.assert_not_called()


def test_readback_only_after_interrupted_pair(rig):
    rig.steps.collect.side_effect = TimeoutError("redact-me")
    rig.steps.recover.return_value = None
    assert rig.run().status == rig.resume().status == rig.run().status == "collection_in_doubt"
    assert "redact-me" not in str(rig.status())
    rig.steps.collect.assert_called_once()
    rig.steps.publish.assert_not_called()
    rig.steps.recover.return_value = rig.steps.collect.return_value
    assert rig.resume().status == "complete"
    rig.steps.collect.assert_called_once()


def test_preflight_rechecked_before_publication(rig):
    rig.steps.preflight.side_effect = [True, False]
    assert rig.run().status == "blocked"
    assert rig.verify().status == "verified"
    rig.steps.publish.assert_not_called()


@pytest.mark.parametrize("change", [{"status": "shape_only"}, {"effect_authorized": True}, {"record_locator": None}])
def test_mismatch_never_promotes(rig, change):
    rig.steps.verify.return_value = replace(rig.steps.verify.return_value, **change)
    assert rig.run().status == rig.resume().status == "blocked"
    rig.steps.publish.assert_not_called()


def test_publish_uncertain_never_retries(rig):
    rig.steps.publish.side_effect = TimeoutError()
    assert rig.run().status == rig.resume().status == rig.run().status == "publication_in_doubt"
    rig.steps.publish.assert_called_once()
    rig.steps.collect.assert_called_once()


def test_mismatched_run_does_not_publish(rig, tmp_path):
    assert CertificationRunner(tmp_path, "2" * 64, rig.steps).run().status == "blocked"
    rig.steps.publish.assert_not_called()


def test_change_of_persisted_head_rejected(rig):
    assert rig.run().status == "complete"
    rig.steps.read_head.side_effect = lambda _: "3" * 64
    assert rig.resume().status == rig.verify().status == "blocked"
    rig.steps.publish.assert_called_once()


def test_damaged_journal_is_not_fresh(rig, tmp_path):
    assert rig.run().status == "complete"
    next(tmp_path.glob("*.collect.json")).unlink()
    assert rig.status().status == rig.run().status == "blocked"
    rig.steps.collect.assert_called_once()


def test_concurrent_claim_has_one_winner(rig):
    with ThreadPoolExecutor(max_workers=4) as pool:
        reports = list(pool.map(lambda _: rig.run(), range(4)))
    assert "complete" in {r.status for r in reports}
    rig.steps.collect.assert_called_once()
    rig.steps.publish.assert_called_once()


def test_standalone_cli_verifies_signed_fixture_without_writes(tmp_path, signed_base, capsys):
    from tests.readiness_ops.test_cert7b_external_verify import _cli_params, _write_fs_store

    ev = world.build_signed_7b_world(signed_base)
    store = _write_fs_store(ev, tmp_path)
    params = tmp_path / "params.json"
    params.write_text(json.dumps(_cli_params(ev, ev.anchor_key.raw32)))
    args = ["--journal", str(tmp_path), "--params", str(params), "--store", str(store), "--run-digest"]
    assert main(["preflight", *args, ev.run_loc.content_digest]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "fixture_ready"
    for command in ("simulate", "verify"):
        assert main([command, *args, ev.run_loc.content_digest]) == 0
        assert json.loads(capsys.readouterr().out) == dict(status="verified", effect_authorized=False, head_digest=None)
        assert main([command, *args, "a" * 64]) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "blocked"
    assert not list(tmp_path.glob("*.collect.json"))


def test_offline_pair_never_seals_a_divergence(monkeypatch):
    from tools.readiness_ops import certification_runner as runner

    monkeypatch.setattr(runner, "run_dual_7b_calls", Mock())
    reconcile = Mock(return_value=Mock(bundle_outcome="mismatch"))
    monkeypatch.setattr(runner, "reconcile_7b_outcomes", reconcile)
    pair = runner.OfflinePair(Mock(), Mock(), Mock(), {}, Mock(), "scope", Mock(), Mock())
    with pytest.raises(ValueError, match="reconciliation failed"):
        pair.collect()
    pair.seal.assert_not_called()


def test_ack_mismatch_remains_blocked_after_restart(rig):
    rig.steps.read_head.side_effect = [None, "2" * 64, "2" * 64, "2" * 64]
    assert rig.run().status == rig.verify().status == rig.resume().status == "blocked"
    rig.steps.publish.assert_called_once()
