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
    pair = runner.OfflinePair(Mock(), Mock(), Mock(), {}, Mock(), "scope", Mock(), Mock(), Mock())
    with pytest.raises(ValueError, match="reconciliation failed"):
        pair.collect()
    pair.seal.assert_not_called()


def test_ack_mismatch_remains_blocked_after_restart(rig):
    rig.steps.read_head.side_effect = [None, "2" * 64, "2" * 64, "2" * 64]
    assert rig.run().status == rig.verify().status == rig.resume().status == "blocked"
    rig.steps.publish.assert_called_once()


@pytest.mark.parametrize("substitute", [True, False])
def test_offline_pair_binds_fresh_consumption_not_same_run_seed(signed_base, tmp_path, substitute, monkeypatch):
    from tests.readiness_ops import test_dual_7b_end_to_end as dual
    from tools.readiness_ops.certification_runner import OfflinePair
    from tools.readiness_ops import meta_transport_adapter as transport

    # A fresh process-local registry for each synthetic world, with normal single-use enforcement.
    monkeypatch.setattr(transport, "_DISPATCH_CLAIMS", transport._DispatchClaims())

    ev = world.build_signed_7b_world(signed_base)
    with dual._MockProviderServer() as srv:
        srv.state.meta_body = dual._graph_body()
        harness = dual.MetaReferenceHarness(dual.MetaReferenceConfig(srv.base_url, allow_insecure_loopback_http=True))
        candidate = dual.ReservationLedger(tmp_path / "candidate.db")
        reference = dual.ReservationLedger(tmp_path / "reference.db")
        meta = dual.MetaReferenceTransportFactory(
            harness, ledger=reference, retrieved_at_builder=lambda _: dual.b7b.REFERENCE_AT,
            binding=dual.MetaReferenceBinding("99887766", {"9001": dual.b7b.REF_A, "9002": dual.b7b.REF_B}),
        )

        def seal(current, result):
            fresh = dual._sealed_subject(ev, current, result, meta.built[0].native_request_projection.to_dict())
            assert fresh.record_locator != ev.subject.record_locator
            return ev.subject if substitute else fresh

        pair = OfflinePair(
            dual._side(ev, tmp_path, "candidate", dual._candidate_factory(), dual.FakeCredentials(), candidate),
            dual._side(ev, tmp_path, "reference", meta, dual._BearerMaterializer(), reference),
            harness, dual._profiles(ev), ev.subject.gate3_selection_locator,
            ev.fingerprint["authorized_certification_scope"], ev.run_loc, seal, ev.store,
        )
        if substitute:
            steps = OfflineSteps(lambda: True, pair.collect, lambda: ev.subject, Mock(), Mock(), Mock())
            runner = CertificationRunner(tmp_path, ev.run_loc.content_digest, steps)
            assert runner.run().status == runner.resume().status == "blocked"
            steps.publish.assert_not_called()
        else:
            assert dual._verify(ev, pair.collect()).effect_authorized is False


def test_failed_verification_cannot_be_replaced_by_another_record(rig):
    subject = rig.steps.collect.return_value
    other = replace(subject.record_locator, content_digest="sha256:" + "b" * 64,
                    object_ref="cell-object:sha256:" + "b" * 64)
    verdict = rig.steps.verify.return_value
    rig.steps.verify.side_effect = [replace(verdict, status="shape_only"), replace(verdict, record_locator=other)]
    rig.steps.recover.return_value = replace(subject, record_locator=other)
    assert rig.run().status == "blocked"
    reopened = CertificationRunner(rig.journal, rig.run_digest, rig.steps)
    assert reopened.resume().status == "blocked"
    rig.steps.publish.assert_not_called()


def test_status_is_local_and_verification_options_cannot_override_host(rig, capsys):
    args = ["--run-digest", rig.run_digest, "--journal", str(rig.journal)]
    assert main(["status", *args], steps=rig.steps) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "new"
    for options in (["status", *args, "--store", "unused"], ["run", *args, "--params", "p", "--store", "s"],
                    ["verify", *args, "--params", "p"], ["status", *args, "--run-digest", "invalid"],
                    ["status", *args, "--jour", "unused"]):
        with pytest.raises(SystemExit) as error:
            main(options, steps=rig.steps)
        assert error.value.code == 2
    rig.steps.collect.assert_not_called()


def test_read_only_verification_of_recoverable_pair_does_not_seal(rig):
    rig.steps.collect.side_effect = TimeoutError()
    assert rig.run().status == "collection_in_doubt"
    before = list(rig.journal.iterdir())
    assert rig.verify().status == "verified"
    assert list(rig.journal.iterdir()) == before
    rig.steps.publish.assert_not_called()
    assert rig.resume().status == "complete"


def test_claim_failure_before_collection_is_not_an_uncertain_dispatch(rig, monkeypatch):
    monkeypatch.setattr(rig, "_write", Mock(side_effect=OSError()))
    assert rig.run().status == "blocked"
    rig.steps.collect.assert_not_called()


def test_same_collected_record_survives_temporary_verification_failure(rig):
    rig.steps.verify.side_effect = [TimeoutError(), rig.steps.verify.return_value]
    assert rig.run().status == "blocked"
    assert rig.resume().status == "complete"
    rig.steps.collect.assert_called_once()
    rig.steps.publish.assert_called_once()
    next(rig.journal.glob("*.collected.json")).unlink()
    assert rig.status().status == rig.resume().status == "blocked"


def test_cli_lost_ack_requires_verified_head_and_unrejected_journal(tmp_path, signed_base, capsys):
    from tests.readiness_ops.test_cert7b_external_verify import _cli_params, _write_fs_store

    ev = world.build_signed_7b_world(signed_base)
    backend = Backend("sqlite", _sqlite_connect(tmp_path / "head.db"), SQLITE_HEAD_DIALECT)
    publication = Publication(_make_world(backend, ev).service, ev.store, ev.verifier,
                              world.policy_for(ev), FIN1, ISS1, UNTIL, PUB1)

    def lose_reply(subject):
        publication.publish(subject)
        raise TimeoutError()

    steps = OfflineSteps(lambda: True, lambda: ev.subject, lambda: ev.subject,
                         publication.verify, lose_reply, publication.read_head)
    runner = CertificationRunner(tmp_path, ev.run_loc.content_digest, steps)
    assert runner.run().status == "publication_in_doubt"
    store = _write_fs_store(ev, tmp_path)
    path = tmp_path / "params.json"
    params = _cli_params(ev, ev.anchor_key.raw32)
    args = ["verify", "--journal", str(tmp_path), "--params", str(path), "--store", str(store),
            "--run-digest", ev.run_loc.content_digest]
    path.write_text(json.dumps(params))
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"
    head = _make_world(backend, ev).service.read_current_head(_make_world(backend, ev).identity)
    params["subject"]["live_certification_head_locator"] = head.head_locator.to_dict()
    path.write_text(json.dumps(params))
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"
    assert runner.status().status == "publication_in_doubt"
    runner._write("rejected")
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked"
