"""The same signed synthetic packet goes through all Round 2 boundaries."""
from dataclasses import replace
from functools import partial

import pytest

from smart_ads.contracts.effects import AuthorizationReceipt
from tests.readiness_ops import test_execution_host as fixture
from tests.readiness_ops.test_release_manifest import release_inputs
from tools.readiness_ops import operational_host as op
from tools.readiness_ops.readiness import assess as diagnose
from tools.runtime_host.continuity_rehearsal import run_rehearsal

assess = partial(diagnose, rehearsal=run_rehearsal)

role_keys = fixture.role_keys
databases = fixture.databases


@pytest.fixture
def rehearsal(tmp_path, role_keys, databases, monkeypatch):
    from tools.readiness_ops import meta_transport_adapter as transport

    monkeypatch.setattr(transport, "_DISPATCH_CLAIMS", transport._DispatchClaims())
    packet = fixture.build_packet(tmp_path, role_keys)
    args = release_inputs(packet)
    evidence = args["evidence"]
    a, b = [AuthorizationReceipt.from_dict(evidence[k], require_signed=True) for k in ("candidate", "reference")]
    run = a.migration_run_context_locator.content_digest
    journal, restore = (tmp_path.resolve() / name for name in ("private", "restore"))
    for directory in (journal, restore):
        directory.mkdir(mode=0o700)
    lock = journal / "executor.lock"
    lock.write_text(run)
    lock.chmod(0o600)
    contract = op.HostContract(journal, run, op.checkpoint_digest(journal, run),
                               a.subject.provider_target_ref, b.subject.provider_target_ref,
                               persistent=True, fenced=True, supervised=True)
    simulation = tmp_path.resolve() / "simulation"
    simulation.mkdir(mode=0o700)
    with fixture.dual._MockProviderServer() as server:
        server.state.meta_body = fixture.dual._graph_body()
        server.state.required_token = "synthetic-loopback-only"
        host = fixture.make_host(simulation, databases, (packet[0], evidence, args["pins"]), server.base_url)
        yield dict(args, contract=contract, executor=host, continuity_dir=restore), server.state


def test_full_synthetic_rehearsal(rehearsal):
    args, state = rehearsal
    report = assess(**args)
    assert report["status"] == "PASS", report
    assert report["restart_ms"] >= 0 and report["recovery_ms"] >= 0
    assert set(report["checks"].values()) == {"PASS"}
    assert report["live_execution"] == report["operational_targets"] == "NOT_EVALUATED"
    assert report["effect_authorized"] is False and not state.seen_requests
    runner = args["executor"].runner()
    result = runner.run()
    assert result.status == "complete" and result.effect_authorized is False
    assert runner.resume() == runner.verify() == result
    assert len(state.seen_requests) == 1


def test_stops_without_dispatch(rehearsal):
    args, state = rehearsal
    for changes, stage, status in [
        (dict(at="2026-12-15T00:00:00Z"), "release", "EXPIRED"),
        (dict(archive=None), "release", "MISSING"),
        (dict(archive=b"invalid"), "release", "BLOCKED"),
        (dict(contract=None), "contract", "MISSING"),
        (dict(contract=replace(args["contract"], fenced=False)), "contract", "BLOCKED"),
        (dict(executor=replace(args["executor"], pins_digest="other")), "executor", "BLOCKED"),
        (dict(continuity_dir=args["executor"].journal), "continuity", "BLOCKED"),
        (dict(continuity_dir=None), "continuity", "MISSING"),
    ]:
        report = assess(**(args | changes))
        assert report["status"] == "BLOCKED" and report["effect_authorized"] is False
        assert report["checks"][stage] == status, report
        if stage != "continuity":
            assert report["checks"]["continuity"] == "NOT_EVALUATED"
    assert not list(args["executor"].journal.iterdir())
    assert not state.seen_requests and not list(args["continuity_dir"].iterdir())
