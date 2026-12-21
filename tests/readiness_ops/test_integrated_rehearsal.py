"""Disposable end-to-end rehearsal, never an authorization or a live provider."""
from dataclasses import replace

import pytest

from tests.readiness_ops import test_execution_host as fixture
from tests.readiness_ops.test_operational_composition import dependencies, identity
from tests.readiness_ops.test_provider_equivalence import pair_inputs
from tests.readiness_ops.test_release_admission import admission_inputs
from tools.readiness_ops import meta_transport_adapter, operational_composition, operational_host
from tools.readiness_ops.integrated_rehearsal import ProviderSamples, rehearse
from tools.runtime_host.continuity_rehearsal import run_rehearsal

role_keys = fixture.role_keys
databases = fixture.databases


def _enroll(path, evidence):
    bound = identity(evidence)
    lock = path / "executor.lock"
    lock.write_text(bound["run_digest"])
    lock.chmod(0o600)
    return operational_host.HostContract(
        journal=path, checkpoint_digest=operational_host.checkpoint_digest(path, bound["run_digest"]),
        **bound, persistent=True, fenced=True, supervised=True,
    )


@pytest.fixture
def exercise(tmp_path, role_keys, monkeypatch, databases):
    monkeypatch.setattr(meta_transport_adapter, "_DISPATCH_CLAIMS", meta_transport_adapter._DispatchClaims())
    packet = fixture.build_packet(tmp_path, role_keys)
    world = packet[0]
    inputs = admission_inputs(packet)
    evidence, pins = inputs["evidence"], inputs["pins"]
    journal, simulation, restore = (tmp_path.resolve() / key for key in ("journal", "simulation", "restore"))
    for root in (journal, simulation, restore):
        root.mkdir(mode=0o700)
    native = pair_inputs(query=fixture.dual._admitted_bundle(world).admitted.canonical_query_contract)
    samples = ProviderSamples(native["candidate"], native["reference"], native["account_id"], native["ids"])
    with fixture.dual._MockProviderServer() as server:
        server.state.meta_body = samples.reference["body"]
        server.state.required_token = "synthetic-loopback-only"

        def build(reopen):
            binding = fixture.dual.MetaReferenceBinding(samples.account_id, samples.campaigns)
            return fixture.make_host(simulation, databases, (world, evidence, pins), server.base_url,
                                     reopen=reopen, binding=binding)

        args = dict(inputs=inputs, contract=_enroll(journal, evidence), dependencies=dependencies(evidence),
                    executor=build(False), samples=samples, continuity_dir=restore, rehearsal=run_rehearsal)
        yield args, server.state, build


@pytest.mark.parametrize("databases", ["sqlite", "postgresql"], indirect=True)
def test_complete_and_reopen(exercise, databases, tmp_path):
    args, state, build = exercise
    result = rehearse(**args)
    assert result["status"] == "PASS", result
    assert result["effect_authorized"] is False and not state.seen_requests
    assert result["authorization"] == result["operational"] == "NOT_EVALUATED"
    host = args["executor"]
    evidence, pins = host.inventory()
    enrollment = _enroll(host.journal, evidence)
    receipt = host.runner().run()
    assert receipt.status == "complete" and receipt.effect_authorized is False
    assert all(f.stat().st_mode & 0o777 == 0o600 for f in host.journal.iterdir())
    checkpoint = operational_host.checkpoint_digest(host.journal, enrollment.run_digest)
    replacement = replace(enrollment, checkpoint_digest=checkpoint)
    check = operational_composition.assess(replacement, evidence, pins, args["dependencies"], replacement=True)
    assert check["status"] == "PASS" and check["journal_state"] == "recorded"
    assert build(True).runner().resume() == receipt
    assert len(state.seen_requests) == 1
    if databases[2].kind == "postgresql":
        from tests.runtime_ops.test_pg18_restore_and_exit_drills import run_exit_drill
        assert run_exit_drill(tmp_path).rto_ms > 0


def test_first_failure_stops_before_collection(exercise):
    args, state, _ = exercise
    sample = args["samples"]
    bad = replace(sample, reference=dict(sample.reference, timezone="UTC+99"))
    for change, stage in [
        (dict(inputs=dict(args["inputs"], archive=b"wrong")), "admission"),
        (dict(dependencies=replace(args["dependencies"], expected_digest="wrong")), "composition"),
        (dict(samples=bad), "equivalence"),
        (dict(rehearsal=lambda _: {"status": "BLOCKED"}), "simulation"),
    ]:
        report = rehearse(**(args | change))
        assert report["status"] == "BLOCKED" and report["checks"][stage] == "BLOCKED", report
        assert report["effect_authorized"] is False
    assert not state.seen_requests
    assert not list(args["executor"].journal.iterdir())


@pytest.mark.parametrize("defect", ["mapping", "account", "amount"])
def test_sample_must_represent_the_executors_actual_binding(exercise, defect):
    import json

    args, state, _ = exercise
    sample = args["samples"]
    candidate = json.loads(sample.candidate["result"]["content"][0]["text"])
    graph = json.loads(sample.reference["body"])
    if defect == "mapping":
        sample = replace(sample, campaigns=dict(zip(sample.campaigns, reversed(list(sample.campaigns.values())))))
    elif defect == "account":
        sample = replace(sample, account_id="88776655")
        for row in candidate["data"] + graph["data"]:
            row["account_id"] = sample.account_id
    else:
        for row in candidate["data"] + graph["data"]:
            row["spend"] = "1.00"
    sample = replace(sample, reference=dict(sample.reference, body=json.dumps(graph).encode()),
                     candidate=dict(sample.candidate, result={"content": [{"type": "text", "text": json.dumps(candidate)}]}))
    result = rehearse(**(args | {"samples": sample}))
    assert result["checks"]["equivalence"] == "BLOCKED"
    assert not state.seen_requests and not list(args["continuity_dir"].iterdir())
