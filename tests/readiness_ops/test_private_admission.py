import pytest

from tests.readiness_ops._h2 import IDS, enrolled, receipt, sample
from tests.readiness_ops.test_private_composition import _case
from tests.readiness_ops._private_contract import private_world
from tools.readiness_ops.private_admission import admit, manifest
from tools.readiness_ops.ceremony_identity import _digest


@pytest.fixture(autouse=True)
def fresh_decision(monkeypatch):
    monkeypatch.setattr("tools.readiness_ops.decision.assess", lambda: _case()["decision_report"])


def admission(tmp_path):
    case = _case()
    world = private_world()
    world.contract.update(case["contract"])
    world.subject.update(world.contract["subject"])
    store, _, record = enrolled(tmp_path, world)
    args = dict(image="sha256:" + "d" * 64, clock_key=IDS["clock"], case=case)
    approval = receipt(store, record, "admission", "reviewer", manifest(**args))
    return dict(args, decision_inputs=(), store=store, record=record, approval=approval, clock=sample(3),
                challenge="challenge_0000000000000003")


def test_once_offline_only(tmp_path):
    args = admission(tmp_path)
    result = admit(**args)
    assert result["state"] == "ADMITTED"
    assert not result["dispatch_available"] and not result["effect_authorized"]
    assert admit(**args)["state"] == "BLOCKED"


@pytest.mark.parametrize("field", ["image", "clock_key", "challenge", "timeout_ms", "candidate", "decision", "reference"])
def test_drift(tmp_path, field):
    args = admission(tmp_path)
    if field in args:
        args[field] = "sha256:" + "b" * 64
    elif field == "decision":
        args["case"]["decision_report"]["engineering"] = "BLOCKED"
    else:
        args["approval"]["payload"][field] = "other"
    assert admit(**args)["state"] == "BLOCKED"


def test_revoked_manifest(tmp_path):
    args = admission(tmp_path)
    r = args["record"]
    args["store"].advance(r.contract_digest, sample(4), expected_sequence=1, expected_reference_digest=r.reference_digest,
                          add_revoked=[_digest(args["approval"]["payload"])])
    assert admit(**args)["state"] == "BLOCKED"


def test_signed_but_different_profile(tmp_path):
    args = admission(tmp_path)
    changed = dict(args["approval"]["payload"], timeout_ms=9000)
    args["approval"] = receipt(args["store"], args["record"], "admission", "reviewer", changed, 9)
    assert admit(**args)["state"] == "BLOCKED"


def test_recomputation_is_mandatory(tmp_path, monkeypatch):
    args = admission(tmp_path)
    monkeypatch.setattr("tools.readiness_ops.decision.assess", lambda: {"engineering": "BLOCKED"})
    assert admit(**args)["state"] == "BLOCKED"
