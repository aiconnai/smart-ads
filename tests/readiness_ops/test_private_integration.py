"""Real v3 verifier over synthetic artifacts; no network, credentials or provider calls."""
from copy import deepcopy
import json
from pathlib import Path

from tests.readiness_ops._h2 import IDS, enrolled as custody, receipt, sample
from tests.readiness_ops._private_contract import CREDENTIAL_REFS, DESCRIPTORS, private_world
from tests.readiness_ops.test_decision import enrolled, flags, packet, prepare, role_keys, setup
from tools.readiness_ops import decision, private_admission, private_composition, private_contract
from tools.readiness_ops.diagnose import _dependencies


def test_v3_into_private_admission(tmp_path, flags, enrolled):
    argv = prepare(tmp_path, flags, enrolled[0])
    inputs = (tmp_path, tmp_path / "pins.json", Path(argv[-3]), tmp_path / "head.json", _dependencies)
    report = decision.assess(*inputs)
    assert report["engineering"] == "PASS"
    evidence = json.loads((tmp_path / "packet.json").read_text())["evidence"]
    subject = private_contract.bind(report, evidence, "env:h2")
    descriptors = deepcopy(DESCRIPTORS)
    gate = evidence["gate3"]
    descriptors["candidate"]["driver_contract_digest"] = gate["candidate_driver_contract_digest"]
    descriptors["reference"]["selected_meta_api_version"] = gate["selected_meta_api_version"]
    world = private_world(lambda c: c.update(subject=subject), descriptors=descriptors)
    world.subject.update(subject)
    store, _, record = custody(tmp_path, world)
    registration = private_composition.composition_digest(subject, descriptors, CREDENTIAL_REFS)
    case = dict(contract=world.contract, decision_report=report, evidence=evidence, environment_ref="env:h2",
                descriptors=descriptors, registered_digest=registration)
    config = dict(image="sha256:" + "a" * 64, clock_key=IDS["clock"], case=case)
    profile = private_admission.manifest(**config)
    grant = receipt(store, record, "admission", "reviewer", profile)
    args = dict(config, store=store, record=record, decision_inputs=inputs, clock=sample(3, uncertainty_ms=report["uncertainty_ms"]),
                challenge="challenge_0000000000000003", approval=grant)
    archive = tmp_path / "acceptance.zip"
    original = archive.read_bytes()
    archive.write_bytes(b"corrupt")
    assert private_admission.admit(**args)["state"] == "BLOCKED"
    archive.write_bytes(original)
    result = private_admission.admit(**args)
    assert result["state"] == "ADMITTED", (report["at"], report["uncertainty_ms"])
    assert result["operational"] == "BLOCKED" and not result["effect_authorized"]
    assert private_admission.admit(**args)["state"] == "BLOCKED"
