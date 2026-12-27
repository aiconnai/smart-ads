"""Real v3 verifier over synthetic artifacts; no network, credentials or provider calls."""
from copy import deepcopy
import json
from pathlib import Path

from tests.readiness_ops._h2 import IDS, enrolled as custody, receipt, sample
from tests.readiness_ops._private_contract import CREDENTIAL_REFS, DESCRIPTORS, private_world
from tests.readiness_ops.test_decision import enrolled, flags, packet, prepare, role_keys, setup
from tools.readiness_ops import decision, private_admission, private_composition, private_contract
from tools.readiness_ops.diagnose import _dependencies


from functools import partial
import pytest
from tests.contract.test_h22_profile import profile as deployment, AT, END
from tests.readiness_ops.test_private_roles import db, private, heads
from tests.readiness_ops.test_h22_managed import broker
from tools.runtime_host import private_rehearsal
from tools.readiness_ops import private_reconciliation, private_managed, postgres_fence
from tools.readiness_ops.ceremony_identity import _digest


@pytest.fixture
def cycle(enrolled):
    return None, enrolled[0], None


def scenario(tmp_path, flags, enrolled):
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
    config = dict(image="sha256:" + "1" * 64, clock_key=IDS["clock"], case=case)
    profile = private_admission.manifest(**config)
    grant = receipt(store, record, "admission", "reviewer", profile)
    args = dict(config, store=store, record=record, decision_inputs=inputs, clock=sample(3, uncertainty_ms=report["uncertainty_ms"]),
                challenge="challenge_0000000000000003", approval=grant)
    files, pins, observed = deployment()
    expiry = "2026-11-11T05:12:00Z"
    pins["expiry"] = expiry
    for k in files:
        import tomllib
        files[k] = files[k].replace(END, expiry)
        observed[k].update(at=report["at"], config=tomllib.loads(files[k]))
    signed = receipt(store, record, "anchor", "supervisor", dict(sequence=record.sequence, record=record.record_digest), 6)
    args.pop("store")
    return dict(store=store, admission=args, files=files, pins=pins, observations=observed,
                latest=lambda _: (signed, _digest(signed)))


def test_preflight_v3(tmp_path, flags, enrolled):
    args = scenario(tmp_path, flags, enrolled)
    calls = []
    args.update(simulate=lambda profile: calls.append(profile), approve=lambda: None, publish=lambda: None)
    assert private_rehearsal.run(**dict(args, latest=lambda _: None))["state"] == "BLOCKED"
    assert not calls
    assert private_rehearsal.run(**args)["state"] == "QUARANTINED"
    assert len(calls) == 1


def test_one_ceremony(tmp_path, flags, enrolled, private, broker):
    args = scenario(tmp_path, flags, enrolled)
    adm, store = args["admission"], args["store"]
    subject = adm["case"]["contract"]["subject"]
    assert (private.ceremony, private.first) == (subject["ceremony_digest"], subject["checkpoint_digest"])
    candidate = dict(lease=private.lease, identity=heads._IDENT, head=heads._advance(),
                     expected_previous=None, installation=broker.installation)
    grants = []

    def sign(payload):
        grants.append(receipt(store, adm["record"], "publication", "approver", payload, 4))
        return grants[0]

    args.update(simulate=lambda _: candidate, approve=lambda: (sample(5), "challenge_0000000000000005", sign),
                publish=partial(private_managed.publish, broker.connect, authority=private.owner))
    report = private_rehearsal.run(**args)
    assert report["state"] == "PUBLISHED", report
    assert private_rehearsal.run(**args)["state"] == "BLOCKED"
    postgres_fence.PostgresFence(private.owner).revoke(private.ceremony, expected_generation=private.lease.generation)
    private_managed.quarantine(private.owner)
    result = private_reconciliation.reconcile(private.owner, store, latest=args["latest"], record=adm["record"],
                                             clock=sample(7), challenge="challenge_0000000000000007", subject=subject,
                                             admission=adm["approval"], approval=grants[0], candidate=candidate)
    assert result == dict(state="CONFIRMED", operational="BLOCKED", retry=False, release=False)
