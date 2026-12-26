"""Offline private composition: synthetic profile, exact binding, custodian registration and denied activation."""
import ast
from copy import deepcopy
from pathlib import Path
import re
from unittest.mock import patch

import pytest

from tests.readiness_ops._private_contract import AT, CREDENTIAL_REFS, DESCRIPTORS, SUBJECT, private_world, successor
from tools.readiness_ops import operational_executor, private_composition as pm, private_contract as pc
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.meta_reference_harness import MetaReferenceHarness
from tools.readiness_ops.meta_transport_adapter import MetaReferenceTransportAdapter
from tools.readiness_ops.pipeboard_transport import PipeboardHttpTransport

OTHER = "sha256:" + "9" * 64
ENVIRONMENT_REF = SUBJECT["environment_ref"]
EVIDENCE = dict(gate3=dict(
    authorized_certification_scope="synthetic-scope",
    candidate_driver_contract_digest=DESCRIPTORS["candidate"]["driver_contract_digest"],
    selected_meta_api_version=DESCRIPTORS["reference"]["selected_meta_api_version"]))
DECISION = dict({key: SUBJECT[key] for key in ("source_commit_sha", "ceremony_digest", "checkpoint_digest")},
                at=AT, uncertainty_ms=100, engineering="PASS", effect_authorized=False, evidence_digest=_digest(EVIDENCE))


def _changed(side, **changes):
    descriptors = deepcopy(DESCRIPTORS)
    descriptors[side].update(changes)
    return descriptors


def _case(*, enrolled=DESCRIPTORS, presented=None, slots=CREDENTIAL_REFS):
    """Coherent contract over ``enrolled``. The digest is rebuilt by hand so refused profiles can be registered."""
    subject = pc.bind(DECISION, EVIDENCE, ENVIRONMENT_REF)
    world = private_world(lambda c: c.update(subject=subject), descriptors=enrolled, credential_refs=slots)
    registered = _digest({"$schema": pm.SCHEMA, "subject": subject, "transports": world.contract["transports"]})
    return dict(contract=world.contract, reference=world.reference, retained=world.retained,
                decision_report=deepcopy(DECISION), evidence=deepcopy(EVIDENCE), environment_ref=ENVIRONMENT_REF,
                descriptors=deepcopy(enrolled if presented is None else presented),
                registered_digest=registered, at=AT, uncertainty_ms=100)


def _inspect(case, expected):
    report = pm.inspect(**case)
    assert {name: report["checks"][name] for name in report["blockers"]} == dict.fromkeys(expected, "BLOCKED")
    assert report["composition"] == ("BLOCKED" if expected else "PASS")
    assert report["status"] == report["operational"] == "BLOCKED" and report["activation"] == "DENIED"
    assert report["authorization"] == "NOT_GRANTED"
    assert report["effect_authorized"] is report["dispatch_available"] is False
    assert ("composition_digest" in report) is not bool(expected)
    assert not re.search(r"slot:|principal:|https?:|hunter2", str(report))
    return report


def test_coherent_composition_builds_and_grants_nothing():
    case = _case()
    before = deepcopy(case)
    targets = (PipeboardHttpTransport, MetaReferenceTransportAdapter, MetaReferenceHarness)
    with patch("socket.socket") as sock, patch("socket.getaddrinfo") as resolve:
        with patch.object(targets[0], "__init__") as a, patch.object(targets[1], "__init__") as b:
            with patch.object(targets[2], "__init__") as c:
                report = _inspect(case, ())
        for spy in (sock, resolve, a, b, c):
            spy.assert_not_called()
    assert case == before
    assert report["composition_digest"] == pm.composition_digest(
        pc.bind(DECISION, EVIDENCE, ENVIRONMENT_REF), DESCRIPTORS, CREDENTIAL_REFS)


def test_activation_is_denied_even_with_a_valid_contract(monkeypatch, capsys):
    case = _case()
    report = _inspect(case, ())
    assert report["private"]["preparation"] == "PASS"
    for name in ("SMART_ADS_ACTIVATE", "SMART_ADS_DISPATCH", "SMART_ADS_ENVIRONMENT", "ACTIVATE", "PRODUCTION"):
        monkeypatch.setenv(name, "1")
    assert _inspect(case, ()) == report
    with pytest.raises(ValueError):
        operational_executor.verify_admission(report, {})
    assert operational_executor.main(["run"], executor=report) == 1
    assert '"status":"blocked"' in capsys.readouterr().out


def test_module_has_no_path_to_a_transport_or_the_environment():
    tree = ast.parse(Path(pm.__file__).read_text(encoding="utf-8"))
    imported = {f"{node.module}.{alias.name}" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                for alias in node.names}
    assert not any(isinstance(node, ast.Import) and [a.name for a in node.names] != ["re"] for node in ast.walk(tree))
    assert imported == {"__future__.annotations", "typing.Any", "typing.Final", "tools.readiness_ops.private_contract",
                        "tools.readiness_ops.ceremony._require", "tools.readiness_ops.ceremony_identity._digest"}


@pytest.mark.parametrize("side,url", [
    ("candidate", "https://graph.facebook.com"),
    ("candidate", "http://127.0.0.1:8080"),
    ("candidate", "https://other.invalid"),
    ("candidate", "https://candidate.invalid/elsewhere"),
    ("candidate", "https://user:hunter2@candidate.invalid"),
    ("reference", "https://reference.invalid?access_token=hunter2"),
    ("reference", "https://candidate.invalid"),
])
def test_arbitrary_destination_is_refused_although_the_contract_is_valid(side, url):
    report = _inspect(_case(enrolled=_changed(side, base_url=url)), ("profile", "binding", "registration"))
    assert report["private"]["preparation"] == "PASS"


@pytest.mark.parametrize("side,changes", [
    ("candidate", dict(token="hunter2")),
    ("reference", dict(access_token="hunter2")),
    ("candidate", dict(provider="meta")),
    ("candidate", dict(driver_contract_digest="hunter2")),
    ("reference", dict(selected_meta_api_version="hunter2")),
], ids=["token", "access_token", "provider", "digest", "version"])
def test_descriptors_are_closed(side, changes):
    case = _case()
    case["descriptors"] = _changed(side, **changes)
    _inspect(case, ("profile", "binding", "registration"))


@pytest.mark.parametrize("slot", [
    "slot:synthetic-" + "a1b2" * 8, "slot:synthetic-hunter2", "slot:synthetic-reference", "slot:synthetic-candidate-1234",
], ids=["hex", "word", "other_side", "long_number"])
def test_slot_cannot_carry_free_text(slot):
    slots = dict(CREDENTIAL_REFS, candidate=slot)
    if slot == CREDENTIAL_REFS["reference"]:
        slots["reference"] = "slot:synthetic-reference-2"
    report = _inspect(_case(slots=slots), ("profile", "binding", "registration"))
    assert report["private"]["preparation"] == "PASS"


@pytest.mark.parametrize("slot", ["slot:production", "Bearer hunter2"])
def test_real_credential_is_refused_by_the_contract_too(slot):
    case = _case()
    case["contract"]["transports"]["candidate"]["credential_ref"] = slot
    _inspect(case, ("preparation", "profile", "binding", "registration"))


def test_rotated_synthetic_slot_is_accepted():
    _inspect(_case(slots=dict(CREDENTIAL_REFS, candidate="slot:synthetic-candidate-2")), ())


@pytest.mark.parametrize("side,changes", [
    ("candidate", dict(driver_contract_digest=OTHER)),
    ("reference", dict(selected_meta_api_version="v99.0")),
])
def test_descriptor_must_match_gate3(side, changes):
    report = _inspect(_case(enrolled=_changed(side, **changes)), ("profile", "binding", "registration"))
    assert report["private"]["preparation"] == "PASS"


def test_contract_bound_to_another_descriptor():
    case = _case(enrolled=_changed("candidate", driver_contract_digest=OTHER), presented=DESCRIPTORS)
    _inspect(case, ("binding", "registration"))


def _rescope(case):
    """A decision that is coherent with its own evidence, but for another scope."""
    case["evidence"]["gate3"].update(authorized_certification_scope="other-scope")
    case["decision_report"].update(evidence_digest=_digest(case["evidence"]))


@pytest.mark.parametrize("change", [
    lambda c: c["decision_report"].update(source_commit_sha="8" * 40),
    lambda c: c["decision_report"].update(ceremony_digest=OTHER),
    lambda c: c["decision_report"].update(checkpoint_digest=OTHER),
    lambda c: c.update(environment_ref="env:other"),
    lambda c: c.update(environment_ref="production"),
    lambda c: c["decision_report"].update(engineering="BLOCKED"),
    lambda c: c["evidence"]["gate3"].update(authorized_certification_scope="other-scope"),
    _rescope,
], ids=["sha", "ceremony", "checkpoint", "environment", "production", "engineering", "altered_evidence", "scope"])
def test_another_release_scope_or_environment(change):
    case = _case()
    change(case)
    report = _inspect(case, ("preparation", "registration"))
    assert report["private"]["blockers"] == ["subject"]


@pytest.mark.parametrize("digest", [None, OTHER, _digest(DESCRIPTORS)], ids=["missing", "other", "descriptors"])
def test_registration_is_independent(digest):
    case = _case()
    case["registered_digest"] = digest
    _inspect(case, ("registration",))


@pytest.mark.parametrize("changes", [
    lambda c: dict(state="stopped"),
    lambda c: dict(revoked=[c["contract"]["transports"]["candidate"]["descriptor_digest"]]),
], ids=["stopped", "revoked"])
def test_private_contract_stays_authoritative(changes):
    case = _case()
    case["reference"] = successor(case["retained"], **changes(case))
    report = _inspect(case, ("preparation",))
    assert report["private"]["retain_digest"] == _digest(case["reference"])


@pytest.mark.parametrize("name", ["contract", "reference", "retained", "decision_report", "evidence", "descriptors"])
def test_missing_or_non_json_input_is_blocked(name):
    for value in (None, object()):
        report = pm.inspect(**(_case() | {name: value}))
        assert report["composition"] == "BLOCKED" and report["activation"] == "DENIED"


@pytest.mark.parametrize("descriptors,slots", [
    (_changed("candidate", base_url="https://graph.facebook.com"), CREDENTIAL_REFS),
    (DESCRIPTORS, dict(CREDENTIAL_REFS, candidate="slot:production")),
    ({"candidate": DESCRIPTORS["candidate"]}, CREDENTIAL_REFS),
], ids=["destination", "slot", "missing_side"])
def test_enrollment_refuses_what_inspection_would(descriptors, slots):
    with pytest.raises(ValueError):
        pm.composition_digest(pc.bind(DECISION, EVIDENCE, ENVIRONMENT_REF), descriptors, slots)


def test_registration_rejects_object_with_permissive_equality():
    from unittest.mock import ANY

    case = _case()
    case["registered_digest"] = ANY
    report = _inspect(case, ("registration",))
    assert "composition_digest" not in report


@pytest.mark.parametrize("change", [{"at": "2026-11-11T04:10:01Z"}, {"uncertainty_ms": 101}])
def test_inspection_requires_the_same_clock_as_the_decision(change):
    case = _case()
    case["decision_report"] = case["decision_report"] | change
    result = pm.inspect(**case)
    assert result["composition"] == "BLOCKED" and result["activation"] == "DENIED"
    assert result["at"] == AT and result["uncertainty_ms"] == 100
