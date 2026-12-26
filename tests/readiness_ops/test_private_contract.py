"""Offline private preparation: closed contract, separated roles, custodian reference, clock and stop."""
from copy import deepcopy
from pathlib import Path
import re
from unittest.mock import patch

import pytest

from tests.readiness_ops._private_contract import AT, DESCRIPTORS, SUBJECT, private_world, successor
from tools.readiness_ops import private_contract as pc
from tools.readiness_ops.ceremony import _us
from tools.readiness_ops.ceremony_identity import _digest

OTHER = "sha256:" + "9" * 64


def _blocked(world, expected, **clock):
    report = world.assess(**clock)
    assert {name: report["checks"][name] for name in report["blockers"]} == expected
    assert report["preparation"] == ("BLOCKED" if expected else "PASS")
    assert report["status"] == report["operational"] == "BLOCKED" and report["authorization"] == "NOT_GRANTED"
    assert report["effect_authorized"] is report["dispatch_available"] is False
    return report


def test_coherent_preparation_grants_nothing():
    world = private_world()
    before = deepcopy(world)
    with patch("socket.socket") as sock:
        report = _blocked(world, {})
        sock.assert_not_called()
    assert world == before
    assert report["contract_digest"] == _digest(world.contract)
    assert report["reference_digest"] == _digest(world.reference)
    assert not re.search(r"slot:|principal:|\.invalid", str(report))


def test_subject_comes_from_the_engineering_decision():
    evidence = dict(gate3=dict(authorized_certification_scope="synthetic-scope"))
    report = dict({key: SUBJECT[key] for key in ("source_commit_sha", "ceremony_digest", "checkpoint_digest")},
                  engineering="PASS", effect_authorized=False, evidence_digest=_digest(evidence))
    subject = pc.bind(report, evidence, SUBJECT["environment_ref"])
    assert subject == SUBJECT | {"scope_digest": _digest("synthetic-scope")}
    for bad, ref in ((report | {"engineering": "BLOCKED"}, "env:one"), (report | {"effect_authorized": True}, "env:one"),
                     (report, "production")):
        with pytest.raises(ValueError):
            pc.bind(bad, evidence, ref)


@pytest.mark.parametrize("field", list(SUBJECT))
def test_another_release_ceremony_scope_or_environment(field):
    value = {"source_commit_sha": "8" * 40, "environment_ref": "env:other"}.get(field, OTHER)
    _blocked(private_world(lambda c: c["subject"].update({field: value})), {"subject": "BLOCKED"})


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(authorization=True),
    lambda c: c.update({"$schema": "smart_ads/private_preparation/v2"}),
    lambda c: c["policy"]["authority"].update(effect_authorized=True),
    lambda c: c["policy"]["authority"].update(effect_authorized=0),
    lambda c: c["policy"]["permissions"]["executor"].append("replace_writer"),
    lambda c: c["policy"]["scope"].update(days=2),
    lambda c: c["policy"]["stop"]["conditions"].pop(),
], ids=["extra", "version", "authority", "integer", "permission", "scope", "stop"])
def test_policy_is_closed(mutate):
    _blocked(private_world(mutate), {"contract": "BLOCKED"})


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(executor=p["supervisor"]),
    lambda p: p.pop("approver"),
    lambda p: p.update(operator="principal:other"),
    lambda p: p.update(custodian="person@example.invalid"),
], ids=["shared", "missing", "extra", "identity"])
def test_roles_are_separate(mutate):
    _blocked(private_world(lambda c: mutate(c["principals"])), {"roles": "BLOCKED"})


@pytest.mark.parametrize("mutate", [
    lambda t: t["candidate"].update(credential_ref="slot:candidate"),
    lambda t: t["candidate"].update(credential_ref=t["reference"]["credential_ref"]),
    lambda t: t["candidate"].update(descriptor_digest=t["reference"]["descriptor_digest"]),
    lambda t: t["candidate"].update(provider="meta"),
    lambda t: t["candidate"].update(token="synthetic"),
    lambda t: t.pop("reference"),
], ids=["not_synthetic", "same_slot", "same_descriptor", "provider", "secret_field", "missing"])
def test_transports_are_synthetic_and_distinct(mutate):
    _blocked(private_world(lambda c: mutate(c["transports"])), {"transports": "BLOCKED"})


def test_transport_entry_refuses_a_real_slot_or_wrong_provider():
    for side, slot in (("candidate", "slot:one"), ("reference", "slot:synthetic-one")):
        with pytest.raises(ValueError):
            pc.transport_entry(side, DESCRIPTORS["candidate"], slot)


def test_contract_changed_after_the_reference_was_issued():
    world = private_world()
    world.contract["valid_until_utc"] = "2026-11-11T04:50:00Z"
    _blocked(world, {"reference": "BLOCKED"})


def test_direct_successor_is_accepted():
    world = private_world()
    world.reference = successor(world.retained, revoked=["principal:former"], issued_at_utc="2026-11-11T04:11:00Z")
    _blocked(world, {})


def test_replayed_reference_is_a_rollback():
    world = private_world()
    world.retained = successor(world.reference)
    _blocked(world, {"reference": "ROLLBACK"})


@pytest.mark.parametrize("retained,current", [
    ({}, dict(sequence=1, predecessor=None, revoked=["principal:former"])),
    ({}, dict(sequence=3)),
    ({}, dict(predecessor=OTHER)),
    ({}, dict(issued_at_utc="2026-11-11T04:09:00Z")),
    ({}, dict(time_floor=dict(instant_us=1, lower_us=1))),
    (dict(revoked=["principal:former"]), dict(revoked=[])),
], ids=["fork", "gap", "predecessor", "older", "floor", "unrevoked"])
def test_broken_succession(retained, current):
    world = private_world()
    world.retained.update(retained)
    world.reference = successor(world.retained, **current)
    _blocked(world, {"reference": "BLOCKED"})


@pytest.mark.parametrize("name", ["reference", "retained"])
def test_independent_reference_is_required(name):
    world = private_world()
    setattr(world, name, None)
    _blocked(world, dict.fromkeys(("reference", "revocation", "clock", "stop"), "MISSING"))


@pytest.mark.parametrize("pick", [
    _digest, lambda c: c["subject"]["ceremony_digest"], lambda c: c["principals"]["executor"],
    lambda c: c["transports"]["candidate"]["credential_ref"],
    lambda c: c["transports"]["reference"]["descriptor_digest"],
], ids=["contract", "ceremony", "principal", "credential", "descriptor"])
def test_revocation(pick):
    world = private_world()
    world.reference = successor(world.retained, revoked=[pick(world.contract)])
    _blocked(world, {"revocation": "REVOKED"})


@pytest.mark.parametrize("at,expected", [("04:23:59", {}), ("04:24:00", {"reference": "EXPIRED"})])
def test_reference_age_keeps_the_dispatch_margin(at, expected):
    _blocked(private_world(), expected, at=f"2026-11-11T{at}Z", uncertainty_ms=0)


def test_contract_expiry_ends_the_preparation():
    world = private_world(lambda c: c.update(valid_until_utc="2026-11-11T04:13:00Z"))
    _blocked(world, {"clock": "EXPIRED"}, uncertainty_ms=0)


def test_clock_cannot_go_below_the_retained_floor():
    world = private_world()
    instant = _us(AT)
    floor = dict(instant_us=instant, lower_us=instant - 500_000)
    world.reference = successor(world.retained, time_floor=floor)
    _blocked(world, {}, uncertainty_ms=500)
    _blocked(world, {"clock": "BLOCKED"}, uncertainty_ms=501)
    _blocked(world, {"clock": "BLOCKED"}, at="2026-11-11T04:11:59Z", uncertainty_ms=0)


def test_excessive_uncertainty():
    _blocked(private_world(), {"reference": "BLOCKED", "clock": "BLOCKED"}, uncertainty_ms=1001)


@pytest.mark.parametrize("state", ["stopped", "terminated"])
def test_stop_is_final(state):
    world = private_world()
    world.reference = successor(world.retained, state=state)
    _blocked(world, {"stop": state.upper()})
    world.retained, world.reference = world.reference, successor(world.reference, state="open")
    _blocked(world, {"reference": "BLOCKED", "stop": state.upper()})


def test_database_grants_match_the_custody_runbook():
    text = Path(pc.__file__).with_name("TRANSITION_CUSTODY.md").read_text(encoding="utf-8")
    grants = {}
    for statement in re.search(r"```sql\n(.*?)```", text, re.S).group(1).split(";"):
        found = re.fullmatch(r"\s*GRANT (\w+(?:, \w+)*)(?: \(([^)]*)\))?\s+ON fence_schema\.(\w+) TO fence_(\w+)\s*",
                             statement)
        if found:
            verbs, columns, table, role = found.groups()
            target = grants.setdefault(role, {}).setdefault(table, {})
            target.update(dict.fromkeys(verbs.split(", "), columns.split(", ") if columns else "*"))
    for table in ("live_certification_head", "live_certification_head_history"):
        grants["executor"][table] = {"SELECT": "*"}
    assert grants == pc.DATABASE_GRANTS


@pytest.mark.parametrize("until", ["bad", "2026-11-11T04:09:00Z"])
def test_invalid_retained_window_cannot_anchor_successor(until):
    w = private_world()
    w.retained["valid_until_utc"] = until
    w.reference = successor(w.retained, valid_until_utc="2026-11-11T04:40:00Z")
    assert w.assess()["checks"]["reference"] == "BLOCKED"


@pytest.mark.parametrize("stop", [True, False])
def test_custodian_retains_denial_before_rechecking_old_reference(stop):
    w = private_world()
    previous = w.retained
    change = {"state": "stopped"} if stop else {"revoked": [_digest(w.contract)]}
    w.reference = successor(previous, **change)
    denied = w.assess()
    assert denied["preparation"] == "BLOCKED" and denied["retain_digest"] == _digest(w.reference)
    w.retained, w.reference = w.reference, previous
    assert w.assess()["checks"]["reference"] == "ROLLBACK"


@pytest.mark.parametrize("key", ["checkpoint_digest", "scope_digest"])
def test_revoked_scope_or_checkpoint_blocks_preparation(key):
    w = private_world()
    w.reference = successor(w.retained, revoked=[w.contract["subject"][key]])
    _blocked(w, {"revocation": "REVOKED"})


def test_stop_survives_subject_mismatch():
    w = private_world()
    w.reference = successor(w.retained, state="stopped")
    report = pc.assess(w.contract, w.reference, w.retained, None, at=AT, uncertainty_ms=100)
    assert report["checks"]["subject"] == "BLOCKED" and report["checks"]["stop"] == "STOPPED"
    assert report["retain_digest"] == _digest(w.reference)
