"""Offline 7B inventory regression tests using generated, disposable identities."""
from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest

from smart_ads.contracts import ArtifactLocator
from smart_ads.contracts.gate3 import Gate3SelectionReceipt
from tests.readiness_ops import _signed_7b_world as world
from tests.unit.test_certification_7a_record import build_valid_7a_world
from tools.governance import p1
from tools.governance.decomposition_d4_builders import D4_CLI_P1_DOMAIN_PREFIXES
from tools.governance.gov1_convergence import GOV1_CONVERGENCE_SCHEMA, MCP_REJECTION_REPORT_SCHEMA
from tools.readiness_ops import ceremony as c

role_keys = world.role_keys
AT = "2026-11-11T04:12:00Z"


def _loc(doc):
    return c._loc(doc).to_dict()


def _gov1(cert):
    common = ("source_commit_sha", "build_run_id", "wheel_digest", "build_backend_digest", "schema_bundle_digest",
              "migration_run_context_locator", "sealed_sandbox_profile_locator", "wheel_boundary_report_locator",
              "negative_security_test_report_locator")
    mcp = ArtifactLocator.for_canonical_bytes(MCP_REJECTION_REPORT_SCHEMA, b"{}")
    return {"$schema": GOV1_CONVERGENCE_SCHEMA, **{k: cert[k] for k in common},
                      "certification_7a_record_locator": _loc(cert), "mcp_rejection_matrix_report_locator": mcp.to_dict(),
                      "converged_at_utc": "2026-10-01T00:00:00Z", "convergence_status": "PASS"}


def _d4(w, gov, *, omit_key=False):
    reg = w.store.get_json_artifact(w.reg_loc)

    def signed(schema, **kw):
        return p1.sign_envelope({"$schema": schema, "epoch": 2, "trust_anchor_id": reg["trust_anchor_id"],
                                 "cell_id": "cell:unit", "issued_at_utc": "2026-11-11T04:00:00Z",
                                 "valid_until_utc": "2026-11-11T05:00:00Z", "maximum_age_seconds": 3600,
                                 "integrity": {"key_id": w.anchor_key.key_id, "key_registry_snapshot_locator": w.reg_loc.to_dict()},
                                 **kw}, D4_CLI_P1_DOMAIN_PREFIXES[schema], w.anchor_key.pem)
    keys = [{k: entry[k] for k in ("key_id", "public_key_sha256", "lifecycle_state")} for entry in reg["entries"]]
    prev = ArtifactLocator.for_canonical_bytes(c.HEAD, b"{}")
    state = signed(c.STATE, registry_locator=w.reg_loc.to_dict(), key_states=keys[1:] if omit_key else keys,
                   predecessor_state_locator=ArtifactLocator.for_canonical_bytes(c.STATE, b"{}").to_dict())
    head = signed(c.HEAD, current_state_locator=_loc(state), current_state_digest=c._loc(state).content_digest,
                  predecessor_head_locator=prev.to_dict(), predecessor_head_digest=prev.content_digest)
    admission = {"schema": gov["$schema"], "material": {"convergence_status": "PASS", "wheel_digest": gov["wheel_digest"],
                 "payload": {k: v for k, v in gov.items() if k not in ("$schema", "integrity")}, "schema": gov["$schema"]},
                 "authority_epoch": 2, "verification_status": "VERIFIED", "effect_authorized": False,
                 "head_locator": _loc(head), "artifact_locator": _loc(gov),
                 "floor_after": {"epoch": 2, "head_digest": c._loc(head).content_digest}}
    return dict(state=state, head=head, admission=admission)


@pytest.fixture(scope="module")
def packet(role_keys, tmp_path_factory):
    w = world.build_signed_7b_world(world.seed_signed_base(role_keys, tmp_path_factory.mktemp("ceremony")))
    get = w.store.get_json_artifact
    entries = world.registry_entries(role_keys, action_overrides={"trust_anchor": c.D4_ANCHOR_ACTIONS})
    # Several fixture roles request the same grant. D4 requires unique action pairs.
    for entry in entries:
        entry["allowed_actions"] = list({(a["schema"], a["action"]): a for a in entry["allowed_actions"]}.values())
    w.reg_loc = world.put_registry(w.store, w.anchor_key, entries, epoch=6,
                                   issued_at_utc="2026-09-01T00:00:00Z")
    cert = build_valid_7a_world().record.to_dict()
    cert["migration_run_context_locator"] = w.run_loc.to_dict()
    gate = get(w.subject.gate3_selection_locator)
    cert["capability"]["resource_scope_ref"] = gate["authorized_certification_scope"]
    cert = world.sign_as(w, cert, "independent_7a_verifier")
    gov = world.sign_as(w, _gov1(cert), "gov1_convergence_verifier")
    for name in ("driver_contract_locator", "driver_contract_digest"):
        gate["candidate_" + name] = cert["capability"][name]
    gate["certification_fingerprint"]["candidate_driver_contract_digest"] = gate["candidate_driver_contract_digest"]
    for field in ("parser_code_digest", "adapter_code_digest", "mapping_rules_digest",
                  "schema_bundle_digest", "resource_mapping_contract_digest"):
        gate["certification_fingerprint"][field] = cert[field]
    gate = world.sign_as(w, gate, "gate3_selector")
    fp = Gate3SelectionReceipt.from_dict(gate, require_signed=True).certification_fingerprint
    e = dict(cert7a=cert, gov1=gov, registry=get(w.reg_loc), gate3=gate, **_d4(w, gov))
    for side in ("candidate", "reference"):
        auth = get(world.side_documents(w, side)["authorization"])
        e[side] = world.sign_as(w, auth, "readiness_authorizer")
    raw = w.anchor_key.raw32
    pins = dict(source_commit_sha=cert["source_commit_sha"], fingerprint_digest=fp.digest(), admission=copy.deepcopy(e["admission"]),
                locators={k: _loc(v) for k, v in e.items() if k != "admission"},
                trust_anchor_public_key={"public_key_base64": base64.b64encode(raw).decode(),
                                         "public_key_sha256": "sha256:" + hashlib.sha256(raw).hexdigest()})
    return w, e, pins


def _assess(e, p, at=AT):
    return c.assess(e, p, at=at, uncertainty_ms=0)


def test_inventory_only(packet):
    _, e, pins = packet
    report = _assess(e, pins)
    assert report["status"] == "PASS", report["checks"]
    assert report["effect_authorized"] is False
    assert report["checks"]["live_execution"] == "NOT_APPLICABLE"


@pytest.mark.parametrize("name", ["cert7a", "gov1", "state", "head", "registry", "admission", "gate3", "candidate", "reference"])
def test_missing_artifacts_cannot_pass(packet, name):
    _, e, pins = packet
    report = _assess({k: v for k, v in e.items() if k != name}, pins)
    assert report["status"] == "BLOCKED"
    assert "MISSING" in report["checks"].values()


@pytest.mark.parametrize(("key", "check"), [("fingerprint_digest", "fingerprint"), ("source_commit_sha", "release")])
def test_drift_against_independent_pins(packet, key, check):
    _, e, pins = packet
    assert _assess(e, {**pins, key: "different"})["checks"][check] == "BLOCKED"


def _repin(e, pins):
    return {**pins, "locators": {k: _loc(v) for k, v in e.items() if k != "admission"}, "admission": e["admission"]}


def test_inconsistent_signed_d4(packet):
    w, e, pins = packet
    bad = {**e, **_d4(w, e["gov1"], omit_key=True)}
    assert _assess(bad, _repin(bad, pins))["checks"]["d4"] == "BLOCKED"


def test_untrusted_admission_and_stale_epoch(packet):
    w, e, pins = packet
    changed = dict(e, admission=dict(e["admission"], effect_authorized=True))
    assert _assess(changed, _repin(changed, pins))["checks"]["d4"] == "BLOCKED"
    loc = world.put_registry(w.store, w.anchor_key, e["registry"]["entries"], epoch=5, issued_at_utc="2026-09-01T00:00:00Z")
    old = dict(e, registry=w.store.get_json_artifact(loc))
    assert _assess(old, _repin(old, pins))["checks"]["registry"] == "BLOCKED"


def test_reused_nonce_or_wrong_scope_even_when_signed(packet):
    w, e, pins = packet
    bad = copy.deepcopy(e)
    bad["reference"]["single_use_nonce"] = bad["candidate"]["single_use_nonce"]
    bad["reference"] = world.sign_as(w, bad["reference"], "readiness_authorizer")
    assert _assess(bad, _repin(bad, pins))["checks"]["authorizations"] == "BLOCKED"
    bad = copy.deepcopy(e)
    for side in ("candidate", "reference"):
        bad[side]["subject"]["resource_scope_ref"] = "scope:other"
        bad[side] = world.sign_as(w, bad[side], "readiness_authorizer")
    assert _assess(bad, _repin(bad, pins))["checks"]["authorizations"] == "BLOCKED"


def test_other_driver_contract_even_with_matching_fingerprint_pin(packet):
    w, e, pins = packet
    gate = copy.deepcopy(e["gate3"])
    changed = ArtifactLocator.for_canonical_bytes(gate["candidate_driver_contract_locator"]["artifact_type"], b"{}")
    gate["candidate_driver_contract_locator"] = changed.to_dict()
    gate["candidate_driver_contract_digest"] = changed.content_digest
    gate["certification_fingerprint"]["candidate_driver_contract_digest"] = changed.content_digest
    bad = dict(e, gate3=world.sign_as(w, gate, "gate3_selector"))
    fp = Gate3SelectionReceipt.from_dict(bad["gate3"], require_signed=True).certification_fingerprint
    p = dict(_repin(bad, pins), fingerprint_digest=fp.digest())
    assert _assess(bad, p)["checks"]["fingerprint"] == "BLOCKED"


@pytest.mark.parametrize(("key", "check"), [("gate3", "gate3"), ("candidate", "authorizations"), ("registry", "registry"), ("cert7a", "release"), ("gov1", "release")])
def test_invalid_signatures_rejected_even_after_repinning(packet, key, check):
    _, e, pins = packet
    bad = copy.deepcopy(e)
    bad[key]["integrity"]["signature_base64"] = base64.b64encode(bytes(64)).decode()
    assert _assess(bad, _repin(bad, pins))["checks"][check] == "BLOCKED"


def test_dispatch_margin_and_expiry(packet):
    _, e, pins = packet
    end = c._us(e["gate3"]["valid_until_utc"])
    from datetime import datetime, timezone
    instant = datetime.fromtimestamp(end / 1_000_000 - 60, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _assess(e, pins, instant)["checks"]["gate3"] == "PASS"
    assert c.assess(e, pins, at=instant, uncertainty_ms=1)["checks"]["gate3"] == "EXPIRED"
    assert _assess(e, pins, "2026-11-11T06:00:00Z")["checks"]["d4"] == "EXPIRED"
    with pytest.raises(ValueError):
        c.assess(e, pins, at=AT, uncertainty_ms=1001)


def test_cli_non_authorizing_redacted_output(packet, tmp_path, capsys):
    _, e, pins = packet
    path, manifest = tmp_path / "packet.json", tmp_path / "pins.json"
    args = ["--evidence", str(path), "--pins", str(manifest), "--at", AT, "--uncertainty-ms", "0"]
    manifest.write_text(json.dumps(pins))
    path.write_text(json.dumps(e))
    assert c.main(args) == 0
    output = capsys.readouterr().out
    assert not json.loads(output)["effect_authorized"]
    assert e["reference"]["single_use_nonce"] not in output
    path.write_text("{}")
    assert c.main(args) == 1
    path.write_text('{"private_key":"invalid-private-value"}')
    assert c.main(args) == 2
    assert "invalid-private-value" not in str(capsys.readouterr())


def test_historical_release_requires_independently_pinned_registry(packet):
    w, e, pins = packet
    hist = world.put_registry(w.store, w.anchor_key, e["registry"]["entries"], epoch=5,
                              issued_at_utc="2026-08-31T00:00:00Z")
    cert = world.sign_as(w, e["cert7a"], "independent_7a_verifier", under=hist)
    gov = world.sign_as(w, _gov1(cert), "gov1_convergence_verifier", under=hist)
    old = dict(e, cert7a=cert, gov1=gov, **_d4(w, gov))
    assert _assess(old, _repin(old, pins))["checks"]["release"] == "MISSING"
    old.update(cert7a_registry=w.store.get_json_artifact(hist), gov1_registry=w.store.get_json_artifact(hist))
    assert _assess(old, _repin(old, pins))["status"] == "PASS"


def test_inconsistent_material_even_with_copied_pin(packet):
    _, e, pins = packet
    bad = copy.deepcopy(e)
    bad["admission"]["material"]["payload"]["build_run_id"] = "other"
    assert _assess(bad, _repin(bad, pins))["checks"]["d4"] == "BLOCKED"


def test_malformed_present_document_is_blocked_not_missing(packet):
    _, e, pins = packet
    e["admission"]["material"].pop("schema")
    assert _assess(e, _repin(e, pins))["checks"]["d4"] == "BLOCKED"


def test_nonpassing_gov1_is_refused_even_with_matching_pin(packet):
    w, e, pins = packet
    gov = world.sign_as(w, dict(e["gov1"], convergence_status="FAIL"), "gov1_convergence_verifier")
    bad = dict(e, gov1=gov)
    assert _assess(bad, _repin(bad, pins))["checks"]["release"] == "BLOCKED"


def test_inconsistent_historical_grants_block_release(packet):
    w, e, pins = packet
    entries = copy.deepcopy(e["registry"]["entries"])
    entries[0]["allowed_actions"].append({"schema": "other", "action": "extra"})
    hist = world.put_registry(w.store, w.anchor_key, entries, epoch=5, issued_at_utc="2026-08-31T00:00:00Z")
    cert = world.sign_as(w, e["cert7a"], "independent_7a_verifier", under=hist)
    gov = world.sign_as(w, _gov1(cert), "gov1_convergence_verifier", under=hist)
    old = dict(e, cert7a=cert, gov1=gov, cert7a_registry=w.store.get_json_artifact(hist),
               gov1_registry=w.store.get_json_artifact(hist))
    assert _assess(old, _repin(old, pins))["checks"]["release"] == "BLOCKED"


def test_verifier_unavailable_fails_closed(packet, monkeypatch):
    _, e, pins = packet

    def unavailable(*args):
        raise RuntimeError("internal diagnostic")

    monkeypatch.setattr(c, "check_registry_chain", unavailable)
    report = _assess(e, pins)
    assert report["checks"]["release"] == report["status"] == "BLOCKED"
    assert "internal diagnostic" not in json.dumps(report)


def test_gov1_cannot_revert_to_older_epoch_than_7a(packet):
    w, e, pins = packet
    hist = world.put_registry(w.store, w.anchor_key, e["registry"]["entries"], epoch=5,
                              issued_at_utc="2026-08-31T00:00:00Z")
    gov = world.sign_as(w, _gov1(e["cert7a"]), "gov1_convergence_verifier", under=hist)
    old = dict(e, gov1=gov, gov1_registry=w.store.get_json_artifact(hist))
    assert _assess(old, _repin(old, pins))["checks"]["release"] == "BLOCKED"


def test_malformed_registry_entry_is_not_a_pass(packet):
    w, e, pins = packet
    reg = world.put_registry(w.store, w.anchor_key, [{"key_id": "k1"}], epoch=6,
                             issued_at_utc="2026-09-01T00:00:00Z")
    bad = dict(e, registry=w.store.get_json_artifact(reg))
    assert _assess(bad, _repin(bad, pins))["checks"]["registry"] == "BLOCKED"
