"""Disposable release inventory signed over the actual rehearsal selection and consumed sides."""
import base64
import copy
import hashlib

from smart_ads.analytics.lattice import RegressionFixtureV1
from tests.readiness_ops import _signed_7b_world as world
from tests.unit._s16_readiness_fixtures import S16_ROLE_ACTIONS
from tests.readiness_ops.test_ceremony import _d4, _gov1, _loc
from tests.unit.test_certification_7a_record import build_valid_7a_world
from tools.readiness_ops import ceremony as c


def build_packet(tmp_path, role_keys):
    grants = (*S16_ROLE_ACTIONS["trust_anchor"], *c.D4_ANCHOR_ACTIONS)
    base = world.seed_signed_base(role_keys, tmp_path, ceremony=True, action_overrides={"trust_anchor": grants})
    w = world.build_signed_7b_world(base)
    get = w.store.get_json_artifact
    gate = get(w.subject.gate3_selection_locator)
    cert = build_valid_7a_world().record.to_dict()
    cert["migration_run_context_locator"] = w.run_loc.to_dict()
    cert["wheel_digest"] = w.record["candidate_execution"]["wheel_digest"]
    cert["capability"]["resource_scope_ref"] = gate["authorized_certification_scope"]
    snapshot = w.record["candidate_execution"]["registry_snapshot_locator"]
    cert["capability"]["registry_snapshot_locator"] = snapshot
    cert["fixture_evidence"]["regression_fixture"] = RegressionFixtureV1.canonical(
        snapshot["content_digest"]
    ).to_dict()
    for name in ("driver_contract_locator", "driver_contract_digest"):
        cert["capability"][name] = gate["candidate_" + name]
    for case in cert["fixture_evidence"]["cases"]:
        case["source_contract_ref"] = "opaque-driver-contract:" + gate["candidate_driver_contract_digest"]
    for field in ("parser_code_digest", "adapter_code_digest", "mapping_rules_digest",
                  "schema_bundle_digest", "resource_mapping_contract_digest"):
        cert[field] = w.fingerprint[field]
    cert = world.sign_as(w, cert, "independent_7a_verifier")
    gov = world.sign_as(w, _gov1(cert), "gov1_convergence_verifier")
    e = dict(cert7a=cert, gov1=gov, registry=get(w.reg_loc), gate3=gate, **_d4(w, gov))
    for side in ("candidate", "reference"):
        e[side] = get(world.side_documents(w, side)["authorization"])
    raw = w.anchor_key.raw32
    pins = dict(source_commit_sha=cert["source_commit_sha"], fingerprint_digest=w.transition["certified_fingerprint_digest"],
                admission=copy.deepcopy(e["admission"]),
                locators={k: _loc(v) for k, v in e.items() if k != "admission"},
                trust_anchor_public_key={"public_key_base64": base64.b64encode(raw).decode(),
                                         "public_key_sha256": "sha256:" + hashlib.sha256(raw).hexdigest()})
    return w, e, pins
