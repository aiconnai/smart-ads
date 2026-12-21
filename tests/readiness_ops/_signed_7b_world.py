"""Real-Ed25519 7B evidence shared by the readiness_ops tests (NON-PRODUCTION fixture).

Everything is derived from the signed S15 world of ``tests/unit/test_stabilization_verification.py``: one
anchor-signed key registry, the two four-record effect-proof chains, the 7B record and its live head. The
upstream fixtures sign the Gate-3 documents, admissions and tolerance profiles with one catch-all key; here each
of them has the dedicated role key ADR-0001 section 12.7 names, and the Gate-2 key belongs to the approver.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import copy
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.predecessor_validators import PREDECESSOR_P1_DOMAIN_PREFIXES
from smart_ads.contracts import ArtifactLocator
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, P1Integrity
from tests.unit import test_stabilization_verification as stv
from tests.unit import _s16_readiness_fixtures as s16
from tests.unit._s16_readiness_fixtures import _strip, s16_nested_pins
from tools.governance import artifacts as gov_artifacts
from tools.governance import p1 as gov_p1
from tools.readiness_ops.cert7b_external_verify import (
    CERT_7B_ROLES,
    KEY_REGISTRY_DOMAIN_PREFIX,
    KEY_REGISTRY_SCHEMA,
    SHARED_7B_ROLES,
    ExpectedReferenceDigests,
    Full7BSubject,
    Trusted7BAnchors,
)
from tools.readiness_ops.live_certification_service import External7BPolicy

# The fixture world signs every collection result with its "upstream" role key.
RESULT_ROLES = {"candidate": "upstream", "reference": "upstream"}
TRANSITION_ROLE, HEAD_ROLE = "certification_transition_authority", "certification_head_service"
# Dedicated registry role -> the one schema it may sign.
DEDICATED_ROLES = {
    "gate3_selector": "smart_ads/gate3_selection_receipt/v1", "gate3_verifier": "smart_ads/gate3_evidence_packet/v1",
    "gate3_policy_owner": "smart_ads/gate3_freshness_profile/v1", "gate3_tolerance_authority": "smart_ads/tolerance_profile/v1",
    "admission_runtime": "smart_ads/admitted_collection/v1",
}
# The run context and the Gate-2 documents it derives from, in signing order -> the fixture key that signs each.
LINEAGE = ("gate2_authority_policy", "protected_merge_evidence", "gate2_approval_receipt", "migration_run_context")
LINEAGE_SIGNERS = dict(zip(LINEAGE, ("trust_anchor", "trust_anchor", "delivery_decision_owner", "trust_anchor"), strict=True))


@pytest.fixture(scope="module")
def role_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """One real Ed25519 key per registry role, dedicated Gate-3 / admission roles included."""
    return generate_role_keys(tmp_path_factory.mktemp("signed_7b_keys"))


def generate_role_keys(directory: Path) -> dict[str, Any]:
    """Use fresh keys per isolated dispatch so no two test cases share an authorization."""
    out = {}
    for name in (*s16.S16_ALL_SIGNER_NAMES, *DEDICATED_ROLES):
        pem = directory / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
        raw32 = gov_p1.raw_public_key_from_pem(pem)
        out[name] = stv.rbt._Key(pem, raw32, gov_p1.key_id_for(raw32))
    return out


def registry_entries(keys: Mapping[str, Any], *, action_overrides: Mapping[str, Any] | None = None, **overrides: Any) -> list[dict[str, Any]]:
    actions = {**{role: ((schema, "sign"),) for role, schema in DEDICATED_ROLES.items()}, **(action_overrides or {})}
    entries = s16.build_s16_registry_entries(keys, action_overrides=actions, **overrides)
    for entry in entries:
        if entry["key_id"] == keys["delivery_decision_owner"].key_id:
            entry["principal"] = "principal:ronaldo"
    return entries


def put_registry(store: Any, anchor: Any, entries: list[dict[str, Any]], *, epoch: int, issued_at_utc: str, **changes: Any) -> ArtifactLocator:
    """Store one registry snapshot signed by ``anchor``; ``changes`` replace top-level members."""
    unsigned = {"$schema": KEY_REGISTRY_SCHEMA, "trust_anchor_id": "anchor:s16-unit", "epoch": epoch, "issued_at_utc": issued_at_utc,
                "entries": copy.deepcopy(entries), "integrity": {"key_id": anchor.key_id, "key_registry_snapshot_locator": None}, **changes}
    return store.put_json_artifact(KEY_REGISTRY_SCHEMA, gov_p1.sign_envelope(unsigned, KEY_REGISTRY_DOMAIN_PREFIX, anchor.pem))


def genesis_entries(entries: list[dict[str, Any]], keys: Mapping[str, Any], *without: str) -> list[dict[str, Any]]:
    """The two keys of the first epochs (trust anchor, Gate-2 approver), minus the actions named in ``without``."""
    first = {keys[name].key_id for name in ("trust_anchor", "delivery_decision_owner")}
    return [{**e, "allowed_actions": [a for a in e["allowed_actions"] if a["action"] not in without]} for e in entries if e["key_id"] in first]


def seed_signed_base(keys: Mapping[str, Any], root: Path, *, historical: bool = False, ceremony: bool = False, **registry_overrides: Any) -> SimpleNamespace:
    """Sign a registry (``registry_overrides`` edit its entries) and seed the whole S15 world under it.

    ``historical`` reproduces the real governance history: Gate-2 evidence signed under epoch 1, the run context
    under epoch 2 and everything else under the trusted epoch 3, which adds keys and grants but changes none.
    """
    anchor, store = keys["trust_anchor"], FilesystemCellObjectStore(root / "store")
    entries, by_schema = registry_entries(keys, **registry_overrides), {}
    if ceremony:
        assert not historical
        for entry in entries:
            actions = entry["allowed_actions"]
            entry["allowed_actions"] = list({(a["schema"], a["action"]): a for a in actions}.values())
    if historical:
        epoch1 = put_registry(store, anchor, genesis_entries(entries, keys, "run_context_initialize"), epoch=1, issued_at_utc="2026-09-01T00:00:00Z")
        epoch2 = put_registry(store, anchor, genesis_entries(entries, keys), epoch=2, issued_at_utc="2026-09-01T18:00:00Z")
        by_schema = {**{f"smart_ads/{name}/v1": epoch1 for name in LINEAGE[:3]}, f"smart_ads/{LINEAGE[3]}/v1": epoch2}
    reg_loc = put_registry(store, anchor, entries, epoch=3 if historical else (6 if ceremony else 1), issued_at_utc="2026-10-01T00:00:00Z" if historical else "2026-09-01T00:00:00Z")
    with pytest.MonkeyPatch.context() as mp:
        for role, schema in DEDICATED_ROLES.items():
            mp.setitem(s16._SCHEMA_SIGNER_ROLE, schema, role)
        ci_digest: list[str] = []
        orig_pol, orig_merge = gov_artifacts.build_gate2_authority_policy, gov_artifacts.build_protected_merge_evidence

        def _cap_pol(*args: Any, **kwargs: Any) -> dict[str, Any]:
            doc = orig_pol(*args, **kwargs)
            ci_digest[:] = [doc["ci_review_policy_digest"]]
            return doc

        def _fix_merge(*args: Any, **kwargs: Any) -> dict[str, Any]:
            if ci_digest and isinstance(kwargs.get("branch_protection_policy"), Mapping):
                kwargs["branch_protection_policy"] = {**kwargs["branch_protection_policy"], "digest": ci_digest[-1]}
            return orig_merge(*args, **kwargs)

        mp.setattr(gov_artifacts, "build_gate2_authority_policy", _cap_pol)
        mp.setattr(gov_artifacts, "build_protected_merge_evidence", _fix_merge)
        if ceremony:
            from functools import partial
            mp.setattr(s16.up, "seed_7b_record", partial(s16.up.seed_7b_record, bind_wheel=True))
            mp.setattr(s16.up, "seed_gate3", partial(s16.up.seed_gate3, use_runtime_digests=True))
        seeded = s16.seed_s15_cutover_world(root / "seed", store, keys, reg_loc, reg_by_schema=by_schema)
    return SimpleNamespace(base_blobs={ref: store.get_bytes(ref) for ref in store.iter_object_refs()}, keys=keys, anchor_key=anchor,
                           verifier=stv._S16UnitVerifier(keys, anchor), reg_loc=reg_loc, head_loc=seeded["head"], run_loc=seeded["run"], cut_core={})


@pytest.fixture(scope="module")
def signed_base(role_keys: dict[str, Any], tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    return seed_signed_base(role_keys, tmp_path_factory.mktemp("signed_7b_base"))


def loc_of(doc: Mapping[str, Any], key: str) -> ArtifactLocator:
    return ArtifactLocator.from_dict(doc[key])


def build_signed_7b_world(base: SimpleNamespace) -> SimpleNamespace:
    """Clone the S15 world and expose the 7B subject, anchors, expected fingerprint and reference manifest."""
    w = stv._clone_world(base)
    w.transition = trn = w.store.get_json_artifact(loc_of(w.store.get_json_artifact(w.head_loc), "transition_locator"))
    w.record = record = w.store.get_json_artifact(loc_of(trn, "certification_7b_locator"))
    w.subject = Full7BSubject(
        loc_of(trn, "certification_7b_locator"), loc_of(trn, "candidate_effect_proof_locator"),
        loc_of(trn, "reference_effect_proof_locator"), w.run_loc, loc_of(trn, "gate3_selection_locator"),
    )
    w.anchors = Trusted7BAnchors(
        w.reg_loc, {r: w.keys[r].key_id for r in SHARED_7B_ROLES}, {r: w.keys[r].key_id for r in CERT_7B_ROLES},
        s16_nested_pins(w.keys)["cert_7b_algorithm_digests"], dict(RESULT_ROLES),
    )
    w.fingerprint = dict(w.store.get_json_artifact(w.subject.gate3_selection_locator)["certification_fingerprint"])
    ce, re_ = record["candidate_execution"], record["reference_execution"]
    w.digests = ExpectedReferenceDigests(ce["wheel_digest"], re_["reference_workload_binary_digest"],
                                         re_["reference_code_digest"], re_["reference_run_digest"])
    return w


def sign_as(w: SimpleNamespace, doc: Mapping[str, Any], role: str, *, under: ArtifactLocator | None = None) -> dict[str, Any]:
    """Signed copy of ``doc`` under the world registry (or ``under``) with ``role``'s key (nothing is stored)."""
    key, schema = w.keys[role], str(doc["$schema"])
    body = {**copy.deepcopy(_strip(doc)), "integrity": P1Integrity(key.key_id, under or w.reg_loc).to_dict()}
    return gov_p1.sign_envelope(body, {**PREDECESSOR_P1_DOMAIN_PREFIXES, **ADR_P1_DOMAIN_PREFIXES}[schema], key.pem)


def lineage_locators(w: SimpleNamespace) -> dict[str, ArtifactLocator]:
    run = w.store.get_json_artifact(w.run_loc)
    receipt_loc = loc_of(run, "gate2_receipt_locator")
    receipt = w.store.get_json_artifact(receipt_loc)
    return dict(zip(LINEAGE, (loc_of(receipt, "gate2_authority_policy_locator"), loc_of(receipt, "protected_merge_evidence_locator"),
                              receipt_loc, w.run_loc), strict=True))


def relink_run(w: SimpleNamespace, name: str, *, edit: Callable[[dict[str, Any]], Any] | None = None, role: str | None = None,
               post: Callable[[dict[str, Any]], Any] | None = None, under: ArtifactLocator | None = None,
               all_under: ArtifactLocator | None = None) -> ArtifactLocator:
    """New run context whose lineage differs only in document ``name``; every document is signed again under its own registry.

    ``edit`` changes the unsigned body, ``role`` the signing key, ``post`` the signed envelope, ``under`` its registry.
    """
    locs = lineage_locators(w)
    for step in LINEAGE:
        doc = w.store.get_json_artifact(locs[step])
        if step == "protected_merge_evidence":
            policy_doc = w.store.get_json_artifact(locs[LINEAGE[0]])
            doc["branch_protection_policy"] = {
                "locator": locs[LINEAGE[0]].to_dict(),
                "digest": policy_doc["ci_review_policy_digest"],
            }
        elif step == "gate2_approval_receipt":
            doc.update(gate2_authority_policy_locator=locs[LINEAGE[0]].to_dict(), protected_merge_evidence_locator=locs[LINEAGE[1]].to_dict())
        elif step == "migration_run_context":
            doc["gate2_receipt_locator"] = locs[LINEAGE[2]].to_dict()
        registry = all_under or loc_of(doc["integrity"], "key_registry_snapshot_locator")
        if step != name:
            signed = sign_as(w, doc, LINEAGE_SIGNERS[step], under=registry)
        else:
            if edit is not None:
                edit(doc)
            signed = sign_as(w, doc, role or LINEAGE_SIGNERS[step], under=under or registry)
            if post is not None:
                post(signed)
        locs[step] = w.store.put_json_artifact(str(doc["$schema"]), signed)
    return locs["migration_run_context"]


def put_as(w: SimpleNamespace, doc: Mapping[str, Any], role: str) -> ArtifactLocator:
    return w.store.put_json_artifact(str(doc["$schema"]), sign_as(w, doc, role))


def signer_for(w: SimpleNamespace, role: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    return lambda env: sign_as(w, env, role)


def anchor_check(w: SimpleNamespace) -> Callable[[Mapping[str, Any]], None]:
    return lambda registry: gov_p1.verify_envelope(copy.deepcopy(dict(registry)), KEY_REGISTRY_DOMAIN_PREFIX, w.anchor_key.raw32)


def policy_for(w: SimpleNamespace, **overrides: Any) -> External7BPolicy:
    kwargs: dict[str, Any] = dict(
        anchors=w.anchors, expected_fingerprint=Gate3CertificationFingerprintContract.from_dict(w.fingerprint),
        expected_reference_digests=w.digests, registry_anchor_check=anchor_check(w),
    )
    return External7BPolicy(**{**kwargs, **overrides})


def drop_blob(w: SimpleNamespace, loc: ArtifactLocator) -> None:
    """Remove one object from the in-memory store (simulates evidence that cannot be resolved)."""
    del w.store._blobs[loc.object_ref]


def side_documents(w: SimpleNamespace, side: str) -> dict[str, ArtifactLocator]:
    """Locators of one side's effect proof and of every record it binds."""
    proof_loc = getattr(w.subject, f"{side}_effect_proof_locator")
    proof = w.store.get_json_artifact(proof_loc)
    out = {name: loc_of(proof, f"{name}_locator") for name in ("authorization", "reservation", "execution", "consumption")}
    return {"effect_proof": proof_loc, "collection_result": loc_of(proof, "action_result_locator"), **out}
