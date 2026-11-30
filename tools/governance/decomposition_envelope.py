"""Step-4 signable `decomposition_manifest/v1` envelope builder and D4 admission."""
from __future__ import annotations

from collections.abc import Mapping
import copy
from pathlib import Path
from typing import Any

from tools.governance import decomposition as dec, p1
from tools.governance.decomposition_d4_builders import (
    D4_ANCHOR_ACTIONS,
    _validate_signer_key_id,
    reject_private_key_fields,
    validate_config_against_pins,
    validate_strict_id,
    validate_utc_second_timestamp,
)
from tools.governance.decomposition_governance import REPO_ROOT
from tools.governance.decomposition_local_runtime import B2InstallationPins, verify_d4_key_state_chain
from tools.governance.decomposition_manifest_chain import (
    MAX_MANIFEST_CHAIN_STEPS,
    STEP2_PINNED_DIGEST,
    as_nofollow_store,
    check_ratified_parity,
    verify_current_registry_authority,
    verify_historical_prerequisites_and_step2,
    verify_manifest_chain_d4,
    verify_manifest_structure_and_candidate,
    walk_build_supersedes_chain,
)
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    COMMON,
    INTEGRITY,
    INVENTORY,
    MANIFEST,
    ProtectedRuntime,
    REGISTRY,
    TIMES,
    ClockInterval,
    Floor,
    exact_fields,
    fresh,
    historical,
    integer,
    public_key,
    require,
    validity,
)
from tools.governance.decomposition_scope import SourceSnapshot
from tools.governance.gov1_d4_helpers import _verify_d4_registry_membership
from tools.governance.jcs import canonicalize
from tools.governance.locator import Store, timestamp, validate_locator


def _prepare_manifest_candidate_payload(
    source: SourceSnapshot, params: Mapping[str, Any], generated_at: str
) -> dict[str, Any]:
    require(isinstance(source, SourceSnapshot), "source must be a SourceSnapshot")
    require(isinstance(params, Mapping), "params must be a JSON object")
    reject_private_key_fields(params, label="params")
    exact_fields(dict(params), {"artifact_kind", "draft_contract", "inventory", "entries"}, "params")
    require(
        params["artifact_kind"] == "decomposition_inputs_draft" and params["draft_contract"] == dec.CONTRACT,
        "params must use step4-local-draft-v2 decomposition_inputs_draft",
    )
    gen_ts = validate_utc_second_timestamp(generated_at, label="generated_at")
    cand = dec.build_candidate(source, params["inventory"], params["entries"], gen_ts, dec.CONTRACT)
    require(cand["validation_status"] == "STRUCTURALLY_VALID", "manifest has pending decisions or blocking defects")
    return copy.deepcopy(cand["payload"])


def build_decomposition_manifest_envelope(
    source: SourceSnapshot,
    params: Mapping[str, Any],
    *,
    generated_at: str,
    signer_key_id: str,
    registry_locator: Mapping[str, Any],
    store: Store | None = None,
    supersedes_manifest_locator: Mapping[str, Any] | None = None,
    correction_reason: str | None = None,
    allow_synthetic_dispositions: bool = False,
    governance_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Build an unsigned signable `smart_ads/decomposition_manifest/v1` envelope."""
    payload = _prepare_manifest_candidate_payload(source, params, generated_at)
    key_id = _validate_signer_key_id(signer_key_id)
    require(isinstance(registry_locator, Mapping), "registry_locator must be a locator object")
    reg_loc = copy.deepcopy(dict(registry_locator))
    validate_locator(reg_loc, expected_type=REGISTRY)
    nf_store = as_nofollow_store(store) if store is not None else None
    if nf_store is not None:
        nf_store.get(reg_loc, REGISTRY)
    if supersedes_manifest_locator is None:
        require(correction_reason is None, "genesis manifest forbids correction_reason")
        sup_loc, sup_dig, reason = None, None, None
    else:
        require(nf_store is not None and isinstance(supersedes_manifest_locator, Mapping), "correction requires store and locator")
        sup_loc = copy.deepcopy(dict(supersedes_manifest_locator))
        validate_locator(sup_loc, expected_type=MANIFEST)
        reason = validate_strict_id(correction_reason, field_name="correction_reason")
        sup_dig = sup_loc["content_digest"]
        walk_build_supersedes_chain(
            nf_store, sup_loc, payload["generated_at"], payload["source_inventory"]["inventory_scope"],
            allow_synthetic=allow_synthetic_dispositions, governance_root=governance_root,
        )
    if not allow_synthetic_dispositions:
        check_ratified_parity(
            payload["source_inventory"], payload["entries"], is_genesis=(sup_loc is None), governance_root=governance_root
        )
    payload.update(supersedes_manifest_locator=sup_loc, supersedes_digest=sup_dig, correction_reason=reason)
    env: dict[str, Any] = {"$schema": MANIFEST, **payload, "integrity": {"key_id": key_id, "key_registry_snapshot_locator": reg_loc}}
    env["manifest_digest"] = dec.manifest_digest(env)
    return env


def _verify_anchored_obj(obj: Mapping[str, Any], cfg: Mapping[str, Any], profile: Mapping[str, Any]) -> None:
    exact_fields(obj.get("integrity"), INTEGRITY, "P1 integrity")
    require(obj["trust_anchor_id"] == cfg["trust_anchor_id"] and obj["cell_id"] == cfg["cell_id"], "cell or anchor changed")
    validity(dict(cfg["validity"]), obj["issued_at_utc"])
    require(timestamp(obj["issued_at_utc"]) < timestamp(obj["valid_until_utc"]), "invalid proof validity")
    integer(obj["maximum_age_seconds"], 1)
    p1.verify_envelope(dict(obj), profile["domain_prefix"], public_key(dict(cfg)))


def _verify_inventory_chain(
    nf_store: Store,
    inventory_locator: Mapping[str, Any],
    cfg: Mapping[str, Any],
    profiles: Mapping[str, dict[str, Any]],
    clock: ClockInterval,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    require(isinstance(inventory_locator, Mapping), "inventory_locator must be a locator object")
    inv_loc = copy.deepcopy(dict(inventory_locator))
    validate_locator(inv_loc, expected_type=INVENTORY)
    value = nf_store.get(inv_loc, INVENTORY)
    exact_fields(value, COMMON | TIMES | {"epoch", "predecessor_inventory_locator", "profiles"}, "contract inventory")
    _verify_anchored_obj(value, cfg, cfg["inventory_bootstrap_profile"])
    integer(value["epoch"], 1)
    require(canonicalize(value["profiles"]) == canonicalize(list(profiles.values())), "inventory profiles mismatch")
    row = next(p for p in value["profiles"] if p["schema"] == CHECKPOINT)
    require(canonicalize(row) == canonicalize(cfg["anti_rollback_checkpoint_profile"]), "checkpoint row differs")
    fresh(value, clock)
    current, seen, history = value, set(), [value]
    for _ in range(MAX_MANIFEST_CHAIN_STEPS):
        previous = current["predecessor_inventory_locator"]
        if current["epoch"] == 1:
            require(previous is None, "inventory genesis predecessor must be null")
            return value, history
        require(isinstance(previous, Mapping), "inventory predecessor missing")
        prev_loc = copy.deepcopy(dict(previous))
        tok = canonicalize(prev_loc)
        require(tok not in seen, "inventory cycle")
        seen.add(tok)
        older = nf_store.get(prev_loc, INVENTORY)
        exact_fields(older, set(value), "historical inventory")
        _verify_anchored_obj(older, cfg, cfg["inventory_bootstrap_profile"])
        integer(older["epoch"], 1)
        require(older["epoch"] + 1 == current["epoch"], "inventory epoch skipped")
        require(timestamp(older["issued_at_utc"]) <= timestamp(current["issued_at_utc"]), "inventory time reversed")
        require(canonicalize(older["profiles"]) == canonicalize(value["profiles"]), "unsupported historical profile table")
        current = older
        history.append(older)
    raise ValueError("admission: inventory chain exceeds 256 links")


def _verify_floor_and_inventory_anchors(
    nf_store: Store,
    *,
    cfg: dict[str, Any],
    profiles: dict[str, dict[str, Any]],
    d4: dict[str, Any],
    floor: Floor,
    inv_history: list[dict[str, Any]],
    clock: ClockInterval,
) -> list[dict[str, Any]]:
    ckpt, tip_head, tip_reg = d4["checkpoint"], d4["tip_head"], d4["tip_reg"]
    require(ckpt["highest_seen_epoch"] <= floor.epoch, "protected floor below signed bootstrap checkpoint")
    if ckpt["highest_seen_epoch"] == floor.epoch:
        require(ckpt["head_digest"] == floor.head_digest, "checkpoint/floor fork")
    require(tip_head["epoch"] >= floor.epoch, "head rollback")
    if floor.epoch > 0:
        require(d4["head_chain_locators"][floor.epoch - 1]["content_digest"] == floor.head_digest, "protected head fork")
    inv_anchors: list[dict[str, Any]] = []
    for hist_inv in inv_history:
        anchor, hist_reg = historical(
            nf_store, hist_inv, cfg, profiles, "contract_inventory_issue", "trust_anchor", hist_inv["issued_at_utc"]
        )
        _verify_d4_registry_membership(hist_reg, d4["chain_registries_by_epoch"], label="inventory")
        verify_current_registry_authority(anchor, tip_reg, clock, D4_ANCHOR_ACTIONS)
        inv_anchors.append(anchor)
    return inv_anchors


def verify_decomposition_manifest_chain_and_d4(
    *,
    runtime: ProtectedRuntime,
    pins: B2InstallationPins,
    store: Store,
    source: SourceSnapshot,
    adr_bytes: bytes,
    inventory_locator: Mapping[str, Any],
    manifest_locator: Mapping[str, Any],
    allow_synthetic_dispositions: bool = False,
    governance_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Read-only D4 + predecessor verification shared by Stage 4 and Stage 5."""
    require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
    require(isinstance(source, SourceSnapshot), "source must be a SourceSnapshot")
    nf_store = as_nofollow_store(store)
    prereq, step2_loc = verify_historical_prerequisites_and_step2(governance_root, pins, adr_bytes)
    clock = runtime.authenticated_clock()
    clock.bounds()
    cfg, profiles = validate_config_against_pins(runtime.configuration_bytes(), pins, adr_bytes)
    require(runtime.installation_authority() == pins.installation_authority, "installation authority mismatch")
    validity(cfg["validity"], clock.lower_utc)
    validity(cfg["validity"], clock.upper_utc)
    inv, inv_history = _verify_inventory_chain(nf_store, inventory_locator, cfg, profiles, clock)
    ckpt_loc, floor = runtime.read_checkpoint(cfg["checkpoint_register"])
    require(type(floor) is Floor, "protected floor unavailable")
    floor.validate()
    head_loc = runtime.read_head(cfg["head_register"])
    d4 = verify_d4_key_state_chain(
        nf_store, cfg=cfg, profiles=profiles, pins=pins, checkpoint_locator=ckpt_loc, head_locator=head_loc, clock=clock
    )
    inv_anchors = _verify_floor_and_inventory_anchors(
        nf_store, cfg=cfg, profiles=profiles, d4=d4, floor=floor, inv_history=inv_history, clock=clock
    )
    manifests, man_locs, owners = verify_manifest_chain_d4(
        nf_store, manifest_locator, source=source, cfg=cfg, profiles=profiles, pins=pins, tip_reg=d4["tip_reg"],
        chain_registries_by_epoch=d4["chain_registries_by_epoch"], clock=clock,
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
    )
    return {
        "config": cfg, "profiles": profiles, "clock": clock, "inventory": inv, "inventory_history": inv_history,
        "inventory_anchors": inv_anchors, "checkpoint": d4["checkpoint"], "floor": floor, "head_locator": head_loc,
        "head": d4["tip_head"], "state": d4["tip_state"], "reg": d4["tip_reg"],
        "chain_registries_by_epoch": d4["chain_registries_by_epoch"],
        "manifest": manifests[0], "manifest_chain": manifests, "manifest_locators": man_locs,
        "expected_owner": owners[0], "manifest_owners": owners, "prerequisites": prereq, "step2_locator": step2_loc,
        "dispositions_mode": "synthetic_non_authoritative" if allow_synthetic_dispositions else "ratified",
    }


def _recheck_post_cas_observation(
    runtime: ProtectedRuntime, verified: dict[str, Any], clock: ClockInterval
) -> None:
    cfg, head_loc, head = verified["config"], verified["head_locator"], verified["head"]
    final_head, final_clock = runtime.observe_head_and_clock(cfg["head_register"])
    require(final_clock.bounds()[0] >= clock.bounds()[0], "authenticated clock moved backwards")
    validity(cfg["validity"], final_clock.lower_utc)
    validity(cfg["validity"], final_clock.upper_utc)
    for proof in (verified["inventory"], verified["checkpoint"], head, verified["state"]):
        fresh(proof, final_clock)
    for anchor in verified["inventory_anchors"]:
        verify_current_registry_authority(anchor, verified["reg"], final_clock, D4_ANCHOR_ACTIONS)
    for owner in verified["manifest_owners"]:
        verify_current_registry_authority(owner, verified["reg"], final_clock, [(MANIFEST, "decomposition_manifest_issue")])
    require(canonicalize(final_head) == canonicalize(head_loc), "head advanced after validation; retry full verification")


def verify_decomposition_manifest_admission(
    *,
    runtime: ProtectedRuntime,
    pins: B2InstallationPins,
    store: Store,
    source: SourceSnapshot,
    adr_bytes: bytes,
    inventory_locator: Mapping[str, Any],
    manifest_locator: Mapping[str, Any],
    allow_synthetic_dispositions: bool = False,
    governance_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Verify full Stage-4 D4 admission, advance floor CAS, and re-check under `observe_head_and_clock`."""
    v = verify_decomposition_manifest_chain_and_d4(
        runtime=runtime, pins=pins, store=store, source=source, adr_bytes=adr_bytes,
        inventory_locator=inventory_locator, manifest_locator=manifest_locator,
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
    )
    cfg, clock, floor, head_loc, head = v["config"], v["clock"], v["floor"], v["head_locator"], v["head"]
    new_floor = Floor(head["epoch"], head_loc["content_digest"], floor.version)
    require(
        runtime.compare_and_swap(cfg["checkpoint_register"], floor, new_floor, cfg["head_register"], head_loc) is True,
        "protected CAS conflict",
    )
    validate_config_against_pins(runtime.configuration_bytes(), pins, adr_bytes)
    verify_manifest_structure_and_candidate(as_nofollow_store(store).get(dict(manifest_locator), MANIFEST), source)
    _recheck_post_cas_observation(runtime, v, clock)
    return {
        "verification_status": "VERIFIED",
        "contract": "step4-admission-runtime-b2-v1",
        "authority_mode": getattr(runtime, "AUTHORITY_MODE", "unknown"),
        "clock_mode": getattr(runtime, "clock_mode", "unknown"),
        "dispositions_mode": v["dispositions_mode"],
        "effect_authorized": False,
        "manifest_digest": v["manifest"]["manifest_digest"],
        "manifest_locator": copy.deepcopy(dict(manifest_locator)),
        "manifest_chain_length": len(v["manifest_chain"]),
        "update_kind": "genesis" if v["manifest"]["supersedes_manifest_locator"] is None else "correction",
        "inventory_locator": copy.deepcopy(dict(inventory_locator)),
        "head_locator": head_loc,
        "authority_epoch": head["epoch"],
        "historical_prerequisites": v["prerequisites"]["predecessor_signatures_and_links"],
        "step2_locator": v["step2_locator"],
        "floor_before": {"epoch": floor.epoch, "head_digest": floor.head_digest},
        "floor_after": {"epoch": new_floor.epoch, "head_digest": new_floor.head_digest},
    }
