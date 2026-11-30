"""Step-4 signable `decomposition_manifest/v1` envelope builder and D4 admission."""
from __future__ import annotations

from collections.abc import Mapping
import copy
from pathlib import Path
from typing import Any

from tools.governance import decomposition as dec
from tools.governance.decomposition_d4_builders import (
    D4_ANCHOR_ACTIONS,
    _validate_signer_key_id,
    reject_private_key_fields,
    validate_config_against_pins,
    validate_strict_id,
    validate_utc_second_timestamp,
)
from tools.governance.decomposition_fs import (
    check_jcs_safe_ints,
    safe_int,
    verify_anchored_envelope,
)
from tools.governance.decomposition_governance import REPO_ROOT
from tools.governance.decomposition_local_runtime import B2InstallationPins, verify_d4_key_state_chain
from tools.governance.decomposition_manifest_chain import (
    MAX_MANIFEST_CHAIN_STEPS,
    as_nofollow_store,
    check_ratified_parity,
    verify_current_registry_authority,
    verify_historical_prerequisites_and_step2,
    verify_manifest_chain_d4,
    walk_build_supersedes_chain,
)
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    COMMON,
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
    check_jcs_safe_ints(params, label="params")
    exact_fields(dict(params), {"artifact_kind", "draft_contract", "inventory", "entries"}, "params")
    require(
        params["artifact_kind"] == "decomposition_inputs_draft" and params["draft_contract"] == dec.CONTRACT,
        "params must use step4-local-draft-v2 decomposition_inputs_draft",
    )
    gen_ts = validate_utc_second_timestamp(generated_at, label="generated_at")
    cand = dec.build_candidate(source, params["inventory"], params["entries"], gen_ts, dec.CONTRACT)
    require(cand["validation_status"] == "STRUCTURALLY_VALID", "manifest has pending decisions or blocking defects")
    return copy.deepcopy(cand["payload"])


def _resolve_manifest_supersedes_for_build(
    nf_store: Store | None,
    supersedes_manifest_locator: Mapping[str, Any] | None,
    correction_reason: str | None,
    generated_at: str,
    inv_scope: Mapping[str, Any],
    *,
    allow_synthetic: bool,
    governance_root: Path,
    ratified_dispositions_override: Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    if supersedes_manifest_locator is None:
        require(correction_reason is None, "genesis manifest forbids correction_reason")
        return None, None, None
    require(nf_store is not None and isinstance(supersedes_manifest_locator, Mapping), "correction requires store and locator")
    sup_loc = copy.deepcopy(dict(supersedes_manifest_locator))
    validate_locator(sup_loc, expected_type=MANIFEST)
    reason = validate_strict_id(correction_reason, field_name="correction_reason")
    sup_dig = sup_loc["content_digest"]
    walk_build_supersedes_chain(
        nf_store, sup_loc, generated_at, inv_scope,
        allow_synthetic=allow_synthetic, governance_root=governance_root,
        ratified_dispositions_override=ratified_dispositions_override,
    )
    return sup_loc, sup_dig, reason


def build_decomposition_manifest_envelope(
    source: SourceSnapshot, params: Mapping[str, Any], *, generated_at: str, signer_key_id: str,
    registry_locator: Mapping[str, Any], store: Store | None = None,
    supersedes_manifest_locator: Mapping[str, Any] | None = None, correction_reason: str | None = None,
    allow_synthetic_dispositions: bool = False, governance_root: Path = REPO_ROOT,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an unsigned signable `smart_ads/decomposition_manifest/v1` envelope."""
    require(type(allow_synthetic_dispositions) is bool, "allow_synthetic_dispositions must be bool")
    payload = _prepare_manifest_candidate_payload(source, params, generated_at)
    key_id = _validate_signer_key_id(signer_key_id)
    require(isinstance(registry_locator, Mapping), "registry_locator must be a locator object")
    reg_loc = copy.deepcopy(dict(registry_locator))
    validate_locator(reg_loc, expected_type=REGISTRY)
    nf_store = as_nofollow_store(store) if store is not None else None
    try:
        if nf_store is not None:
            nf_store.get(reg_loc, REGISTRY)
        sup_loc, sup_dig, reason = _resolve_manifest_supersedes_for_build(
            nf_store, supersedes_manifest_locator, correction_reason, payload["generated_at"],
            payload["source_inventory"]["inventory_scope"], allow_synthetic=allow_synthetic_dispositions,
            governance_root=governance_root, ratified_dispositions_override=ratified_dispositions_override,
        )
    finally:
        if nf_store is not None and nf_store is not store:
            nf_store.close()
    if not allow_synthetic_dispositions or ratified_dispositions_override is not None:
        check_ratified_parity(
            payload["source_inventory"], payload["entries"], is_genesis=(sup_loc is None),
            governance_root=governance_root, ratified_dispositions_override=ratified_dispositions_override,
            allow_synthetic_dispositions=allow_synthetic_dispositions,
        )
    payload.update(supersedes_manifest_locator=sup_loc, supersedes_digest=sup_dig, correction_reason=reason)
    env: dict[str, Any] = {"$schema": MANIFEST, **payload, "integrity": {"key_id": key_id, "key_registry_snapshot_locator": reg_loc}}
    env["manifest_digest"] = dec.manifest_digest(env)
    check_jcs_safe_ints(env, label="decomposition_manifest")
    return env


def _verify_inventory_chain(
    nf_store: Store, inventory_locator: Mapping[str, Any], cfg: Mapping[str, Any],
    profiles: Mapping[str, dict[str, Any]], clock: ClockInterval,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    require(isinstance(inventory_locator, Mapping), "inventory_locator must be a locator object")
    inv_loc = copy.deepcopy(dict(inventory_locator))
    validate_locator(inv_loc, expected_type=INVENTORY)
    value = nf_store.get(inv_loc, INVENTORY)
    exact_fields(value, COMMON | TIMES | {"epoch", "predecessor_inventory_locator", "profiles"}, "contract inventory")
    verify_anchored_envelope(value, cfg, cfg["inventory_bootstrap_profile"])
    safe_int(value["epoch"], minimum=1, label="inventory.epoch")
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
        verify_anchored_envelope(older, cfg, cfg["inventory_bootstrap_profile"])
        old_ep = safe_int(older["epoch"], minimum=1, label="historical_inventory.epoch")
        require(old_ep + 1 == current["epoch"], "inventory epoch skipped")
        require(timestamp(older["issued_at_utc"]) <= timestamp(current["issued_at_utc"]), "inventory time reversed")
        require(canonicalize(older["profiles"]) == canonicalize(value["profiles"]), "unsupported historical profile table")
        current = older
        history.append(older)
    raise ValueError("admission: inventory chain exceeds 256 links")


def _verify_floor_and_inventory_anchors(
    nf_store: Store, *, cfg: dict[str, Any], profiles: dict[str, dict[str, Any]], d4: dict[str, Any],
    floor: Floor, inv_history: list[dict[str, Any]], clock: ClockInterval,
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
        anchor, hist_reg = historical(nf_store, hist_inv, cfg, profiles, "contract_inventory_issue", "trust_anchor", hist_inv["issued_at_utc"])
        _verify_d4_registry_membership(hist_reg, d4["chain_registries_by_epoch"], label="inventory")
        verify_current_registry_authority(anchor, tip_reg, clock, D4_ANCHOR_ACTIONS)
        inv_anchors.append(anchor)
    return inv_anchors


def verify_decomposition_manifest_chain_and_d4(
    *, runtime: ProtectedRuntime, pins: B2InstallationPins, store: Store, source: SourceSnapshot,
    adr_bytes: bytes, inventory_locator: Mapping[str, Any], manifest_locator: Mapping[str, Any],
    allow_synthetic_dispositions: bool = False, governance_root: Path = REPO_ROOT,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only D4 + predecessor verification shared by Stage 4 and Stage 5."""
    require(isinstance(pins, B2InstallationPins), "expected B2InstallationPins")
    require(isinstance(source, SourceSnapshot), "source must be a SourceSnapshot")
    require(type(allow_synthetic_dispositions) is bool, "allow_synthetic_dispositions must be bool")
    if allow_synthetic_dispositions:
        require(pins.allow_synthetic_dispositions is True, "synthetic dispositions require pins.allow_synthetic_dispositions=True")
    nf_store = as_nofollow_store(store)
    try:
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
        d4 = verify_d4_key_state_chain(nf_store, cfg=cfg, profiles=profiles, pins=pins, checkpoint_locator=ckpt_loc, head_locator=head_loc, clock=clock)
        inv_anchors = _verify_floor_and_inventory_anchors(nf_store, cfg=cfg, profiles=profiles, d4=d4, floor=floor, inv_history=inv_history, clock=clock)
        manifests, man_locs, owners = verify_manifest_chain_d4(
            nf_store, manifest_locator, source=source, cfg=cfg, profiles=profiles, pins=pins, tip_reg=d4["tip_reg"],
            chain_registries_by_epoch=d4["chain_registries_by_epoch"], clock=clock,
            allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
            ratified_dispositions_override=ratified_dispositions_override,
        )
        return {
            "config": cfg, "profiles": profiles, "clock": clock, "inventory": inv, "inventory_history": inv_history,
            "inventory_anchors": inv_anchors, "checkpoint": d4["checkpoint"], "floor": floor, "head_locator": head_loc,
            "head": d4["tip_head"], "state": d4["tip_state"], "reg": d4["tip_reg"], "chain_registries_by_epoch": d4["chain_registries_by_epoch"],
            "manifest": manifests[0], "manifest_chain": manifests, "manifest_locators": man_locs, "expected_owner": owners[0],
            "manifest_owners": owners, "prerequisites": prereq, "step2_locator": step2_loc,
            "dispositions_mode": "synthetic_non_authoritative" if allow_synthetic_dispositions else "ratified",
        }
    finally:
        if nf_store is not store:
            nf_store.close()


def _recheck_post_cas_observation(
    runtime: ProtectedRuntime, verified: dict[str, Any], initial_clock: ClockInterval, expected_floor: Floor
) -> None:
    cfg, head_loc, head = verified["config"], verified["head_locator"], verified["head"]
    if callable(getattr(runtime, "observe_coherent_state_and_clock", None)):
        snap = runtime.observe_coherent_state_and_clock()  # type: ignore[attr-defined]
        final_head, final_clock = snap["key_state_head_locator"], snap["clock"]
        final_floor = snap["floor"]
        require(final_floor.epoch == expected_floor.epoch and final_floor.head_digest == expected_floor.head_digest, "protected floor changed post-CAS")
    else:
        final_head, final_clock = runtime.observe_head_and_clock(cfg["head_register"])
    require(final_clock.bounds()[0] >= initial_clock.bounds()[0], "authenticated clock moved backwards")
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
    *, runtime: ProtectedRuntime, pins: B2InstallationPins, store: Store, source: SourceSnapshot,
    adr_bytes: bytes, inventory_locator: Mapping[str, Any], manifest_locator: Mapping[str, Any],
    allow_synthetic_dispositions: bool = False, governance_root: Path = REPO_ROOT,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify full Stage-4 D4 admission, advance floor CAS, and re-authenticate post-CAS."""
    v = verify_decomposition_manifest_chain_and_d4(
        runtime=runtime, pins=pins, store=store, source=source, adr_bytes=adr_bytes,
        inventory_locator=inventory_locator, manifest_locator=manifest_locator,
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
        ratified_dispositions_override=ratified_dispositions_override,
    )
    cfg, clock, floor, head_loc, head = v["config"], v["clock"], v["floor"], v["head_locator"], v["head"]
    new_floor = Floor(head["epoch"], head_loc["content_digest"], floor.version)
    require(
        runtime.compare_and_swap(cfg["checkpoint_register"], floor, new_floor, cfg["head_register"], head_loc) is True,
        "protected CAS conflict",
    )
    post_v = verify_decomposition_manifest_chain_and_d4(
        runtime=runtime, pins=pins, store=store, source=source, adr_bytes=adr_bytes,
        inventory_locator=inventory_locator, manifest_locator=manifest_locator,
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
        ratified_dispositions_override=ratified_dispositions_override,
    )
    _recheck_post_cas_observation(runtime, post_v, clock, new_floor)
    return {
        "verification_status": "VERIFIED",
        "contract": "step4-admission-runtime-b2-v1",
        "authority_mode": getattr(runtime, "AUTHORITY_MODE", "unknown"),
        "clock_mode": getattr(runtime, "clock_mode", "unknown"),
        "dispositions_mode": post_v["dispositions_mode"],
        "effect_authorized": False,
        "manifest_digest": post_v["manifest"]["manifest_digest"],
        "manifest_locator": copy.deepcopy(dict(manifest_locator)),
        "manifest_chain_length": len(post_v["manifest_chain"]),
        "update_kind": "genesis" if post_v["manifest"]["supersedes_manifest_locator"] is None else "correction",
        "inventory_locator": copy.deepcopy(dict(inventory_locator)),
        "head_locator": head_loc,
        "authority_epoch": head["epoch"],
        "historical_prerequisites": post_v["prerequisites"]["predecessor_signatures_and_links"],
        "step2_locator": post_v["step2_locator"],
        "floor_before": {"epoch": floor.epoch, "head_digest": floor.head_digest},
        "floor_after": {"epoch": new_floor.epoch, "head_digest": new_floor.head_digest},
    }
