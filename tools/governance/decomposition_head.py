"""Stage-5 `decomposition_manifest_head/v1` builder, D4 verifier, and single-lock CAS."""
from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
import copy
from pathlib import Path
from typing import Any, Final

from tools.governance import decomposition as dec, decomposition_scope as scope, p1
from tools.governance.decomposition_d4_builders import (
    D4_ANCHOR_ACTIONS, DECOMPOSITION_HEAD_ACTION, DECOMPOSITION_HEAD_ROLE, DECOMPOSITION_HEAD_SCHEMA,
    _validate_signer_key_id, validate_config_against_pins, validate_utc_second_timestamp,
)
from tools.governance.decomposition_envelope import (
    _verify_floor_and_inventory_anchors, _verify_inventory_chain, verify_decomposition_manifest_chain_and_d4,
)
from tools.governance.decomposition_fs import check_jcs_safe_ints, safe_int
from tools.governance.decomposition_governance import REPO_ROOT
from tools.governance.decomposition_local_runtime import B2InstallationPins, verify_d4_key_state_chain
from tools.governance.decomposition_manifest_chain import (
    MANIFEST_CORE_KEYS, MAX_MANIFEST_CHAIN_STEPS, as_nofollow_store, check_ratified_parity,
    verify_current_registry_authority, verify_manifest_chain_d4, verify_manifest_link_source_independent,
    verify_manifest_structure_and_candidate, verify_manifest_supersedes_trio,
)
from tools.governance.decomposition_runtime import (
    INTEGRITY, MANIFEST, REGISTRY, ClockInterval, Floor, ProtectedRuntime,
    exact_fields, fresh, hash_value, historical, require, validity,
)
from tools.governance.decomposition_scope import SourceSnapshot
from tools.governance.gov1_d4_helpers import _verify_d4_registry_membership
from tools.governance.jcs import canonicalize
from tools.governance.locator import Store, json_digest, timestamp, validate_locator

DECOMPOSITION_HEAD_DOMAIN_PREFIX: Final[str] = "SMART-ADS:DECOMPOSITION-HEAD:V1\n"
_MANIFEST_DOMAIN_PREFIX: Final[str] = "SMART-ADS:DECOMPOSITION:V1\n"
_REGISTRY_KEYS: Final[frozenset[str]] = frozenset(
    {"$schema", "trust_anchor_id", "epoch", "issued_at_utc", "entries", "integrity"}
)
HEAD_CORE_KEYS: Final[frozenset[str]] = frozenset({
    "$schema", "repository", "commit_sha", "source_tree_oid", "scope_digest", "head_epoch",
    "active_manifest_locator", "active_manifest_digest", "previous_head_locator",
    "previous_head_digest", "update_kind", "updated_at_utc",
})
HEAD_VALID_UPDATE_KINDS: Final[frozenset[str]] = frozenset({"genesis", "correction"})


def _copy_locator(value: object, expected_type: str, label: str) -> dict[str, Any]:
    require(isinstance(value, Mapping), f"{label} must be a locator object")
    loc = copy.deepcopy(dict(value))
    validate_locator(loc, expected_type=expected_type)
    return loc


def _validate_update_kind(kind: object) -> str:
    if kind == "rebase":
        raise ValueError("head: update_kind 'rebase' is forbidden without signed fork adjudication")
    require(isinstance(kind, str) and kind in HEAD_VALID_UPDATE_KINDS, f"head: invalid update_kind {kind!r}")
    return kind


def _validate_head_integrity(integ: object, *, require_signed: bool) -> None:
    require(isinstance(integ, dict), "integrity must be a JSON object")
    if require_signed:
        exact_fields(integ, INTEGRITY, "P1 integrity")
    else:
        has_sig = "content_digest" in integ or "signature_base64" in integ
        exact_fields(integ, INTEGRITY if has_sig else {"key_id", "key_registry_snapshot_locator"}, "P1 integrity")
    _validate_signer_key_id(integ["key_id"], label="head.integrity.key_id")
    validate_locator(integ["key_registry_snapshot_locator"], expected_type=REGISTRY)


def _validate_head_shape_and_fields(
    head: Mapping[str, Any], head_loc: Mapping[str, Any], *, require_signed: bool
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    check_jcs_safe_ints(head, label="decomposition_manifest_head")
    exact_fields(dict(head), HEAD_CORE_KEYS | {"integrity"}, "decomposition_manifest_head")
    _validate_head_integrity(head.get("integrity"), require_signed=require_signed)
    kind = _validate_update_kind(head["update_kind"])
    require(
        head["repository"] == scope.REPOSITORY and head["commit_sha"] == scope.BASELINE and head["source_tree_oid"] == scope.TREE,
        "decomposition_manifest_head: pinned legacy baseline mismatch",
    )
    hash_value(head["scope_digest"])
    epoch = safe_int(head["head_epoch"], minimum=1, label="head.head_epoch")
    validate_utc_second_timestamp(head["updated_at_utc"], label="head.updated_at_utc")
    act_loc = _copy_locator(head["active_manifest_locator"], MANIFEST, "active_manifest_locator")
    hash_value(head["active_manifest_digest"])
    require(head["active_manifest_digest"] == act_loc["content_digest"], "active_manifest_digest mismatch")
    if kind == "genesis":
        require(epoch == 1 and head["previous_head_locator"] is None and head["previous_head_digest"] is None, "genesis head requires head_epoch==1 and null previous head")
        return act_loc, None
    require(epoch >= 2, "correction head requires head_epoch >= 2")
    prev_loc = _copy_locator(head["previous_head_locator"], DECOMPOSITION_HEAD_SCHEMA, "previous_head_locator")
    require(canonicalize(prev_loc) != canonicalize(dict(head_loc)), "decomposition_manifest_head: self-cycle")
    hash_value(head["previous_head_digest"])
    require(head["previous_head_digest"] == prev_loc["content_digest"], "previous_head_digest mismatch")
    return act_loc, prev_loc


def _validate_build_active_manifest(active_man: Mapping[str, Any]) -> str:
    check_jcs_safe_ints(active_man, label="active_manifest")
    exact_fields(dict(active_man), MANIFEST_CORE_KEYS | {"integrity"}, "decomposition manifest")
    require(active_man["manifest_digest"] == dec.manifest_digest(dict(active_man)), "manifest semantic digest mismatch")
    inv = active_man["source_inventory"]
    require(isinstance(inv, Mapping), "manifest.source_inventory must be a JSON object")
    inv_scope = inv.get("inventory_scope")
    require(isinstance(inv_scope, Mapping), "manifest.source_inventory.inventory_scope must be a JSON object")
    require(
        inv.get("repository") == scope.REPOSITORY and inv.get("commit_sha") == scope.BASELINE and inv_scope.get("source_tree_oid") == scope.TREE,
        "active_manifest baseline mismatch against pinned scope",
    )
    return json_digest(dict(inv_scope))


def _resolve_build_predecessor(
    nf_store: Store, *, kind: str, previous_head_locator: Mapping[str, Any] | None,
    sup_loc: dict[str, Any] | None, active_man: Mapping[str, Any], scope_digest: str, upd_ts: str,
) -> tuple[int, dict[str, Any] | None, str | None]:
    if kind == "genesis":
        require(previous_head_locator is None, "genesis head forbids previous_head_locator")
        require(sup_loc is None, "genesis head requires genesis active_manifest")
        return 1, None, None
    prev_loc = _copy_locator(previous_head_locator, DECOMPOSITION_HEAD_SCHEMA, "previous_head_locator")
    prev_head = nf_store.get(prev_loc, DECOMPOSITION_HEAD_SCHEMA)
    _validate_head_shape_and_fields(prev_head, prev_loc, require_signed=False)
    require(timestamp(upd_ts) >= timestamp(prev_head["updated_at_utc"]), "correction updated_at_utc precedes previous head")
    require(prev_head["scope_digest"] == scope_digest, "scope_digest mismatch against previous head")
    require(sup_loc is not None and canonicalize(sup_loc) == canonicalize(prev_head["active_manifest_locator"]), "correction active_manifest must supersede previous head active_manifest_locator")
    sup_man = nf_store.get(sup_loc, MANIFEST)
    require(timestamp(active_man["generated_at"]) > timestamp(sup_man["generated_at"]), "correction manifest generated_at must strictly increase")
    return safe_int(prev_head["head_epoch"], minimum=1, label="prev_head.head_epoch") + 1, prev_loc, prev_loc["content_digest"]


def build_decomposition_head_envelope(
    store: Store, *, active_manifest_locator: Mapping[str, Any], updated_at_utc: str,
    update_kind: str, signer_key_id: str, registry_locator: Mapping[str, Any],
    previous_head_locator: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an unsigned signable `smart_ads/decomposition_manifest_head/v1` envelope."""
    nf_store = as_nofollow_store(store)
    try:
        kind = _validate_update_kind(update_kind)
        upd_ts = validate_utc_second_timestamp(updated_at_utc, label="updated_at_utc")
        key_id = _validate_signer_key_id(signer_key_id)
        reg_loc = _copy_locator(registry_locator, REGISTRY, "registry_locator")
        nf_store.get(reg_loc, REGISTRY)
        act_loc = _copy_locator(active_manifest_locator, MANIFEST, "active_manifest_locator")
        active_man = nf_store.get(act_loc, MANIFEST)
        scope_digest = _validate_build_active_manifest(active_man)
        sup_loc = verify_manifest_supersedes_trio(active_man, act_loc)
        head_epoch, prev_loc, prev_dig = _resolve_build_predecessor(
            nf_store, kind=kind, previous_head_locator=previous_head_locator,
            sup_loc=sup_loc, active_man=active_man, scope_digest=scope_digest, upd_ts=upd_ts,
        )
        env = {
            "$schema": DECOMPOSITION_HEAD_SCHEMA, "repository": scope.REPOSITORY, "commit_sha": scope.BASELINE,
            "source_tree_oid": scope.TREE, "scope_digest": scope_digest, "head_epoch": head_epoch,
            "active_manifest_locator": act_loc, "active_manifest_digest": act_loc["content_digest"],
            "previous_head_locator": prev_loc, "previous_head_digest": prev_dig,
            "update_kind": kind, "updated_at_utc": upd_ts,
            "integrity": {"key_id": key_id, "key_registry_snapshot_locator": reg_loc},
        }
        check_jcs_safe_ints(env, label="decomposition_manifest_head")
        return env
    finally:
        if nf_store is not store:
            nf_store.close()


def _decode_raw_pubkey_b64(pubkey_raw_base64: object) -> bytes:
    require(type(pubkey_raw_base64) is str and bool(pubkey_raw_base64.strip()), "pubkey_raw_base64 is required")
    raw = p1._strict_base64_decode(str(pubkey_raw_base64))
    require(len(raw) == 32, "pubkey_raw_base64 must decode to 32 raw Ed25519 bytes")
    return raw


def _verify_signature_mode(head: dict[str, Any], head_loc: dict[str, Any], pubkey_raw_base64: str | None) -> dict[str, Any]:
    p1.verify_envelope(dict(head), DECOMPOSITION_HEAD_DOMAIN_PREFIX, _decode_raw_pubkey_b64(pubkey_raw_base64))
    return {
        "verification_status": "VERIFIED", "mode": "signature",
        "authority_mode": "standalone_signature_non_authoritative", "effect_authorized": False,
        "head_locator": head_loc, "head_epoch": head["head_epoch"], "update_kind": head["update_kind"],
        "active_manifest_locator": head["active_manifest_locator"], "active_manifest_digest": head["active_manifest_digest"],
    }


def _load_and_check_manifest_chain_link(
    nf_store: Store, man_loc: dict[str, Any], *, source: SourceSnapshot | None,
    allow_synthetic_dispositions: bool, governance_root: Path,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    man = nf_store.get(man_loc, MANIFEST)
    if source is not None:
        verify_manifest_structure_and_candidate(man, source)
    else:
        verify_manifest_link_source_independent(man, allow_synthetic_dispositions=allow_synthetic_dispositions)
    sup_loc = verify_manifest_supersedes_trio(man, man_loc)
    m_reg = nf_store.get(man["integrity"]["key_registry_snapshot_locator"], REGISTRY)
    exact_fields(m_reg, _REGISTRY_KEYS, "registry")
    p1.verify_historical_signer(
        man, m_reg, _MANIFEST_DOMAIN_PREFIX, "decomposition_manifest_issue",
        man["generated_at"], required_role="decomposition_owner", label="manifest",
    )
    if not allow_synthetic_dispositions or ratified_dispositions_override is not None:
        check_ratified_parity(
            man["source_inventory"], man["entries"], is_genesis=(sup_loc is None),
            governance_root=governance_root, ratified_dispositions_override=ratified_dispositions_override,
            allow_synthetic_dispositions=allow_synthetic_dispositions,
        )
    return man, sup_loc


def _verify_chain_step_pairing(
    cur_h: dict[str, Any], cur_m: dict[str, Any], cur_act_loc: dict[str, Any],
    newer: tuple[dict[str, Any], dict[str, Any]] | None,
) -> None:
    require(cur_h["scope_digest"] == json_digest(cur_m["source_inventory"]["inventory_scope"]), "head scope_digest mismatch")
    if newer is None:
        return
    newer_h, newer_m = newer
    require(safe_int(cur_h["head_epoch"], 1) + 1 == safe_int(newer_h["head_epoch"], 1), "head_epoch gap in predecessor chain")
    require(cur_h["scope_digest"] == newer_h["scope_digest"], "scope_digest drift in head chain")
    require(timestamp(newer_h["updated_at_utc"]) >= timestamp(cur_h["updated_at_utc"]), "head updated_at_utc reversed")
    require(canonicalize(newer_m["supersedes_manifest_locator"]) == canonicalize(cur_act_loc), "head/manifest predecessor pairing mismatch")
    require(timestamp(newer_m["generated_at"]) > timestamp(cur_m["generated_at"]), "manifest generated_at not increasing")
    require(canonicalize(newer_m["source_inventory"]["inventory_scope"]) == canonicalize(cur_m["source_inventory"]["inventory_scope"]), "inventory_scope drift across chain")


def _verify_single_head_in_chain(
    nf_store: Store, cur_h_loc: dict[str, Any], *, is_tip: bool, pubkey_raw_base64: str | None,
    source: SourceSnapshot | None, allow_synthetic_dispositions: bool, governance_root: Path,
    newer: tuple[dict[str, Any], dict[str, Any]] | None,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    cur_h = nf_store.get(cur_h_loc, DECOMPOSITION_HEAD_SCHEMA)
    cur_act_loc, prev_h_loc = _validate_head_shape_and_fields(cur_h, cur_h_loc, require_signed=True)
    if is_tip and pubkey_raw_base64 is not None:
        p1.verify_envelope(dict(cur_h), DECOMPOSITION_HEAD_DOMAIN_PREFIX, _decode_raw_pubkey_b64(pubkey_raw_base64))
    h_reg = nf_store.get(cur_h["integrity"]["key_registry_snapshot_locator"], REGISTRY)
    exact_fields(h_reg, _REGISTRY_KEYS, "registry")
    p1.verify_historical_signer(
        cur_h, h_reg, DECOMPOSITION_HEAD_DOMAIN_PREFIX, DECOMPOSITION_HEAD_ACTION,
        cur_h["updated_at_utc"], required_role=DECOMPOSITION_HEAD_ROLE, label="head",
    )
    cur_m, sup_loc = _load_and_check_manifest_chain_link(
        nf_store, cur_act_loc, source=source, allow_synthetic_dispositions=allow_synthetic_dispositions,
        governance_root=governance_root, ratified_dispositions_override=ratified_dispositions_override,
    )
    _verify_chain_step_pairing(cur_h, cur_m, cur_act_loc, newer)
    return cur_h, cur_m, prev_h_loc, sup_loc, cur_act_loc


def _verify_head_chain_only(
    nf_store: Store, head_loc: dict[str, Any], *, pubkey_raw_base64: str | None,
    source: SourceSnapshot | None, allow_synthetic_dispositions: bool, governance_root: Path,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cur_h_loc, seen_h, seen_m, heads, manifests, newer = head_loc, set(), set(), [], [], None
    for _ in range(MAX_MANIFEST_CHAIN_STEPS):
        h_tok = canonicalize(cur_h_loc)
        require(h_tok not in seen_h, "head cycle detected")
        seen_h.add(h_tok)
        cur_h, cur_m, prev_h_loc, sup_loc, cur_act_loc = _verify_single_head_in_chain(
            nf_store, cur_h_loc, is_tip=(not heads), pubkey_raw_base64=pubkey_raw_base64,
            source=source, allow_synthetic_dispositions=allow_synthetic_dispositions,
            governance_root=governance_root, newer=newer, ratified_dispositions_override=ratified_dispositions_override,
        )
        m_tok = canonicalize(cur_act_loc)
        require(m_tok not in seen_m, "manifest cycle detected")
        seen_m.add(m_tok)
        heads.append(cur_h)
        manifests.append(cur_m)
        if cur_h["update_kind"] == "genesis":
            require(sup_loc is None and prev_h_loc is None, "genesis head requires genesis manifest")
            return {
                "verification_status": "VERIFIED", "mode": "chain", "authority_mode": "store_chain_non_authoritative",
                "effect_authorized": False, "head_locator": head_loc, "head_epoch": heads[0]["head_epoch"],
                "head_chain_length": len(heads), "update_kind": heads[0]["update_kind"],
                "active_manifest_locator": heads[0]["active_manifest_locator"],
                "active_manifest_digest": heads[0]["active_manifest_digest"],
                "active_manifest_semantic_digest": manifests[0]["manifest_digest"],
            }
        require(prev_h_loc is not None and sup_loc is not None, "correction requires predecessors")
        newer, cur_h_loc = (cur_h, cur_m), prev_h_loc
    raise ValueError("admission: decomposition head chain exceeds 256 links")


def _verify_d4_head_chain(
    nf_store: Store, head_loc: dict[str, Any], v: dict[str, Any], pins: B2InstallationPins,
    *, clock: ClockInterval | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    chk_clock = v["clock"] if clock is None else clock
    cur_loc: dict[str, Any] | None = head_loc
    heads, head_locs, head_signers = [], [], []
    man_locs, manifests = v["manifest_locators"], v["manifest_chain"]
    for idx in range(len(manifests)):
        require(cur_loc is not None, "head chain shorter than manifest chain")
        cur_h = nf_store.get(cur_loc, DECOMPOSITION_HEAD_SCHEMA)
        cur_act_loc, prev_loc = _validate_head_shape_and_fields(cur_h, cur_loc, require_signed=True)
        require(canonicalize(cur_act_loc) == canonicalize(man_locs[idx]), "head/manifest locator mismatch")
        require(cur_h["scope_digest"] == json_digest(manifests[idx]["source_inventory"]["inventory_scope"]), "head scope_digest mismatch")
        require(timestamp(cur_h["updated_at_utc"]) <= chk_clock.bounds()[0], "decomposition head updated in future")
        signer, hist_reg = historical(nf_store, cur_h, v["config"], v["profiles"], DECOMPOSITION_HEAD_ACTION, DECOMPOSITION_HEAD_ROLE, cur_h["updated_at_utc"])
        require(signer["principal"] == pins.head_service_principal and signer["tenant"] == pins.head_service_tenant, "decomposition head service binding mismatch")
        _verify_d4_registry_membership(hist_reg, v["chain_registries_by_epoch"], label="decomposition_head")
        verify_current_registry_authority(signer, v["reg"], chk_clock, [(DECOMPOSITION_HEAD_SCHEMA, DECOMPOSITION_HEAD_ACTION)])
        if heads:
            require(safe_int(cur_h["head_epoch"], 1) + 1 == safe_int(heads[-1]["head_epoch"], 1), "head_epoch gap")
            require(cur_h["scope_digest"] == heads[-1]["scope_digest"], "scope_digest drift")
            require(timestamp(heads[-1]["updated_at_utc"]) >= timestamp(cur_h["updated_at_utc"]), "head updated_at_utc reversed")
        heads.append(cur_h)
        head_locs.append(cur_loc)
        head_signers.append(signer)
        cur_loc = prev_loc
    require(cur_loc is None and heads[-1]["update_kind"] == "genesis", "head chain does not terminate at genesis")
    return heads, head_locs, head_signers


def _check_runtime_head_floor_state(
    runtime: Any, pins: B2InstallationPins, head_locs: Sequence[dict[str, Any]],
    heads: Sequence[dict[str, Any]], *, advance_cas: bool,
) -> tuple[dict[str, Any] | None, int]:
    require(callable(getattr(runtime, "read_decomposition_head", None)), "runtime must support read_decomposition_head")
    cur_loc, raw_floor = runtime.read_decomposition_head(pins.decomposition_head_register)
    cur_floor = safe_int(raw_floor, minimum=0, label="decomposition_floor_epoch")
    tip_epoch = safe_int(heads[0]["head_epoch"], minimum=1, label="tip_head.head_epoch")
    if advance_cas:
        require(callable(getattr(runtime, "compare_and_swap_decomposition_head", None)), "runtime must support Stage-5 CAS")
        return cur_loc, cur_floor
    require(cur_floor <= tip_epoch, "decomposition head rollback relative to runtime floor")
    if cur_floor == 0:
        require(cur_loc is None, "corrupt runtime state: non-null head at floor epoch 0")
    else:
        idx = tip_epoch - cur_floor
        require(cur_loc is not None and 0 <= idx < len(head_locs) and canonicalize(cur_loc) == canonicalize(head_locs[idx]), "decomposition head fork against runtime")
    return cur_loc, cur_floor


def _recheck_stage5_authorities(
    v: dict[str, Any], head_signers: Sequence[dict[str, Any]], clock: ClockInterval, initial_clock: ClockInterval,
) -> None:
    cfg = v["config"]
    require(clock.bounds()[0] >= initial_clock.bounds()[0], "authenticated clock moved backwards")
    validity(cfg["validity"], clock.lower_utc)
    validity(cfg["validity"], clock.upper_utc)
    for proof in (v["inventory"], v["checkpoint"], v["head"], v["state"]):
        fresh(proof, clock)
    for anchor in v["inventory_anchors"]:
        verify_current_registry_authority(anchor, v["reg"], clock, D4_ANCHOR_ACTIONS)
    for owner in v["manifest_owners"]:
        verify_current_registry_authority(owner, v["reg"], clock, [(MANIFEST, "decomposition_manifest_issue")])
    for signer in head_signers:
        verify_current_registry_authority(signer, v["reg"], clock, [(DECOMPOSITION_HEAD_SCHEMA, DECOMPOSITION_HEAD_ACTION)])


def _reverify_stage5_under_lock(
    *, nf_store: Store, pins: B2InstallationPins, adr_bytes: bytes, source: SourceSnapshot,
    inventory_locator: Mapping[str, Any], head_loc: dict[str, Any], tip_head: dict[str, Any],
    state_copy: Mapping[str, Any], fresh_clock: ClockInterval, initial_clock: ClockInterval,
    allow_synthetic_dispositions: bool, governance_root: Path,
    ratified_dispositions_override: Mapping[str, Any] | None, recheck_ctx: dict[str, Any],
) -> None:
    require(fresh_clock.bounds()[0] >= initial_clock.bounds()[0], "authenticated clock moved backwards")
    allow_syn_state = state_copy["allow_synthetic_dispositions"] if "allow_synthetic_dispositions" in state_copy else False
    require(type(allow_syn_state) is bool and allow_syn_state is pins.allow_synthetic_dispositions, "synthetic pin mismatch under lock")
    cfg, profiles = validate_config_against_pins(base64.b64decode(state_copy["config_bytes_b64"], validate=True), pins, adr_bytes)
    validity(cfg["validity"], fresh_clock.lower_utc)
    validity(cfg["validity"], fresh_clock.upper_utc)
    inv, inv_hist = _verify_inventory_chain(nf_store, inventory_locator, cfg, profiles, fresh_clock)
    d4 = verify_d4_key_state_chain(
        nf_store, cfg=cfg, profiles=profiles, pins=pins,
        checkpoint_locator=state_copy["checkpoint_locator"], head_locator=state_copy["key_state_head_locator"], clock=fresh_clock,
    )
    floor = Floor(state_copy["floor"]["epoch"], state_copy["floor"]["head_digest"], state_copy["floor"]["version"])
    inv_anchors = _verify_floor_and_inventory_anchors(nf_store, cfg=cfg, profiles=profiles, d4=d4, floor=floor, inv_history=inv_hist, clock=fresh_clock)
    manifests, man_locs, owners = verify_manifest_chain_d4(
        nf_store, tip_head["active_manifest_locator"], source=source, cfg=cfg, profiles=profiles, pins=pins,
        tip_reg=d4["tip_reg"], chain_registries_by_epoch=d4["chain_registries_by_epoch"], clock=fresh_clock,
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
        ratified_dispositions_override=ratified_dispositions_override,
    )
    v_lock = {"config": cfg, "profiles": profiles, "clock": fresh_clock, "reg": d4["tip_reg"],
              "chain_registries_by_epoch": d4["chain_registries_by_epoch"], "manifest_locators": man_locs, "manifest_chain": manifests,
              "inventory": inv, "checkpoint": d4["checkpoint"], "head": d4["tip_head"], "state": d4["tip_state"],
              "inventory_anchors": inv_anchors, "manifest_owners": owners}
    _, _, lock_signers = _verify_d4_head_chain(nf_store, head_loc, v_lock, pins, clock=fresh_clock)
    for owner in owners:
        verify_current_registry_authority(owner, d4["tip_reg"], fresh_clock, [(MANIFEST, "decomposition_manifest_issue")])
    for signer in lock_signers:
        verify_current_registry_authority(signer, d4["tip_reg"], fresh_clock, [(DECOMPOSITION_HEAD_SCHEMA, DECOMPOSITION_HEAD_ACTION)])
    recheck_ctx.update(v=v_lock, head_signers=lock_signers, initial_clock=fresh_clock)


def _post_cas_diagnostic_observation(
    runtime: Any, v: dict[str, Any], head_signers: Sequence[dict[str, Any]],
    head_loc: dict[str, Any], committed_epoch: int,
) -> dict[str, Any]:
    try:
        final_head, final_clock = runtime.observe_head_and_clock(v["config"]["head_register"])
        _recheck_stage5_authorities(v, head_signers, final_clock, v["clock"])
        require(canonicalize(final_head) == canonicalize(v["head_locator"]), "head advanced after committed CAS")
        return {"status": "MATCHED", "observed_clock": {"lower_utc": final_clock.lower_utc, "upper_utc": final_clock.upper_utc}}
    except (OSError, ValueError) as exc:
        status = "OBSERVATION_ERROR" if isinstance(exc, OSError) else "OBSERVATION_DIVERGED"
        return {
            "status": status, "detail": str(exc),
            "committed_head_locator": copy.deepcopy(head_loc),
            "committed_decomposition_floor_epoch": committed_epoch,
        }


def _observe_readonly_coherent_snapshot(
    runtime: Any, v: dict[str, Any], head_signers: Sequence[dict[str, Any]],
    initial_decomp_loc: dict[str, Any] | None, initial_decomp_floor: int,
) -> None:
    require(callable(getattr(runtime, "observe_coherent_state_and_clock", None)), "runtime must implement observe_coherent_state_and_clock")
    snap = runtime.observe_coherent_state_and_clock()
    final_head, final_clock = snap["key_state_head_locator"], snap["clock"]
    require(snap["floor"] == v["floor"], "D4 floor or CAS version changed; retry full verification")
    require(
        canonicalize(snap["decomposition_head_locator"]) == canonicalize(initial_decomp_loc)
        and snap["decomposition_floor_epoch"] == initial_decomp_floor,
        "decomposition head advanced during read-only check; retry full verification",
    )
    _recheck_stage5_authorities(v, head_signers, final_clock, v["clock"])
    require(canonicalize(final_head) == canonicalize(v["head_locator"]), "head advanced after validation; retry full verification")


def _run_stage5_cas_or_observe(
    *, nf_store: Store, runtime: Any, pins: B2InstallationPins, adr_bytes: bytes, source: SourceSnapshot,
    inventory_locator: Mapping[str, Any], head_loc: dict[str, Any], heads: Sequence[dict[str, Any]],
    head_signers: Sequence[dict[str, Any]], v: dict[str, Any], cur_decomp_loc: dict[str, Any] | None,
    cur_decomp_floor: int, advance_cas: bool, allow_synthetic_dispositions: bool,
    governance_root: Path, ratified_dispositions_override: Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not advance_cas:
        _observe_readonly_coherent_snapshot(runtime, v, head_signers, cur_decomp_loc, cur_decomp_floor)
        return None, None
    recheck_ctx: dict[str, Any] = {}
    cas_res = runtime.compare_and_swap_decomposition_head(
        expected_floor=v["floor"], expected_key_head_locator=v["head_locator"],
        expected_decomposition_head_locator=heads[0]["previous_head_locator"],
        expected_decomposition_floor_epoch=heads[0]["head_epoch"] - 1,
        new_decomposition_head_locator=head_loc, new_decomposition_floor_epoch=heads[0]["head_epoch"],
        post_lock_check=lambda st, clk: _reverify_stage5_under_lock(
            nf_store=nf_store, pins=pins, adr_bytes=adr_bytes, source=source, inventory_locator=inventory_locator,
            head_loc=head_loc, tip_head=heads[0], state_copy=st, fresh_clock=clk, initial_clock=v["clock"],
            allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
            ratified_dispositions_override=ratified_dispositions_override, recheck_ctx=recheck_ctx,
        ),
        recheck_freshness_and_authority=lambda final_clk: (
            require("v" in recheck_ctx, "missing under-lock verification context"),
            _recheck_stage5_authorities(recheck_ctx["v"], recheck_ctx["head_signers"], final_clk, recheck_ctx["initial_clock"]),
        )[1],
    )
    return cas_res, _post_cas_diagnostic_observation(runtime, v, head_signers, head_loc, heads[0]["head_epoch"])


def _verify_d4_tip_mode(
    nf_store: Store, head_loc: dict[str, Any], tip_head: dict[str, Any], *,
    source: SourceSnapshot | None, runtime: ProtectedRuntime | None, pins: B2InstallationPins | None,
    adr_bytes: bytes | None, inventory_locator: Mapping[str, Any] | None,
    advance_cas: bool, allow_synthetic_dispositions: bool, governance_root: Path,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    require(runtime is not None and isinstance(pins, B2InstallationPins), "d4-tip mode requires runtime and B2InstallationPins")
    require(isinstance(source, SourceSnapshot) and adr_bytes is not None and inventory_locator is not None, "d4-tip mode requires source, adr_bytes, and inventory_locator")
    v = verify_decomposition_manifest_chain_and_d4(
        runtime=runtime, pins=pins, store=nf_store, source=source, adr_bytes=adr_bytes,
        inventory_locator=inventory_locator, manifest_locator=tip_head["active_manifest_locator"],
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
        ratified_dispositions_override=ratified_dispositions_override,
    )
    heads, head_locs, head_signers = _verify_d4_head_chain(nf_store, head_loc, v, pins)
    cur_decomp_loc, cur_decomp_floor = _check_runtime_head_floor_state(runtime, pins, head_locs, heads, advance_cas=advance_cas)
    cas_res, post_obs = _run_stage5_cas_or_observe(
        nf_store=nf_store, runtime=runtime, pins=pins, adr_bytes=adr_bytes, source=source,
        inventory_locator=inventory_locator, head_loc=head_loc, heads=heads, head_signers=head_signers,
        v=v, cur_decomp_loc=cur_decomp_loc, cur_decomp_floor=cur_decomp_floor, advance_cas=advance_cas,
        allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
        ratified_dispositions_override=ratified_dispositions_override,
    )
    out = {
        "verification_status": "VERIFIED", "mode": "d4-tip",
        "authority_mode": getattr(runtime, "AUTHORITY_MODE", "unknown"), "clock_mode": getattr(runtime, "clock_mode", "unknown"),
        "dispositions_mode": v["dispositions_mode"], "effect_authorized": False,
        "cas_swapped": cas_res is not None, "published": cas_res is not None,
        "cas_version": cas_res["cas_version"] if cas_res is not None else v["floor"].version,
        "head_locator": head_loc, "head_epoch": heads[0]["head_epoch"], "head_chain_length": len(heads),
        "update_kind": heads[0]["update_kind"], "active_manifest_locator": heads[0]["active_manifest_locator"],
        "active_manifest_digest": heads[0]["active_manifest_digest"],
        "active_manifest_semantic_digest": v["manifest"]["manifest_digest"],
        "decomposition_floor_epoch": heads[0]["head_epoch"] if cas_res is not None else cur_decomp_floor,
        "historical_prerequisites": v["prerequisites"]["predecessor_signatures_and_links"], "step2_locator": v["step2_locator"],
    }
    if post_obs is not None:
        out["post_cas_observation"] = post_obs
    return out


def verify_decomposition_head(
    *, mode: str, store: Store, head_locator: Mapping[str, Any],
    expected_active_head_locator: Mapping[str, Any] | None = None, pubkey_raw_base64: str | None = None,
    source: SourceSnapshot | None = None, runtime: ProtectedRuntime | None = None,
    pins: B2InstallationPins | None = None, adr_bytes: bytes | None = None,
    inventory_locator: Mapping[str, Any] | None = None, advance_cas: bool = False,
    allow_synthetic_dispositions: bool = False, governance_root: Path = REPO_ROOT,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify Stage-5 `decomposition_manifest_head/v1` in `signature`, `chain`, or `d4-tip` mode."""
    require(mode in {"signature", "chain", "d4-tip"}, f"head: unsupported mode {mode!r}")
    require(type(allow_synthetic_dispositions) is bool, "allow_synthetic_dispositions must be bool")
    nf_store = as_nofollow_store(store)
    try:
        head_loc = _copy_locator(head_locator, DECOMPOSITION_HEAD_SCHEMA, "head_locator")
        if expected_active_head_locator is not None:
            exp_loc = _copy_locator(expected_active_head_locator, DECOMPOSITION_HEAD_SCHEMA, "expected_active_head_locator")
            require(canonicalize(head_loc) == canonicalize(exp_loc), "head_locator does not match expected_active_head_locator")
        tip_head = nf_store.get(head_loc, DECOMPOSITION_HEAD_SCHEMA)
        _validate_head_shape_and_fields(tip_head, head_loc, require_signed=True)
        if mode == "signature":
            require(not advance_cas, "advance_cas requires mode 'd4-tip'")
            return _verify_signature_mode(tip_head, head_loc, pubkey_raw_base64)
        if mode == "chain":
            require(not advance_cas, "advance_cas requires mode 'd4-tip'")
            return _verify_head_chain_only(
                nf_store, head_loc, pubkey_raw_base64=pubkey_raw_base64, source=source,
                allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
                ratified_dispositions_override=ratified_dispositions_override,
            )
        return _verify_d4_tip_mode(
            nf_store, head_loc, tip_head, source=source, runtime=runtime, pins=pins, adr_bytes=adr_bytes,
            inventory_locator=inventory_locator, advance_cas=advance_cas,
            allow_synthetic_dispositions=allow_synthetic_dispositions, governance_root=governance_root,
            ratified_dispositions_override=ratified_dispositions_override,
        )
    finally:
        if nf_store is not store:
            nf_store.close()
