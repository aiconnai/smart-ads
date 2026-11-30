"""Cohesive manifest chain, ratified parity, and Step-2 lineage helpers."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from tools.governance import decomposition as dec, decomposition_governance, decomposition_scope as scope, p1
from tools.governance.decomposition_d4_builders import (
    B2InstallationPins,
    D4_ANCHOR_ACTIONS,
    _validate_signer_key_id,
    read_store_object_nofollow,
    validate_strict_id,
    validate_utc_second_timestamp,
)
from tools.governance.decomposition_fs import (
    NoFollowStore,
    check_jcs_safe_ints,
    read_regular_file_nofollow_bytes,
    safe_int,
    verify_anchored_envelope,
)
from tools.governance.decomposition_governance import ADR_DIGEST, ANCHOR_PUBLIC, REPO_ROOT
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    COMMON,
    HEAD,
    INTEGRITY,
    MANIFEST,
    REGISTRY,
    STATE,
    TIMES,
    ClockInterval,
    exact_fields,
    fresh,
    hash_value,
    historical,
    registry as verify_registry_obj,
    require,
    validity,
)
from tools.governance.decomposition_scope import LEGACY_SOURCE_IDENTITY, SourceSnapshot
from tools.governance.gov1_d4_helpers import _verify_d4_registry_lineage_step, _verify_d4_registry_membership
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, json_digest, source_path, timestamp, validate_locator

STEP2_SCHEMA: Final[str] = "smart_ads/legacy_step2_implementation_evidence/v1"
STEP2_PINNED_DIGEST: Final[str] = "sha256:6d55f97025e983753f6365acd1d1de8c2fe063e205e49e8c9ec8522335fbcb6d"
RATIFICATION_RECORD_PINNED_DIGEST: Final[str] = "sha256:f0b9c27eee957499cf39bd951ca0373ed34327fc7670e391d58900d37de11803"
RATIFIED_DISPOSITIONS_PINNED_DIGEST: Final[str] = "sha256:8a09c0173b80798cfd0258c93d66f4befdbd0f584bbac2747ef2f8dc3f65574c"
MAX_MANIFEST_CHAIN_STEPS: Final[int] = 256
MANIFEST_CORE_KEYS: Final[frozenset[str]] = frozenset({
    "$schema", "manifest_digest", "generated_at", "supersedes_manifest_locator",
    "supersedes_digest", "correction_reason", "source_inventory", "coverage_assertion", "entries",
})
MANIFEST_PAYLOAD_ONLY_KEYS: Final[tuple[str, ...]] = ("generated_at", "source_inventory", "coverage_assertion", "entries")
_SOURCE_INVENTORY_KEYS: Final[set[str]] = {
    "$schema", "repository", "commit_sha", "inventory_scope",
    "declared_paths", "declared_paths_digest", "inventory_digest", "items",
}
_INVENTORY_SCOPE_KEYS: Final[set[str]] = {
    "$schema", "source_tree_oid", "scope_roots", "associated_paths",
    "inclusion_rules", "explicit_exclusions", "path_universe_digest",
}
_DECOMP_ITEM_KEYS: Final[set[str]] = {
    "inventory_id", "source_path", "source_selector", "source_selector_digest", "source_digest", "coverage_role",
}
_COVERAGE_ASSERTION_KEYS: Final[set[str]] = {
    "inventory_item_count", "entry_count", "assigned_item_count",
    "unassigned_item_count", "duplicate_assignment_count", "conflict_count",
}
_EXPECTED_INVENTORY_SCOPE: Final[dict[str, Any]] = {
    "$schema": "smart_ads/source_inventory_scope/v1",
    "source_tree_oid": scope.TREE,
    "scope_roots": list(scope.ROOTS),
    "associated_paths": list(scope.ASSOCIATED),
    "inclusion_rules": ["all_exact_file_roots", "all_recursive_directory_blobs"],
    "explicit_exclusions": [],
    "path_universe_digest": scope.PATH_DIGEST,
}
_RATIFICATION_RECORD_RELPATH: Final[Path] = Path("docs/governance/decomposition/ratification/ratification-record.json")
_RATIFIED_RELPATH: Final[Path] = Path("docs/governance/decomposition/ratification/dispositions.ratified.json")
_STEP2_LOCATOR_RELPATH: Final[Path] = Path("docs/governance/legacy-step2/params/legacy_step2_store_put.out")


def as_nofollow_store(store: Store) -> Store:
    """Wrap plain filesystem `Store` instances with `NoFollowStore`."""
    require(isinstance(store, Store), "invalid Store instance")
    return NoFollowStore(store.root) if type(store) is Store else store


def load_ratified_dispositions(
    governance_root: Path,
    *,
    ratified_dispositions_override: Mapping[str, Any] | None = None,
    allow_synthetic_dispositions: bool = False,
) -> dict[str, Any]:
    """Load and pin-verify `dispositions.ratified.json` via `ratification-record.json`."""
    if ratified_dispositions_override is not None:
        require(allow_synthetic_dispositions, "ratified_dispositions_override requires allow_synthetic_dispositions=True")
        data = copy.deepcopy(dict(ratified_dispositions_override))
    else:
        rec_raw = read_regular_file_nofollow_bytes(governance_root / _RATIFICATION_RECORD_RELPATH, label="ratification_record")
        require(digest(rec_raw) == RATIFICATION_RECORD_PINNED_DIGEST, "ratification-record.json digest mismatch")
        rec = loads_strict(rec_raw.decode("utf-8"))
        out_entry = rec.get("materialized_outputs", {}).get("dispositions.ratified.json", {})
        require(
            isinstance(out_entry, Mapping)
            and out_entry.get("path") == str(_RATIFIED_RELPATH)
            and out_entry.get("sha256") == RATIFIED_DISPOSITIONS_PINNED_DIGEST,
            "ratification-record.json dispositions pin mismatch",
        )
        disp_raw = read_regular_file_nofollow_bytes(governance_root / _RATIFIED_RELPATH, label="ratified_dispositions")
        require(digest(disp_raw) == out_entry["sha256"], "dispositions.ratified.json digest mismatch against ratification-record.json")
        data = loads_strict(disp_raw.decode("utf-8"))
    check_jcs_safe_ints(data, label="ratified_dispositions")
    exact_fields(data, {"artifact_kind", "draft_contract", "inventory", "entries"}, "ratified_dispositions")
    require(data["artifact_kind"] == "decomposition_inputs_draft" and data["draft_contract"] == dec.CONTRACT, "invalid ratified dispositions contract")
    return data


def check_ratified_parity(
    inventory: Mapping[str, Any], entries: Sequence[dict[str, Any]], *, is_genesis: bool,
    governance_root: Path, ratified_dispositions_override: Mapping[str, Any] | None = None,
    allow_synthetic_dispositions: bool = False,
) -> None:
    """Verify exact parity against pinned `dispositions.ratified.json` (or explicit synthetic override)."""
    ratified = load_ratified_dispositions(
        governance_root, ratified_dispositions_override=ratified_dispositions_override,
        allow_synthetic_dispositions=allow_synthetic_dispositions,
    )
    require(canonicalize(dict(inventory)) == canonicalize(ratified["inventory"]), "manifest inventory diverges from ratified dispositions")
    if is_genesis:
        rat_entries = sorted(ratified["entries"], key=lambda e: e["inventory_id"].encode("utf-8"))
        cur_entries = sorted(entries, key=lambda e: e["inventory_id"].encode("utf-8"))
        require(canonicalize(cur_entries) == canonicalize(rat_entries), "genesis manifest entries diverge from ratified dispositions")


def verify_current_registry_authority(
    entry: Mapping[str, Any], reg: Mapping[str, Any], clock: ClockInterval, required_actions: Sequence[tuple[str, str]],
) -> None:
    """Verify `entry` remains active with unchanged identity and required actions in `reg`."""
    matches = [e for e in reg["entries"] if e["key_id"] == entry["key_id"]]
    require(len(matches) == 1, "authority key absent from current state")
    current = matches[0]
    for field in ("public_key_sha256", "principal", "tenant", "role"):
        require(current[field] == entry[field], "authority identity changed")
    require(current["lifecycle_state"] == "active", "authority key currently revoked or expired")
    for schema, action in required_actions:
        require({"schema": schema, "action": action} in current["allowed_actions"], "required action withdrawn from current authority")
    validity(current["validity"], clock.lower_utc)
    validity(current["validity"], clock.upper_utc)


def verify_historical_prerequisites_and_step2(
    governance_root: Path, pins: B2InstallationPins, adr_bytes: bytes
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify fixed Gate-2/run-context/epoch-1..3 chain and pinned Step-2 evidence."""
    require(digest(adr_bytes) == ADR_DIGEST, "ADR bytes mismatch")
    prereq = decomposition_governance.historical_prerequisites(governance_root)
    ident = decomposition_governance.verified_run_context_identity(governance_root)
    if pins.pinned_run_context_locator is not None:
        require(canonicalize(pins.pinned_run_context_locator) == canonicalize(ident["run_context_locator"]), "pinned_run_context_locator mismatch")
    step2_raw = read_regular_file_nofollow_bytes(governance_root / _STEP2_LOCATOR_RELPATH, label="step2_locator")
    step2_loc = loads_strict(step2_raw.decode("utf-8"))
    validate_locator(step2_loc, expected_type=STEP2_SCHEMA)
    require(step2_loc["content_digest"] == STEP2_PINNED_DIGEST, "step2 locator digest mismatch")
    gov_store = NoFollowStore(governance_root / "docs/governance/cell-objects")
    try:
        step2 = read_store_object_nofollow(gov_store, step2_loc, STEP2_SCHEMA)
        require(canonicalize(step2["integrity"]["key_registry_snapshot_locator"]) == canonicalize(ident["prerequisite_epoch3_registry_locator"]), "step2 registry locator mismatch")
        reg3 = read_store_object_nofollow(gov_store, ident["prerequisite_epoch3_registry_locator"], REGISTRY)
    finally:
        gov_store.close()
    p1.verify_historical_signer(step2, reg3, p1.DOMAIN_PREFIXES["legacy_step2_implementation_evidence/v1"], "legacy_step2_evidence_resolve", step2["resolved_at_utc"], required_role="trust_anchor", label="step2")
    require(step2.get("required_state") == "STEP2_IMPLEMENTATION_AUTHORIZED_RUNTIME_BLOCKED" and step2.get("legacy_source_identity") == LEGACY_SOURCE_IDENTITY and step2.get("readiness_evidence", {}).get("state_present") is True and step2.get("authorization_record", {}).get("decision_authorized") is True, "step2 historical evidence invalid")
    return prereq, step2_loc


def _validate_inventory_static(inv: object, *, allow_synthetic_dispositions: bool) -> dict[str, Any]:
    exact_fields(inv, _SOURCE_INVENTORY_KEYS, "manifest.source_inventory")
    require(isinstance(inv, Mapping), "manifest.source_inventory must be a JSON object")
    inv_d = dict(inv)
    inv_scope = inv_d["inventory_scope"]
    exact_fields(inv_scope, _INVENTORY_SCOPE_KEYS, "source_inventory.inventory_scope")
    require(inv_d["$schema"] == "smart_ads/source_inventory/v1" and inv_d["repository"] == scope.REPOSITORY and inv_d["commit_sha"] == scope.BASELINE, "source_inventory: repository/commit mismatch")
    require(inv_scope["$schema"] == "smart_ads/source_inventory_scope/v1" and inv_scope["source_tree_oid"] == scope.TREE, "source_inventory_scope: schema or tree mismatch")
    for k in ("scope_roots", "associated_paths", "inclusion_rules", "explicit_exclusions"):
        require(type(inv_scope[k]) is list and all(type(x) is str for x in inv_scope[k]), f"inventory_scope.{k}: expected str list")
    paths = inv_d["declared_paths"]
    require(type(paths) is list and bool(paths), "source_inventory.declared_paths: expected non-empty list")
    checked_paths = [source_path(p) for p in paths]
    require(len(set(checked_paths)) == len(checked_paths) and checked_paths == sorted(checked_paths, key=lambda s: s.encode("utf-8")), "source_inventory.declared_paths: unsorted or duplicate")
    require(inv_d["declared_paths_digest"] == json_digest(paths) and inv_scope["path_universe_digest"] == inv_d["declared_paths_digest"], "source_inventory: declared_paths_digest mismatch")
    if not allow_synthetic_dispositions:
        require(len(paths) == 44 and inv_d["declared_paths_digest"] == scope.PATH_DIGEST and canonicalize(inv_scope) == canonicalize(_EXPECTED_INVENTORY_SCOPE), "source_inventory: 44-path ratified scope mismatch")
    exp_inv_dig = json_digest({k: v for k, v in inv_d.items() if k != "inventory_digest"})
    require(inv_d["inventory_digest"] == exp_inv_dig, "source_inventory.inventory_digest mismatch")
    return inv_d


_SEL_EXTRA: Final[Mapping[str, set[str]]] = {
    "whole_file": {"file_mode"}, "text_region": {"selector_abi"},
    "ast_symbol": {"symbol_name", "parser_abi", "ast_digest"},
}
_ASSEMBLY_COUPLED_FIELDS: Final[tuple[str, ...]] = (
    "target_layer", "migration_mode", "decision_status", "system_owner",
    "preserved_invariants", "required_tests", "compatibility_surface", "blocking_defects",
)


def _validate_item_static(it: Mapping[str, Any], spans_by_path: dict[str, list[tuple[int, int]]]) -> None:
    sel = it["source_selector"]
    require(isinstance(sel, Mapping) and sel.get("selector_kind") in _SEL_EXTRA, "selector: unknown kind")
    kind = sel["selector_kind"]
    exact_fields(sel, {"selector_kind", "byte_range", "raw_span_digest"} | _SEL_EXTRA[kind], "selector")
    span = sel["byte_range"]
    require(type(span) is list and len(span) == 2 and type(span[0]) is int and type(span[1]) is int, "selector: invalid byte_range")
    require(0 <= span[0] <= span[1] and (span[0] < span[1] or (kind == "whole_file" and span == [0, 0])), "selector: invalid byte_range")
    hash_value(sel["raw_span_digest"])
    if "ast_digest" in sel:
        hash_value(sel["ast_digest"])
    require(canonicalize(dec.make_item(it["source_path"], dict(sel))) == canonicalize(dict(it)), "item: make_item metadata mismatch")
    spans_by_path.setdefault(it["source_path"], []).append((span[0], span[1]))


def _assembly_static(items_by_id: Mapping[str, Mapping[str, Any]], entries: list[dict[str, Any]]) -> None:
    roles = {e["target_selector"]["role"] for e in entries}
    require(len(entries) == 2 and roles == {"decorator", "definition"}, "target: assembly requires exactly one decorator and one definition")
    by_role = {e["target_selector"]["role"]: e for e in entries}
    dec_e, def_e = by_role["decorator"], by_role["definition"]
    a, b = items_by_id[dec_e["inventory_id"]], items_by_id[def_e["inventory_id"]]
    sa, sb = a["source_selector"], b["source_selector"]
    require(
        a["source_path"] == b["source_path"] and sa["selector_kind"] == "text_region"
        and sb["selector_kind"] == "ast_symbol" and sa["byte_range"][1] == sb["byte_range"][0],
        "target: assembly members must be adjacent decorator and AST definition",
    )
    expected_aid = dec.assembly_id(entries)
    for entry, other in ((dec_e, def_e), (def_e, dec_e)):
        ts = entry["target_selector"]
        require(ts["assembly_id"] == expected_aid and ts["companion_inventory_id"] == other["inventory_id"], "target: assembly identity/companion mismatch")
    for field in _ASSEMBLY_COUPLED_FIELDS:
        require(canonicalize(dec_e[field]) == canonicalize(def_e[field]), "target: coupled assembly dispositions disagree")


def _validate_target_groups_static(items_by_id: Mapping[str, Mapping[str, Any]], entries: Sequence[dict[str, Any]]) -> None:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for e in entries:
        if e["target_path"] is not None:
            groups.setdefault((e["target_repository"], e["target_path"]), []).append(e)
    for group in groups.values():
        kinds = {e["target_selector"]["selector_kind"] if e["target_selector"] else None for e in group}
        if (len(group) == 1 and kinds != {"planned_assembly_member"}) or kinds == {"retained_source"}:
            continue
        if kinds == {"planned_assembly_member"}:
            _assembly_static(items_by_id, group)
        else:
            raise ValueError("target: shared target requires complete retained selectors or an assembly")


def _validate_items_and_entries_static(inv_d: Mapping[str, Any], entries: object) -> int:
    items = inv_d["items"]
    require(type(items) is list and bool(items) and type(entries) is list and len(entries) == len(items), "decomposition_manifest: items/entries must be equal-length non-empty lists")
    items_by_id, item_ids, item_paths, spans_by_path = {}, [], set(), {}
    for it in items:
        exact_fields(it, _DECOMP_ITEM_KEYS, "manifest.source_inventory.item")
        iid = validate_strict_id(it["inventory_id"], field_name="item.inventory_id")
        require(iid not in items_by_id, "duplicate item.inventory_id")
        items_by_id[iid] = it
        item_ids.append(iid)
        item_paths.add(source_path(it["source_path"]))
        _validate_item_static(it, spans_by_path)
    for spans in spans_by_path.values():
        end = 0
        for a, b in sorted(spans):
            require(a == end, "inventory: overlapping or gapped source byte ranges")
            end = b
    require(item_paths == set(inv_d["declared_paths"]) and item_ids == sorted(item_ids, key=lambda s: s.encode("utf-8")), "source_inventory: path coverage or item order violation")
    entry_ids: list[str] = []
    for ent in entries:
        exact_fields(ent, dec.FIELDS, "manifest.entry")
        eid = validate_strict_id(ent["inventory_id"], field_name="entry.inventory_id")
        require(eid in items_by_id, "entry.inventory_id not in inventory")
        require(ent["decision_status"] in {"approved", "deferred", "rejected"} and type(ent["blocking_defects"]) is list and len(ent["blocking_defects"]) == 0, "entry invalid decision_status or blocking_defects")
        dec.validate_entry(ent, items_by_id[eid])
        entry_ids.append(eid)
    require(len(set(entry_ids)) == len(item_ids) and set(entry_ids) == set(item_ids), "entries/items inventory_id bijection mismatch")
    _validate_target_groups_static(items_by_id, list(entries))
    return len(entries)


def verify_manifest_link_source_independent(man: Mapping[str, Any], *, allow_synthetic_dispositions: bool) -> None:
    """Validate closed manifest structure, digests, NFC IDs, inventory, entries, and coverage without `--legacy-repo`."""
    check_jcs_safe_ints(man, label="decomposition_manifest")
    exact_fields(dict(man), MANIFEST_CORE_KEYS | {"integrity"}, "decomposition manifest")
    exact_fields(man.get("integrity"), INTEGRITY, "P1 integrity")
    validate_utc_second_timestamp(man["generated_at"], label="manifest.generated_at")
    require(man["manifest_digest"] == dec.manifest_digest(dict(man)), "manifest semantic digest mismatch")
    inv_d = _validate_inventory_static(man["source_inventory"], allow_synthetic_dispositions=allow_synthetic_dispositions)
    n_entries = _validate_items_and_entries_static(inv_d, man["entries"])
    cov = man["coverage_assertion"]
    exact_fields(cov, _COVERAGE_ASSERTION_KEYS, "manifest.coverage_assertion")
    for z in ("unassigned_item_count", "duplicate_assignment_count", "conflict_count"):
        require(safe_int(cov[z], minimum=0, label=f"coverage.{z}") == 0, f"coverage_assertion.{z} must be 0")
    for c in ("inventory_item_count", "entry_count", "assigned_item_count"):
        require(safe_int(cov[c], minimum=1, label=f"coverage.{c}") == n_entries, f"coverage_assertion.{c} mismatch")


def verify_manifest_structure_and_candidate(man: Mapping[str, Any], source: SourceSnapshot) -> None:
    """Verify closed manifest fields, closed P1 integrity, D1 digest, and `build_candidate` parity."""
    verify_manifest_link_source_independent(man, allow_synthetic_dispositions=True)
    expected = dec.build_candidate(source, man["source_inventory"], man["entries"], man["generated_at"], dec.CONTRACT)
    require(expected["validation_status"] == "STRUCTURALLY_VALID", "manifest has pending decisions or blocking defects")
    require(
        canonicalize({k: man[k] for k in MANIFEST_PAYLOAD_ONLY_KEYS})
        == canonicalize({k: expected["payload"][k] for k in MANIFEST_PAYLOAD_ONLY_KEYS}),
        "manifest dispositions/coverage differ from recomputation",
    )


def verify_manifest_supersedes_trio(man: Mapping[str, Any], man_loc: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate `supersedes_manifest_locator`, `supersedes_digest`, and `correction_reason`."""
    sup_raw, sup_dig, reason = man["supersedes_manifest_locator"], man["supersedes_digest"], man["correction_reason"]
    if sup_raw is None:
        require(sup_dig is None and reason is None, "genesis manifest forbids supersedes_digest or correction_reason")
        return None
    require(isinstance(sup_raw, Mapping), "invalid supersedes_manifest_locator")
    sup_loc = copy.deepcopy(dict(sup_raw))
    validate_locator(sup_loc, expected_type=MANIFEST)
    require(canonicalize(sup_loc) != canonicalize(dict(man_loc)), "manifest supersedes cycle detected")
    require(sup_dig == sup_loc["content_digest"], "supersedes_digest mismatch")
    require(sup_dig != man["manifest_digest"], "self-superseding semantic digest")
    validate_strict_id(reason, field_name="correction_reason")
    return sup_loc


def walk_build_supersedes_chain(
    nf_store: Store, sup_loc: dict[str, Any], generated_at: str, scope_obj: Mapping[str, Any],
    *, allow_synthetic: bool, governance_root: Path, ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> None:
    """Walk predecessor manifest chain from `sup_loc` to genesis during build."""
    cur_loc: dict[str, Any] | None = sup_loc
    newer_ts, seen = timestamp(generated_at), set()
    scope_bytes = canonicalize(dict(scope_obj))
    for _ in range(MAX_MANIFEST_CHAIN_STEPS - 1):
        require(cur_loc is not None, "missing predecessor manifest")
        tok = canonicalize(cur_loc)
        require(tok not in seen, "manifest supersedes cycle detected")
        seen.add(tok)
        prev = nf_store.get(cur_loc, MANIFEST)
        verify_manifest_link_source_independent(prev, allow_synthetic_dispositions=allow_synthetic)
        _validate_signer_key_id(prev["integrity"]["key_id"], label="prev.integrity.key_id")
        validate_locator(prev["integrity"]["key_registry_snapshot_locator"], expected_type=REGISTRY)
        prev_ts = timestamp(prev["generated_at"])
        require(newer_ts > prev_ts, "correction generated_at must strictly increase")
        require(canonicalize(prev["source_inventory"]["inventory_scope"]) == scope_bytes, "inventory_scope drift")
        nxt_loc = verify_manifest_supersedes_trio(prev, cur_loc)
        if not allow_synthetic or ratified_dispositions_override is not None:
            check_ratified_parity(
                prev["source_inventory"], prev["entries"], is_genesis=(nxt_loc is None),
                governance_root=governance_root, ratified_dispositions_override=ratified_dispositions_override,
                allow_synthetic_dispositions=allow_synthetic,
            )
        if nxt_loc is None:
            return
        cur_loc, newer_ts = nxt_loc, prev_ts
    raise ValueError("admission: manifest chain exceeds 256 links without genesis")


def _verify_single_manifest_link(
    nf_store: Store, cur_loc: dict[str, Any], *, source: SourceSnapshot, cfg: dict[str, Any],
    profiles: dict[str, dict[str, Any]], pins: B2InstallationPins, tip_reg: dict[str, Any],
    chain_registries_by_epoch: Mapping[int, bytes], clock: ClockInterval, newer: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    man = nf_store.get(cur_loc, MANIFEST)
    verify_manifest_structure_and_candidate(man, source)
    owner, hist_reg = historical(nf_store, man, cfg, profiles, "decomposition_manifest_issue", "decomposition_owner", man["generated_at"])
    require(owner["principal"] == pins.owner_principal and owner["tenant"] == pins.owner_tenant, "decomposition owner binding mismatch")
    _verify_d4_registry_membership(hist_reg, chain_registries_by_epoch, label="manifest")
    verify_current_registry_authority(owner, tip_reg, clock, [(MANIFEST, "decomposition_manifest_issue")])
    require(timestamp(man["generated_at"]) <= clock.bounds()[0], "manifest generated in future")
    sup_loc = verify_manifest_supersedes_trio(man, cur_loc)
    if newer is not None:
        require(timestamp(newer["generated_at"]) > timestamp(man["generated_at"]), "correction generated_at must strictly increase")
        require(canonicalize(newer["source_inventory"]["inventory_scope"]) == canonicalize(man["source_inventory"]["inventory_scope"]), "inventory_scope drift across manifest chain")
    return man, owner, sup_loc


def verify_manifest_chain_d4(
    nf_store: Store, manifest_locator: Mapping[str, Any], *, source: SourceSnapshot, cfg: dict[str, Any],
    profiles: dict[str, dict[str, Any]], pins: B2InstallationPins, tip_reg: dict[str, Any],
    chain_registries_by_epoch: Mapping[int, bytes], clock: ClockInterval, allow_synthetic_dispositions: bool,
    governance_root: Path, ratified_dispositions_override: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify the complete manifest lineage `manifest_locator..genesis` against D4 and `source`."""
    require(type(allow_synthetic_dispositions) is bool, "allow_synthetic_dispositions must be bool")
    if allow_synthetic_dispositions:
        require(pins.allow_synthetic_dispositions is True, "synthetic dispositions require pins.allow_synthetic_dispositions=True")
    require(isinstance(manifest_locator, Mapping), "manifest_locator must be a locator object")
    cur_loc = copy.deepcopy(dict(manifest_locator))
    seen, manifests, locs, owners = set(), [], [], []
    for _ in range(MAX_MANIFEST_CHAIN_STEPS):
        validate_locator(cur_loc, expected_type=MANIFEST)
        tok = canonicalize(cur_loc)
        require(tok not in seen, "manifest supersedes cycle detected")
        seen.add(tok)
        man, owner, sup_loc = _verify_single_manifest_link(
            nf_store, cur_loc, source=source, cfg=cfg, profiles=profiles, pins=pins,
            tip_reg=tip_reg, chain_registries_by_epoch=chain_registries_by_epoch, clock=clock,
            newer=manifests[-1] if manifests else None,
        )
        manifests.append(man)
        locs.append(cur_loc)
        owners.append(owner)
        if not allow_synthetic_dispositions or ratified_dispositions_override is not None:
            check_ratified_parity(
                man["source_inventory"], man["entries"], is_genesis=(sup_loc is None),
                governance_root=governance_root, ratified_dispositions_override=ratified_dispositions_override,
                allow_synthetic_dispositions=allow_synthetic_dispositions,
            )
        if sup_loc is None:
            return manifests, locs, owners
        cur_loc = sup_loc
    raise ValueError("admission: manifest chain exceeds 256 links without genesis")


def _verify_head_state_link(
    nf_store: NoFollowStore, head_loc: dict[str, Any], cfg: dict[str, Any], profiles: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    head = nf_store.get(head_loc, HEAD)
    exact_fields(head, COMMON | TIMES | {"epoch", "current_state_locator", "current_state_digest", "predecessor_head_locator", "predecessor_head_digest"}, "key_state_head")
    verify_anchored_envelope(head, cfg, profiles[HEAD])
    head_ep = safe_int(head["epoch"], minimum=1, label="head.epoch")
    require(isinstance(head.get("current_state_locator"), Mapping), "current_state_locator must be Mapping")
    validate_locator(head["current_state_locator"], expected_type=STATE)
    require(head["current_state_locator"]["content_digest"] == head["current_state_digest"], "head/state digest mismatch")
    state = nf_store.get(head["current_state_locator"], STATE)
    exact_fields(state, COMMON | TIMES | {"epoch", "registry_locator", "predecessor_state_locator", "key_states"}, "key_state")
    verify_anchored_envelope(state, cfg, profiles[STATE])
    state_ep = safe_int(state["epoch"], minimum=1, label="state.epoch")
    require(state_ep == head_ep and state["issued_at_utc"] == head["issued_at_utc"], "head/state mismatch")
    reg = verify_registry_obj(nf_store, state["registry_locator"], cfg, profiles)
    expected_ks = [{"key_id": e["key_id"], "public_key_sha256": e["public_key_sha256"], "lifecycle_state": e["lifecycle_state"]} for e in reg["entries"]]
    require(canonicalize(state["key_states"]) == canonicalize(expected_ks), "key_states/registry mismatch")
    for obj, act in ((head, "current_key_state_head_issue"), (state, "current_key_state_issue")):
        require(canonicalize(obj["integrity"]["key_registry_snapshot_locator"]) == canonicalize(state["registry_locator"]), "head/state registry mismatch")
        historical(nf_store, obj, cfg, profiles, act, "trust_anchor", obj["issued_at_utc"])
    return head, state, reg


def _verify_contiguous_registry_chain(
    nf_store: NoFollowStore, head_regs: list[dict[str, Any]], pins: B2InstallationPins,
    cfg: dict[str, Any], profiles: dict[str, dict[str, Any]], clock: ClockInterval,
) -> tuple[dict[str, Any], Mapping[int, bytes]]:
    h1_ep, pre_locs = safe_int(head_regs[0]["epoch"], minimum=1, label="head_1.reg.epoch"), pins.pinned_pre_head_registry_locators
    if not pre_locs and h1_ep > 1:
        require(cfg["public_key_base64"] == ANCHOR_PUBLIC and h1_ep <= 4, "pre-head registry locators required")
        ident = decomposition_governance.verified_run_context_identity(REPO_ROOT)
        pre_locs = (ident["gate2_registry_locator"], ident["run_registry_locator"], ident["prerequisite_epoch3_registry_locator"])[: h1_ep - 1]
    require(len(pre_locs) == h1_ep - 1, "pre-head registry locator count mismatch")
    regs_by_ep = {ep: verify_registry_obj(nf_store, loc, cfg, profiles) for ep, loc in enumerate(pre_locs, start=1)}
    for ep, r in regs_by_ep.items():
        require(safe_int(r["epoch"], minimum=1, label="pre_reg.epoch") == ep, f"pre-head registry expected epoch {ep}")
    for a, b in zip(head_regs, head_regs[1:]):
        require(safe_int(a["epoch"], minimum=1) <= safe_int(b["epoch"], minimum=1), "registry epoch rollback along head chain")
    for r in head_regs:
        r_ep = safe_int(r["epoch"], minimum=1, label="reg.epoch")
        require(r_ep >= h1_ep, "head registry epoch precedes head_1_reg")
        if r_ep in regs_by_ep:
            require(canonicalize(regs_by_ep[r_ep]) == canonicalize(r), "same-epoch registry fork")
        regs_by_ep[r_ep] = r
    tip_ep = safe_int(head_regs[-1]["epoch"], minimum=1, label="tip_reg.epoch")
    require(len(regs_by_ep) == tip_ep and all(1 <= k <= tip_ep for k in regs_by_ep), "non-contiguous D4 registry chain")
    for ep in range(1, tip_ep):
        _verify_d4_registry_lineage_step(regs_by_ep[ep], regs_by_ep[ep + 1], cfg)
    tip_reg = regs_by_ep[tip_ep]
    anchors = [e for e in tip_reg["entries"] if e["role"] == "trust_anchor" and e["public_key_base64"] == cfg["public_key_base64"]]
    require(len(anchors) == 1 and anchors[0]["lifecycle_state"] == "active", "trust_anchor absent or inactive")
    for sch, act in D4_ANCHOR_ACTIONS:
        require({"schema": sch, "action": act} in anchors[0]["allowed_actions"], f"anchor missing {act}")
    validity(anchors[0]["validity"], clock.lower_utc)
    validity(anchors[0]["validity"], clock.upper_utc)
    return tip_reg, MappingProxyType({ep: canonicalize(r) for ep, r in regs_by_ep.items()})


def recheck_d4_freshness_and_validity(cfg: Mapping[str, Any], verified: Mapping[str, Any], clock: ClockInterval) -> None:
    """Re-verify config validity, D4 proof freshness, and active anchor validity against `clock`."""
    validity(dict(cfg["validity"]), clock.lower_utc)
    validity(dict(cfg["validity"]), clock.upper_utc)
    for key in ("checkpoint", "tip_head", "tip_state"):
        fresh(verified[key], clock)
    anchors = [e for e in verified["tip_reg"]["entries"] if e["role"] == "trust_anchor" and e["public_key_base64"] == cfg["public_key_base64"]]
    require(len(anchors) == 1 and anchors[0]["lifecycle_state"] == "active", "trust_anchor absent or inactive")
    validity(anchors[0]["validity"], clock.lower_utc)
    validity(anchors[0]["validity"], clock.upper_utc)


def verify_d4_key_state_chain(
    store: Store, *, cfg: dict[str, Any], profiles: dict[str, dict[str, Any]],
    pins: B2InstallationPins, checkpoint_locator: dict[str, Any], head_locator: dict[str, Any], clock: ClockInterval,
) -> dict[str, Any]:
    """Verify checkpoint, complete key-state head chain, and contiguous `1..tip` registries."""
    nf_store = as_nofollow_store(store)
    try:
        validity(cfg["validity"], clock.lower_utc)
        validity(cfg["validity"], clock.upper_utc)
        ckpt = nf_store.get(checkpoint_locator, CHECKPOINT)
        exact_fields(ckpt, COMMON | TIMES | {"highest_seen_epoch", "head_digest"}, "checkpoint")
        require(ckpt["integrity"]["key_registry_snapshot_locator"] is None, "checkpoint requires null registry locator")
        verify_anchored_envelope(ckpt, cfg, profiles[CHECKPOINT])
        ckpt_ep = safe_int(ckpt["highest_seen_epoch"], minimum=0, label="highest_seen_epoch")
        require(ckpt["head_digest"] is None if ckpt_ep == 0 else bool(hash_value(ckpt["head_digest"])), "invalid checkpoint head_digest")
        fresh(ckpt, clock)
        cur_loc, head_regs_rev, head_locs_rev, newer = copy.deepcopy(head_locator), [], [], None
        tip_head, tip_state, found_ckpt = None, None, (ckpt_ep == 0)
        for _ in range(256):
            head, state, reg = _verify_head_state_link(nf_store, cur_loc, cfg, profiles)
            if tip_head is None:
                tip_head, tip_state = head, state
                require(head["epoch"] >= ckpt_ep, "head behind checkpoint")
                fresh(head, clock)
                fresh(state, clock)
            if newer is not None:
                require(head["epoch"] + 1 == newer[0]["epoch"] and timestamp(head["issued_at_utc"]) <= timestamp(newer[0]["issued_at_utc"]), "head order invalid")
                require(canonicalize(newer[1]["predecessor_state_locator"]) == canonicalize(head["current_state_locator"]), "state predecessor mismatch")
                require(reg["epoch"] <= newer[2]["epoch"] and (reg["epoch"] != newer[2]["epoch"] or canonicalize(reg) == canonicalize(newer[2])), "registry epoch rollback or fork")
            if head["epoch"] == ckpt_ep:
                require(cur_loc["content_digest"] == ckpt["head_digest"], "checkpoint head digest fork")
                found_ckpt = True
            head_regs_rev.append(reg)
            head_locs_rev.append(cur_loc)
            if head["epoch"] == 1:
                require(head["predecessor_head_locator"] is None and head["predecessor_head_digest"] is None and state["predecessor_state_locator"] is None and found_ckpt, "incomplete genesis head chain")
                tip_reg, by_ep = _verify_contiguous_registry_chain(nf_store, list(reversed(head_regs_rev)), pins, cfg, profiles, clock)
                return {"checkpoint": ckpt, "tip_head": tip_head, "tip_state": tip_state, "tip_reg": tip_reg,
                        "head_chain_locators": tuple(reversed(head_locs_rev)), "chain_registries_by_epoch": by_ep}
            prev_loc = head["predecessor_head_locator"]
            require(isinstance(prev_loc, dict) and prev_loc.get("content_digest") == head["predecessor_head_digest"], "head predecessor missing or digest mismatch")
            newer, cur_loc = (head, state, reg), prev_loc
        raise ValueError("admission: head chain exceeds 256 links")
    finally:
        if nf_store is not store:
            nf_store.close()
