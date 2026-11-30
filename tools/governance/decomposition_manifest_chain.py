"""Cohesive manifest chain, ratified parity, and Step-2 lineage helpers."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from pathlib import Path
from typing import Any, Final

from tools.governance import decomposition as dec, decomposition_governance, p1
from tools.governance.decomposition_d4_builders import (
    NoFollowStore,
    _validate_signer_key_id,
    read_store_object_nofollow,
    validate_strict_id,
    validate_utc_second_timestamp,
)
from tools.governance.decomposition_governance import ADR_DIGEST
from tools.governance.decomposition_local_runtime import B2InstallationPins
from tools.governance.decomposition_runtime import (
    INTEGRITY,
    MANIFEST,
    REGISTRY,
    ClockInterval,
    exact_fields,
    historical,
    require,
    validity,
)
from tools.governance.decomposition_scope import LEGACY_SOURCE_IDENTITY, SourceSnapshot
from tools.governance.gov1_d4_helpers import _verify_d4_registry_membership
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, timestamp, validate_locator
from tools.governance.pr45_wheel_runner import validate_regular_non_symlink_path

STEP2_SCHEMA: Final[str] = "smart_ads/legacy_step2_implementation_evidence/v1"
STEP2_PINNED_DIGEST: Final[str] = "sha256:6d55f97025e983753f6365acd1d1de8c2fe063e205e49e8c9ec8522335fbcb6d"
MAX_MANIFEST_CHAIN_STEPS: Final[int] = 256
MANIFEST_CORE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "$schema",
        "manifest_digest",
        "generated_at",
        "supersedes_manifest_locator",
        "supersedes_digest",
        "correction_reason",
        "source_inventory",
        "coverage_assertion",
        "entries",
    }
)
MANIFEST_PAYLOAD_ONLY_KEYS: Final[tuple[str, ...]] = (
    "generated_at",
    "source_inventory",
    "coverage_assertion",
    "entries",
)
_RATIFIED_RELPATH: Final[Path] = Path("docs/governance/decomposition/ratification/dispositions.ratified.json")
_STEP2_LOCATOR_RELPATH: Final[Path] = Path("docs/governance/legacy-step2/params/legacy_step2_store_put.out")


def as_nofollow_store(store: Store) -> Store:
    """Wrap filesystem `Store` instances with `NoFollowStore`."""
    require(isinstance(store, Store), "invalid Store instance")
    if type(store) is Store:
        return NoFollowStore(store.root)
    return store


def load_ratified_dispositions(governance_root: Path) -> dict[str, Any]:
    """Load and validate `dispositions.ratified.json` from `governance_root`."""
    rat_path = validate_regular_non_symlink_path(
        governance_root / _RATIFIED_RELPATH, expect_dir=False, label="ratified_dispositions"
    )
    data = loads_strict(rat_path.read_text(encoding="utf-8"))
    exact_fields(data, {"artifact_kind", "draft_contract", "inventory", "entries"}, "ratified_dispositions")
    require(
        data["artifact_kind"] == "decomposition_inputs_draft" and data["draft_contract"] == dec.CONTRACT,
        "invalid ratified dispositions contract",
    )
    return data


def check_ratified_parity(
    inventory: Mapping[str, Any],
    entries: Sequence[dict[str, Any]],
    *,
    is_genesis: bool,
    governance_root: Path,
) -> None:
    """Verify exact parity against `dispositions.ratified.json`."""
    ratified = load_ratified_dispositions(governance_root)
    require(
        canonicalize(dict(inventory)) == canonicalize(ratified["inventory"]),
        "manifest inventory diverges from ratified dispositions",
    )
    if is_genesis:
        rat_entries = sorted(ratified["entries"], key=lambda e: e["inventory_id"].encode("utf-8"))
        cur_entries = sorted(entries, key=lambda e: e["inventory_id"].encode("utf-8"))
        require(
            canonicalize(cur_entries) == canonicalize(rat_entries),
            "genesis manifest entries diverge from ratified dispositions",
        )


def verify_current_registry_authority(
    entry: Mapping[str, Any],
    reg: Mapping[str, Any],
    clock: ClockInterval,
    required_actions: Sequence[tuple[str, str]],
) -> None:
    """Verify `entry` remains active with unchanged identity and required actions in `reg`."""
    matches = [e for e in reg["entries"] if e["key_id"] == entry["key_id"]]
    require(len(matches) == 1, "authority key absent from current state")
    current = matches[0]
    for field in ("public_key_sha256", "principal", "tenant", "role"):
        require(current[field] == entry[field], "authority identity changed")
    require(current["lifecycle_state"] == "active", "authority key currently revoked or expired")
    for schema, action in required_actions:
        require(
            {"schema": schema, "action": action} in current["allowed_actions"],
            "required action withdrawn from current authority",
        )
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
        require(
            canonicalize(pins.pinned_run_context_locator) == canonicalize(ident["run_context_locator"]),
            "pinned_run_context_locator mismatch",
        )
    step2_path = validate_regular_non_symlink_path(
        governance_root / _STEP2_LOCATOR_RELPATH, expect_dir=False, label="step2_locator"
    )
    step2_loc = loads_strict(step2_path.read_text(encoding="utf-8"))
    validate_locator(step2_loc, expected_type=STEP2_SCHEMA)
    require(step2_loc["content_digest"] == STEP2_PINNED_DIGEST, "step2 locator digest mismatch")
    gov_store = NoFollowStore(governance_root / "docs/governance/cell-objects")
    step2 = read_store_object_nofollow(gov_store, step2_loc, STEP2_SCHEMA)
    require(
        canonicalize(step2["integrity"]["key_registry_snapshot_locator"])
        == canonicalize(ident["prerequisite_epoch3_registry_locator"]),
        "step2 registry locator mismatch",
    )
    reg3 = read_store_object_nofollow(gov_store, ident["prerequisite_epoch3_registry_locator"], REGISTRY)
    p1.verify_historical_signer(
        step2, reg3, p1.DOMAIN_PREFIXES["legacy_step2_implementation_evidence/v1"],
        "legacy_step2_evidence_resolve", step2["resolved_at_utc"], required_role="trust_anchor", label="step2",
    )
    require(
        step2.get("required_state") == "STEP2_IMPLEMENTATION_AUTHORIZED_RUNTIME_BLOCKED"
        and step2.get("legacy_source_identity") == LEGACY_SOURCE_IDENTITY
        and step2.get("readiness_evidence", {}).get("state_present") is True
        and step2.get("authorization_record", {}).get("decision_authorized") is True,
        "step2 historical evidence invalid",
    )
    return prereq, step2_loc


def verify_manifest_structure_and_candidate(man: Mapping[str, Any], source: SourceSnapshot) -> None:
    """Verify closed manifest fields, closed P1 integrity, D1 digest, and `build_candidate` parity."""
    exact_fields(dict(man), MANIFEST_CORE_KEYS | {"integrity"}, "decomposition manifest")
    exact_fields(man.get("integrity"), INTEGRITY, "P1 integrity")
    validate_utc_second_timestamp(man["generated_at"], label="manifest.generated_at")
    require(man["manifest_digest"] == dec.manifest_digest(dict(man)), "manifest semantic digest mismatch")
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
    nf_store: Store,
    sup_loc: dict[str, Any],
    generated_at: str,
    scope_obj: Mapping[str, Any],
    *,
    allow_synthetic: bool,
    governance_root: Path,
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
        exact_fields(prev, MANIFEST_CORE_KEYS | {"integrity"}, "predecessor manifest")
        exact_fields(prev.get("integrity"), INTEGRITY, "P1 integrity")
        _validate_signer_key_id(prev["integrity"]["key_id"], label="prev.integrity.key_id")
        validate_locator(prev["integrity"]["key_registry_snapshot_locator"], expected_type=REGISTRY)
        prev_ts = timestamp(validate_utc_second_timestamp(prev["generated_at"], label="prev.generated_at"))
        require(newer_ts > prev_ts, "correction generated_at must strictly increase")
        require(prev["manifest_digest"] == dec.manifest_digest(prev), "predecessor manifest_digest mismatch")
        require(canonicalize(prev["source_inventory"]["inventory_scope"]) == scope_bytes, "inventory_scope drift")
        nxt_loc = verify_manifest_supersedes_trio(prev, cur_loc)
        if not allow_synthetic:
            check_ratified_parity(
                prev["source_inventory"], prev["entries"], is_genesis=(nxt_loc is None), governance_root=governance_root
            )
        if nxt_loc is None:
            return
        cur_loc, newer_ts = nxt_loc, prev_ts
    raise ValueError("admission: manifest chain exceeds 256 links without genesis")


def _verify_single_manifest_link(
    nf_store: Store,
    cur_loc: dict[str, Any],
    *,
    source: SourceSnapshot,
    cfg: dict[str, Any],
    profiles: dict[str, dict[str, Any]],
    pins: B2InstallationPins,
    tip_reg: dict[str, Any],
    chain_registries_by_epoch: Mapping[int, bytes],
    clock: ClockInterval,
    newer: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    man = nf_store.get(cur_loc, MANIFEST)
    verify_manifest_structure_and_candidate(man, source)
    owner, hist_reg = historical(
        nf_store, man, cfg, profiles, "decomposition_manifest_issue", "decomposition_owner", man["generated_at"]
    )
    require(owner["principal"] == pins.owner_principal and owner["tenant"] == pins.owner_tenant, "decomposition owner binding mismatch")
    _verify_d4_registry_membership(hist_reg, chain_registries_by_epoch, label="manifest")
    verify_current_registry_authority(owner, tip_reg, clock, [(MANIFEST, "decomposition_manifest_issue")])
    require(timestamp(man["generated_at"]) <= clock.bounds()[0], "manifest generated in future")
    sup_loc = verify_manifest_supersedes_trio(man, cur_loc)
    if newer is not None:
        require(timestamp(newer["generated_at"]) > timestamp(man["generated_at"]), "correction generated_at must strictly increase")
        require(
            canonicalize(newer["source_inventory"]["inventory_scope"]) == canonicalize(man["source_inventory"]["inventory_scope"]),
            "inventory_scope drift across manifest chain",
        )
    return man, owner, sup_loc


def verify_manifest_chain_d4(
    nf_store: Store,
    manifest_locator: Mapping[str, Any],
    *,
    source: SourceSnapshot,
    cfg: dict[str, Any],
    profiles: dict[str, dict[str, Any]],
    pins: B2InstallationPins,
    tip_reg: dict[str, Any],
    chain_registries_by_epoch: Mapping[int, bytes],
    clock: ClockInterval,
    allow_synthetic_dispositions: bool,
    governance_root: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify the complete manifest lineage `manifest_locator..genesis` against D4 and `source`."""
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
        if not allow_synthetic_dispositions:
            check_ratified_parity(
                man["source_inventory"], man["entries"], is_genesis=(sup_loc is None), governance_root=governance_root
            )
        if sup_loc is None:
            return manifests, locs, owners
        cur_loc = sup_loc
    raise ValueError("admission: manifest chain exceeds 256 links without genesis")
