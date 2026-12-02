"""Contract tests for Subprojeto 15 Wave 1B `readiness_manifest` (migration manifest + validation record).

Every check uses `_expect` / `pytest.raises` so the suite stays live under ``python -O``.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import smart_ads.contracts as contracts_pkg
from smart_ads.contracts.consumer import (
    ConsumerFeatureFlagContract,
    IbviAdsDelegationContract,
    TripartiteCanonicalSide,
    TripartiteConsumerSide,
    TripartiteGitArtifactRef,
    TripartiteLegacySide,
    TripartiteTarget,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, jcs_sha256
import smart_ads.contracts.readiness_manifest as rm_mod
from smart_ads.contracts.readiness_manifest import (
    LIVE_CERTIFICATION_HEAD_SCHEMA,
    MANIFEST_PREREQUISITE_SLOTS,
    MANIFEST_SCHEMAS,
    ManifestPrerequisiteSlot,
    ManifestValidationRecord,
    MigrationManifest,
    compute_effect_proof_set_digest,
    compute_resolved_graph_digest,
)
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.seam import LegacySeamContract, LegacySeamRelease, SeamGitArtifactRef, WheelObjectLocator
from tests.contract._s14_instances import (
    _digest,
    _expect,
    _sign,
    expect_line_budgets,
    expect_no_asserts,
    expect_pure_contract_module,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MODULE_PATH = _REPO_ROOT / "src" / "smart_ads" / "contracts" / "readiness_manifest.py"
_RUN = "smart_ads/migration_run_context/v1"
_CLOCK = "smart_ads/clock_attestation/v1"
_EFFECT = "smart_ads/effect_proof/v1"
_EXPECTED_SLOTS = (
    ("decomposition_manifest", "smart_ads/decomposition_manifest/v1"),
    ("delivery_mode_decision", "smart_ads/delivery_mode_decision_receipt/v1"),
    ("legacy_live_read_activation", "smart_ads/smart_ads_live_read_activation_receipt/v1"),
    ("gov1_convergence", "smart_ads/gov1_convergence_record/v1"),
    ("certification_7a", "smart_ads/certification_7a_record/v1"),
    ("gate3_selection", "smart_ads/gate3_selection_receipt/v1"),
    ("workload_identity_effect_proof", _EFFECT),
    ("deployment_config_effect_proof", _EFFECT),
    ("candidate_live_call_7b_effect_proof", _EFFECT),
    ("reference_live_call_7b_effect_proof", _EFFECT),
    ("certification_7b", "smart_ads/certification_7b_record/v1"),
    ("live_certification_transition", "smart_ads/live_certification_transition/v1"),
    ("live_certification_certificate", "smart_ads/live_certification_certificate/v1"),
    ("seam_parity", "smart_ads/seam_parity_record/v1"),
    ("shadow_mode_effect_proof", _EFFECT),
    ("shadow_acceptance", "smart_ads/shadow_acceptance_record/v1"),
    ("operational_read_proof_set", "smart_ads/operational_read_proof_set/v1"),
    ("rollback_test_effect_proof", _EFFECT),
    ("rollback_test_receipt", "smart_ads/rollback_test_receipt/v1"),
)


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.from_digest(schema, _digest(tag))


def _raises(fn: Callable[[], object], message: str) -> None:
    with pytest.raises(ClosedValidationError):
        fn()
        raise AssertionError(f"expected ClosedValidationError: {message}")


def _git_ref(path: str, tag: str) -> TripartiteGitArtifactRef:
    return TripartiteGitArtifactRef(path, tag * 40, _digest(f"file:{path}"), _loc(GitArtifactProvenance.SCHEMA, f"prov:{path}"))


def _tripartite() -> TripartiteTarget:
    contract_loc = _loc(LegacySeamContract.SCHEMA, "seam-contract")
    seam_art = SeamGitArtifactRef("src/seam.py", "a" * 40, _digest("seam-file"), _loc(GitArtifactProvenance.SCHEMA, "seam-prov"))
    legacy = TripartiteLegacySide(
        "mbras-tech/mbras-campaigns", "1" * 40, _loc(LegacySeamRelease.SCHEMA, "seam-release"), seam_art,
        contract_loc, contract_loc.content_digest,
    )
    whl = WheelObjectLocator.for_wheel_bytes(b"PK\x03\x04-smart-ads-wheel")
    canonical = TripartiteCanonicalSide("aiconnai/smart-ads", "b" * 40, whl, whl.wheel_digest, _loc("smart_ads/wheel_build_provenance/v1", "wheel-prov"))
    consumer = TripartiteConsumerSide(
        "limaronaldo/hermes-ronaldo", "c" * 40, _git_ref("adapters/ibvi.py", "d"), _git_ref("flags/ibvi.py", "e"),
        _loc(ConsumerFeatureFlagContract.SCHEMA, "ff"), _loc(IbviAdsDelegationContract.SCHEMA, "deleg"), _digest("consumer"),
    )
    return TripartiteTarget(legacy, canonical, consumer)


def _slots() -> tuple[ManifestPrerequisiteSlot, ...]:
    return tuple(ManifestPrerequisiteSlot(name, _loc(schema, f"slot:{name}")) for name, schema in _EXPECTED_SLOTS)


def _manifest_core() -> dict[str, Any]:
    return MigrationManifest(
        migration_run_context_locator=_loc(_RUN, "run"), generated_at_utc="2026-12-01T10:00:00Z",
        live_certification_head_locator=_loc(LIVE_CERTIFICATION_HEAD_SCHEMA, "head"),
        tripartite_target=_tripartite(), prerequisite_locators=_slots(),
    ).to_dict()


def _resolved() -> tuple[ArtifactLocator, ...]:
    locs = [_loc(_RUN, "run"), _loc(rm_mod.MIGRATION_MANIFEST_SCHEMA, "manifest"), _loc(_EFFECT, "e1"), _loc(_EFFECT, "e2")]
    return tuple(sorted(locs, key=lambda loc: canonicalize_jcs(loc.to_dict())))


def _record_core() -> dict[str, Any]:
    head = _loc(LIVE_CERTIFICATION_HEAD_SCHEMA, "head")
    resolved = _resolved()
    out: dict[str, Any] = {
        "$schema": rm_mod.MANIFEST_VALIDATION_RECORD_SCHEMA,
        "migration_run_context_locator": _loc(_RUN, "run").to_dict(),
        "manifest_locator": _loc(rm_mod.MIGRATION_MANIFEST_SCHEMA, "manifest").to_dict(),
        "observed_live_certification_head_locator": head.to_dict(),
        "observed_live_certification_head_epoch": 3,
        "observed_live_certification_head_digest": head.content_digest,
        "clock_attestation_locator": _loc(_CLOCK, "clock").to_dict(),
        "validated_at_utc": "2026-12-01T10:05:00.123456Z",
        "resolved_locator_set": [loc.to_dict() for loc in resolved],
        "resolved_graph_digest": compute_resolved_graph_digest(resolved),
        "validation_status": "PASS",
    }
    for name in rm_mod._RECORD_DIGEST_FIELDS:
        out[name] = _digest(name)
    return out


# --- module hygiene -----------------------------------------------------------------------
def test_module_is_pure_bounded_and_assert_free() -> None:
    expect_pure_contract_module(_MODULE_PATH)
    expect_line_budgets(_MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))


def test_all_is_sorted_unique_and_collision_free() -> None:
    exported = rm_mod.__all__
    _expect(exported == sorted(exported, key=lambda s: s.encode("utf-8")), "__all__ must be UTF-8 sorted")
    _expect(len(set(exported)) == len(exported), "__all__ must be unique")
    _expect(all(hasattr(rm_mod, name) for name in exported), "__all__ names must resolve")
    _expect(all(getattr(contracts_pkg, name, None) is getattr(rm_mod, name) for name in exported), "re-export mismatch")


def test_schema_constants_and_domain_prefixes() -> None:
    _expect(MANIFEST_SCHEMAS == ("smart_ads/migration_manifest/v1", "smart_ads/manifest_validation_record/v1"), "schemas")
    _expect(MigrationManifest.P1_DOMAIN_PREFIX == "SMART-ADS:MIGRATION-MANIFEST:V1\n", "manifest prefix")
    _expect(ManifestValidationRecord.P1_DOMAIN_PREFIX == "SMART-ADS:MANIFEST-VALIDATION:V1\n", "record prefix")
    _expect(all(schema in ADR_P1_DOMAIN_PREFIXES for schema in MANIFEST_SCHEMAS), "ADR prefixes registered")
    _expect(len(MigrationManifest.CORE_KEYS) == 6 and len(MigrationManifest.KEYS) == 7, "manifest key counts")
    _expect(len(ManifestValidationRecord.CORE_KEYS) == 20 and len(ManifestValidationRecord.KEYS) == 21, "record key counts")


def test_prerequisite_slots_constant_is_exact() -> None:
    _expect(MANIFEST_PREREQUISITE_SLOTS == _EXPECTED_SLOTS, "exact ordered 19-tuple")
    _expect(len({name for name, _ in MANIFEST_PREREQUISITE_SLOTS}) == 19, "unique slot names")


# --- ManifestPrerequisiteSlot -------------------------------------------------------------
def test_prerequisite_slot_round_trip_and_rejections() -> None:
    slot = ManifestPrerequisiteSlot("seam_parity", _loc("smart_ads/seam_parity_record/v1", "sp"))
    _expect(ManifestPrerequisiteSlot.from_dict(slot.to_dict()) == slot, "round trip")
    _expect(set(slot.to_dict()) == {"slot", "locator"}, "2 closed keys")
    raw = slot.to_dict()
    _raises(lambda: ManifestPrerequisiteSlot.from_dict({**raw, "extra": 1}), "extra key")
    _raises(lambda: ManifestPrerequisiteSlot.from_dict({"slot": "seam_parity"}), "missing locator")
    _raises(lambda: ManifestPrerequisiteSlot.from_dict({**raw, "slot": "unknown"}), "unknown slot")
    _raises(lambda: ManifestPrerequisiteSlot.from_dict({**raw, "slot": 7}), "non-str slot")
    _raises(lambda: ManifestPrerequisiteSlot.from_dict({**raw, "locator": _loc(_EFFECT, "x").to_dict()}), "wrong type")
    _raises(lambda: ManifestPrerequisiteSlot.from_dict({**raw, "locator": None}), "null locator")
    _raises(lambda: ManifestPrerequisiteSlot("seam_parity", raw["locator"]), "dict locator")
    _raises(lambda: ManifestPrerequisiteSlot("seam_parity", _loc(_EFFECT, "x")), "wrong artifact type")


# --- MigrationManifest --------------------------------------------------------------------
def test_manifest_unsigned_and_signed_round_trip() -> None:
    core = _manifest_core()
    _expect(set(core) == MigrationManifest.CORE_KEYS, "unsigned to_dict keys")
    unsigned = MigrationManifest.from_dict(core)
    _expect(unsigned.to_dict() == core and unsigned.integrity is None, "unsigned round trip")
    _raises(lambda: MigrationManifest.from_dict(core, require_signed=True), "unsigned under require_signed")
    signed_raw = _sign(core)
    signed = MigrationManifest.from_dict(signed_raw, require_signed=True)
    _expect(signed.to_dict() == signed_raw and set(signed_raw) == MigrationManifest.KEYS, "signed round trip")
    _expect(MigrationManifest.from_dict(signed_raw) == signed, "signed parses without require_signed")
    _expect(signed.locator().artifact_type == "smart_ads/migration_manifest/v1", "locator type")
    tampered = {**signed_raw, "generated_at_utc": "2026-12-01T10:00:01Z"}
    _raises(lambda: MigrationManifest.from_dict(tampered), "content digest mismatch")
    _raises(lambda: MigrationManifest.from_dict(core, require_signed="yes"), "non-bool require_signed")  # type: ignore[arg-type]


def test_manifest_slot_locator_helper() -> None:
    manifest = MigrationManifest.from_dict(_manifest_core())
    for name, schema in _EXPECTED_SLOTS:
        _expect(manifest.slot_locator(name) == _loc(schema, f"slot:{name}"), f"slot_locator({name})")
    _raises(lambda: manifest.slot_locator("unknown"), "unknown slot name")
    _raises(lambda: manifest.slot_locator(None), "non-str slot name")  # type: ignore[arg-type]


def _with_slots(slots: list[Any]) -> dict[str, Any]:
    return {**_manifest_core(), "prerequisite_locators": slots}


def test_manifest_rejects_malformed_prerequisite_lists() -> None:
    raw = _manifest_core()["prerequisite_locators"]
    swapped = [raw[1], raw[0], *raw[2:]]
    wrong_type = [*raw[:-1], {"slot": "rollback_test_receipt", "locator": _loc(_EFFECT, "x").to_dict()}]
    duplicate = [*raw[:-1], raw[-2]]
    cases: dict[str, Any] = {
        "missing": raw[:-1], "extra": [*raw, raw[0]], "duplicate": duplicate, "reordered": swapped,
        "null element": [*raw[:-1], None], "wrong artifact type": wrong_type, "empty": [],
        "tuple not JSON list": tuple(raw), "string": "slots", "null": None, "mapping": {"a": 1},
        "slot extra key": [*raw[:-1], {**raw[-1], "x": 1}], "string element": [*raw[:-1], "rollback_test_receipt"],
    }
    for label, slots in cases.items():
        _raises(lambda slots=slots: MigrationManifest.from_dict(_with_slots(slots)), f"prerequisite_locators: {label}")


def test_manifest_direct_construction_rejects_bad_slots() -> None:
    good = MigrationManifest.from_dict(_manifest_core())
    slots = good.prerequisite_locators
    _expect(type(slots) is tuple, "normalized to tuple")
    _expect(replace(good, prerequisite_locators=list(slots)).prerequisite_locators == slots, "list normalized")
    for label, bad in {
        "short": slots[:-1], "reordered": (slots[1], slots[0], *slots[2:]), "dict element": (*slots[:-1], slots[-1].to_dict()),
        "none": None, "duplicate": (*slots[:-1], slots[-2]),
    }.items():
        _raises(lambda bad=bad: replace(good, prerequisite_locators=bad), f"direct slots: {label}")


def test_manifest_rejects_bad_scalar_and_locator_fields() -> None:
    core = _manifest_core()
    tri = core["tripartite_target"]
    cases: dict[str, dict[str, Any]] = {
        "wrong $schema": {"$schema": "smart_ads/manifest_validation_record/v1"},
        "run ctx type": {"migration_run_context_locator": _loc(_EFFECT, "x").to_dict()},
        "head type": {"live_certification_head_locator": _loc(_RUN, "x").to_dict()},
        "timestamp": {"generated_at_utc": "2026-12-01 10:00:00"},
        "timestamp type": {"generated_at_utc": 1},
        "tripartite digest": {"tripartite_target": {**tri, "tripartite_digest": _digest("forged")}},
        "tripartite missing key": {"tripartite_target": {k: v for k, v in tri.items() if k != "tripartite_digest"}},
        "tripartite null": {"tripartite_target": None},
        "tripartite list": {"tripartite_target": [tri]},
        "extra key": {"extra": 1},
    }
    for label, patch in cases.items():
        _raises(lambda patch=patch: MigrationManifest.from_dict({**core, **patch}), f"manifest: {label}")
    _raises(lambda: MigrationManifest.from_dict({k: v for k, v in core.items() if k != "generated_at_utc"}), "missing key")
    _raises(lambda: MigrationManifest.from_dict([core]), "non-mapping envelope")


def test_manifest_direct_construction_rejects_bad_objects() -> None:
    good = MigrationManifest.from_dict(_manifest_core())
    _raises(lambda: replace(good, tripartite_target=good.tripartite_target.to_dict()), "tripartite as dict")
    _raises(lambda: replace(good, live_certification_head_locator=good.live_certification_head_locator.to_dict()), "dict locator")
    _raises(lambda: replace(good, migration_run_context_locator=_loc(_EFFECT, "x")), "wrong run ctx type")
    _raises(lambda: replace(good, integrity="sig"), "bogus integrity")


# --- ManifestValidationRecord -------------------------------------------------------------
def test_record_unsigned_and_signed_round_trip() -> None:
    core = _record_core()
    _expect(set(core) == ManifestValidationRecord.CORE_KEYS, "record core keys")
    rec = ManifestValidationRecord.from_dict(core)
    _expect(rec.to_dict() == core and rec.integrity is None, "unsigned round trip")
    _expect(rec.resolved_locator_set == _resolved(), "resolved set parsed")
    _raises(lambda: ManifestValidationRecord.from_dict(core, require_signed=True), "unsigned under require_signed")
    signed_raw = _sign(core)
    signed = ManifestValidationRecord.from_dict(signed_raw, require_signed=True)
    _expect(signed.to_dict() == signed_raw and set(signed_raw) == ManifestValidationRecord.KEYS, "signed round trip")
    _raises(lambda: ManifestValidationRecord.from_dict({**signed_raw, "observed_live_certification_head_epoch": 4}), "tampered")


def test_record_manifest_digest_is_shape_only() -> None:
    core = _record_core()
    _expect(core["manifest_digest"] != ArtifactLocator.from_dict(core["manifest_locator"]).content_digest, "fixture differs")
    ManifestValidationRecord.from_dict(core)
    _raises(lambda: ManifestValidationRecord.from_dict({**core, "manifest_digest": "sha256:XYZ"}), "bad manifest_digest")


def test_record_rejects_bad_digest_fields() -> None:
    core = _record_core()
    for name in rm_mod._RECORD_DIGEST_FIELDS:
        for bad in ("sha256:" + "A" * 64, "", None, "md5:" + "0" * 32, 1):
            _raises(lambda name=name, bad=bad: ManifestValidationRecord.from_dict({**core, name: bad}), f"{name}={bad!r}")


def test_record_rejects_bad_head_binding_and_status() -> None:
    core = _record_core()
    cases: dict[str, dict[str, Any]] = {
        "head digest mismatch": {"observed_live_certification_head_digest": _digest("other")},
        "epoch zero": {"observed_live_certification_head_epoch": 0},
        "epoch bool": {"observed_live_certification_head_epoch": True},
        "epoch str": {"observed_live_certification_head_epoch": "3"},
        "epoch float": {"observed_live_certification_head_epoch": 3.0},
        "epoch overflow": {"observed_live_certification_head_epoch": 2**53},
        "status FAIL": {"validation_status": "FAIL"},
        "status lower": {"validation_status": "pass"},
        "status null": {"validation_status": None},
        "validated_at": {"validated_at_utc": "2026-12-01T10:05:00.12Z"},
        "manifest locator type": {"manifest_locator": _loc(_RUN, "x").to_dict()},
        "head locator type": {"observed_live_certification_head_locator": _loc(_RUN, "x").to_dict()},
        "clock locator type": {"clock_attestation_locator": _loc(_RUN, "x").to_dict()},
        "run locator type": {"migration_run_context_locator": _loc(_CLOCK, "x").to_dict()},
        "wrong $schema": {"$schema": "smart_ads/migration_manifest/v1"},
        "extra key": {"extra": 1},
    }
    for label, patch in cases.items():
        _raises(lambda patch=patch: ManifestValidationRecord.from_dict({**core, **patch}), f"record: {label}")


def test_record_rejects_bad_resolved_locator_set() -> None:
    core = _record_core()
    raw = core["resolved_locator_set"]
    cases: dict[str, Any] = {
        "empty": [], "unsorted": list(reversed(raw)), "duplicate": [raw[0], *raw],
        "tuple not JSON list": tuple(raw), "null": None, "string": "x", "null element": [*raw, None],
        "malformed element": [*raw[:-1], {"artifact_type": _EFFECT}],
    }
    for label, value in cases.items():
        patch = {"resolved_locator_set": value}
        _raises(lambda patch=patch: ManifestValidationRecord.from_dict({**core, **patch}), f"resolved: {label}")
    shorter = raw[:-1]
    stale = {**core, "resolved_locator_set": shorter}
    _raises(lambda: ManifestValidationRecord.from_dict(stale), "graph digest stale after removal")
    _raises(lambda: ManifestValidationRecord.from_dict({**core, "resolved_graph_digest": _digest("forged")}), "forged graph")


def test_record_direct_construction_rejects_non_locators() -> None:
    good = ManifestValidationRecord.from_dict(_record_core())
    locs = good.resolved_locator_set
    _raises(lambda: replace(good, resolved_locator_set=tuple(loc.to_dict() for loc in locs)), "dict elements")
    _raises(lambda: replace(good, resolved_locator_set=tuple(reversed(locs))), "unsorted tuple")
    _raises(lambda: replace(good, resolved_locator_set=frozenset(locs)), "unordered set")
    _expect(replace(good, resolved_locator_set=list(locs)).resolved_locator_set == locs, "list normalized to tuple")


# --- digest helpers -----------------------------------------------------------------------
def test_compute_resolved_graph_digest() -> None:
    locs = _resolved()
    _expect(compute_resolved_graph_digest(locs) == jcs_sha256([loc.to_dict() for loc in locs]), "preimage")
    _expect(compute_resolved_graph_digest(list(locs)) == compute_resolved_graph_digest(locs), "list == tuple")
    for label, bad in {
        "empty": (), "unsorted": tuple(reversed(locs)), "duplicate": (locs[0], *locs), "dicts": tuple(loc.to_dict() for loc in locs),
        "generator": (loc for loc in locs), "none": None, "string": "x",
    }.items():
        _raises(lambda bad=bad: compute_resolved_graph_digest(bad), f"resolved graph digest: {label}")


def test_compute_effect_proof_set_digest() -> None:
    effects = [_loc(_EFFECT, f"effect:{i}") for i in range(6)]
    ordered = sorted(effects, key=lambda loc: canonicalize_jcs(loc.to_dict()))
    expected = jcs_sha256([loc.to_dict() for loc in ordered])
    _expect(compute_effect_proof_set_digest(effects) == expected, "sorted preimage")
    _expect(compute_effect_proof_set_digest(reversed(effects)) == expected, "order independent")
    _expect(compute_effect_proof_set_digest([*effects, effects[0], effects[3]]) == expected, "deduplicated")
    _expect(compute_effect_proof_set_digest(effects[:1]) == jcs_sha256([effects[0].to_dict()]), "singleton")
    for label, bad in {
        "empty": [], "wrong type": [*effects, _loc(_RUN, "run")], "dict element": [effects[0].to_dict()],
        "none element": [None], "none": None, "string": "x", "mapping": {"a": effects[0]},
    }.items():
        _raises(lambda bad=bad: compute_effect_proof_set_digest(bad), f"effect proof set digest: {label}")
