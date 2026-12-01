"""Contract tests for the closed P1 `smart_ads/decomposition_fork_adjudication/v1` envelope."""
from __future__ import annotations

import ast
import base64
import copy
import dataclasses
import hashlib
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.fork_adjudication import DecompositionForkAdjudication
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, p1_content_digest
from smart_ads.contracts.scalars import ClosedValidationError

HEAD = "smart_ads/decomposition_manifest_head/v1"
REGISTRY = "smart_ads/key_authorization_registry/v1"
KEY_ID = "key:ed25519:" + "a" * 64
SIG = base64.b64encode(b"\x01" * 64).decode("ascii")
MODULE = Path(__file__).resolve().parents[2] / "src" / "smart_ads" / "contracts" / "fork_adjudication.py"


def _digest(seed: str) -> str:
    return "sha256:" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _loc(seed: str, artifact_type: str = HEAD) -> ArtifactLocator:
    return ArtifactLocator.from_digest(artifact_type, _digest(seed))


def _jcs_key(loc: ArtifactLocator) -> bytes:
    return canonicalize_jcs(loc.to_dict())


def _tips(n: int = 3) -> tuple[ArtifactLocator, ...]:
    return tuple(sorted((_loc(f"tip-{i}") for i in range(n)), key=_jcs_key))


def _kwargs(**overrides: Any) -> dict[str, Any]:
    tips = _tips()
    observed = _loc("observed")
    base: dict[str, Any] = {
        "adjudication_id": "fork-adjudication-0001",
        "repository": "mbras-tech/mbras-campaigns",
        "commit_sha": "d26c73d8508c7c3d43161fe36a80c44a46bf0f2d",
        "source_tree_oid": "68ff6d6dbd6d7ecaafa3bca7d5de85a54d705798",
        "scope_digest": _digest("scope"),
        "observed_head_locator": observed,
        "observed_head_digest": observed.content_digest,
        "competing_tip_locators": tips,
        "selected_basis_locator": tips[1],
        "rejected_tip_locators": (tips[0], tips[2]),
        "adjudicated_by_ref": "principal:governance-owner",
        "adjudication_reason": "first-protected-merge-wins",
        "rebase_required": True,
        "adjudicated_at_utc": "2026-12-01T12:00:00Z",
    }
    return {**base, **overrides}


def _make(**overrides: Any) -> DecompositionForkAdjudication:
    return DecompositionForkAdjudication(**_kwargs(**overrides))


def _unsigned_integrity() -> P1Integrity:
    return P1Integrity(key_id=KEY_ID, key_registry_snapshot_locator=_loc("registry", REGISTRY))


def _signed_dict() -> dict[str, Any]:
    data = _make(integrity=_unsigned_integrity()).to_dict()
    data["integrity"] = {**data["integrity"], "content_digest": p1_content_digest(data), "signature_base64": SIG}
    return data


def test_class_constants_and_closed_keys() -> None:
    cls = DecompositionForkAdjudication
    assert cls.SCHEMA == "smart_ads/decomposition_fork_adjudication/v1"
    assert cls.P1_DOMAIN_PREFIX == "SMART-ADS:DECOMPOSITION-FORK:V1\n"
    assert len(cls.CORE_KEYS) == 15
    assert cls.KEYS == cls.CORE_KEYS | {"integrity"}
    assert set(_make().to_dict()) == cls.CORE_KEYS


def test_round_trip_unsigned_and_locator() -> None:
    record = _make()
    data = record.to_dict()
    again = DecompositionForkAdjudication.from_dict(copy.deepcopy(data))
    assert again == record
    assert again.to_dict() == data
    loc = record.locator()
    assert loc.artifact_type == DecompositionForkAdjudication.SCHEMA
    assert loc.content_digest == "sha256:" + hashlib.sha256(canonicalize_jcs(data)).hexdigest()


def test_round_trip_signed_with_require_signed() -> None:
    data = _signed_dict()
    record = DecompositionForkAdjudication.from_dict(copy.deepcopy(data), require_signed=True)
    assert record.integrity is not None and record.integrity.is_signed
    assert record.to_dict() == data


def test_require_signed_rejects_missing_or_unsigned_integrity() -> None:
    with pytest.raises(ClosedValidationError):
        DecompositionForkAdjudication.from_dict(_make().to_dict(), require_signed=True)
    unsigned = _make(integrity=_unsigned_integrity()).to_dict()
    DecompositionForkAdjudication.from_dict(copy.deepcopy(unsigned))
    with pytest.raises(ClosedValidationError):
        DecompositionForkAdjudication.from_dict(unsigned, require_signed=True)
    with pytest.raises(ClosedValidationError, match="require_signed"):
        DecompositionForkAdjudication.from_dict(_make().to_dict(), require_signed=1)  # type: ignore[arg-type]


def test_signed_content_digest_parity_enforced() -> None:
    data = _signed_dict()
    tampered = copy.deepcopy(data)
    tampered["adjudication_reason"] = "other-reason"
    with pytest.raises(ClosedValidationError, match="content_digest"):
        DecompositionForkAdjudication.from_dict(tampered, require_signed=True)
    bad_digest = copy.deepcopy(data)
    bad_digest["integrity"]["content_digest"] = _digest("wrong")
    with pytest.raises(ClosedValidationError, match="content_digest"):
        DecompositionForkAdjudication.from_dict(bad_digest, require_signed=True)


@pytest.mark.parametrize("mutation", ["missing", "extra", "schema"])
def test_closed_keys_and_schema(mutation: str) -> None:
    data = _make().to_dict()
    if mutation == "missing":
        del data["rebase_required"]
    elif mutation == "extra":
        data["unexpected"] = 1
    else:
        data["$schema"] = "smart_ads/decomposition_manifest_head/v1"
    with pytest.raises(ClosedValidationError):
        DecompositionForkAdjudication.from_dict(data)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("repository", "mbras-tech/other"),
        ("commit_sha", "0" * 40),
        ("source_tree_oid", "0" * 40),
        ("scope_digest", "sha256:XYZ"),
        ("adjudication_id", " padded "),
        ("adjudication_id", ""),
        ("adjudication_id", "bad\nid"),
        ("adjudication_reason", 7),
        ("adjudicated_by_ref", "operator:someone"),
        ("adjudicated_by_ref", "principal"),
        ("rebase_required", False),
        ("rebase_required", 1),
        ("adjudicated_at_utc", "2026-12-01 12:00:00"),
        ("adjudicated_at_utc", "2026-02-30T00:00:00Z"),
    ],
)
def test_scalar_field_violations(field: str, value: object) -> None:
    with pytest.raises(ClosedValidationError):
        _make(**{field: value})


def test_microsecond_timestamp_accepted() -> None:
    assert _make(adjudicated_at_utc="2026-12-01T12:00:00.123456Z").adjudicated_at_utc.endswith("Z")


def test_observed_head_digest_parity_and_type() -> None:
    with pytest.raises(ClosedValidationError, match="observed_head_digest"):
        _make(observed_head_digest=_digest("other"))
    wrong = _loc("observed", "smart_ads/decomposition_manifest/v1")
    with pytest.raises(ClosedValidationError):
        _make(observed_head_locator=wrong, observed_head_digest=wrong.content_digest)


def test_competing_tips_require_at_least_two() -> None:
    tips = _tips(2)
    _make(competing_tip_locators=tips, selected_basis_locator=tips[0], rejected_tip_locators=(tips[1],))
    with pytest.raises(ClosedValidationError, match="at least 2"):
        _make(competing_tip_locators=(tips[0],), selected_basis_locator=tips[0], rejected_tip_locators=(tips[0],))
    with pytest.raises(ClosedValidationError):
        _make(competing_tip_locators=(), selected_basis_locator=tips[0], rejected_tip_locators=(tips[1],))


def test_tip_tuples_must_be_sorted_and_unique() -> None:
    tips = _tips()
    with pytest.raises(ClosedValidationError, match="sorted"):
        _make(competing_tip_locators=tuple(reversed(tips)))
    with pytest.raises(ClosedValidationError, match="sorted"):
        _make(rejected_tip_locators=(tips[2], tips[0]))
    with pytest.raises(ClosedValidationError, match="duplicate"):
        _make(competing_tip_locators=(tips[0], tips[0], tips[1], tips[2]))
    with pytest.raises(ClosedValidationError, match="duplicate"):
        _make(rejected_tip_locators=(tips[0], tips[0], tips[2]))


def test_tip_locators_must_be_typed_heads() -> None:
    tips = _tips()
    stray = _loc("tip-x", "smart_ads/decomposition_manifest/v1")
    with pytest.raises(ClosedValidationError):
        _make(competing_tip_locators=(*tips, stray))
    with pytest.raises(ClosedValidationError):
        _make(selected_basis_locator=stray)
    with pytest.raises(ClosedValidationError):
        _make(rejected_tip_locators=(tips[0].to_dict(), tips[2]))
    with pytest.raises(ClosedValidationError):
        _make(competing_tip_locators=list(tips)[0])


def test_rejected_tips_must_be_non_empty() -> None:
    with pytest.raises(ClosedValidationError):
        _make(rejected_tip_locators=())


def test_partition_selected_must_be_competing() -> None:
    with pytest.raises(ClosedValidationError, match="member of competing"):
        _make(selected_basis_locator=_loc("outsider"))


def test_partition_selected_must_not_be_rejected() -> None:
    tips = _tips()
    with pytest.raises(ClosedValidationError, match="rejected_tip_locators"):
        _make(rejected_tip_locators=tips)


def test_partition_complement_must_be_exact() -> None:
    tips = _tips()
    with pytest.raises(ClosedValidationError, match="∪"):
        _make(rejected_tip_locators=(tips[0],))
    outsider = _loc("outsider")
    rejected = tuple(sorted((tips[0], tips[2], outsider), key=_jcs_key))
    with pytest.raises(ClosedValidationError, match="∪"):
        _make(rejected_tip_locators=rejected)


def test_list_inputs_are_normalized_to_tuples() -> None:
    tips = _tips()
    record = _make(competing_tip_locators=list(tips), rejected_tip_locators=[tips[0], tips[2]])
    assert type(record.competing_tip_locators) is tuple
    assert type(record.rejected_tip_locators) is tuple


def test_from_dict_rejects_non_list_tip_arrays() -> None:
    data = _make().to_dict()
    data["competing_tip_locators"] = tuple(data["competing_tip_locators"])
    with pytest.raises(ClosedValidationError, match="JSON array"):
        DecompositionForkAdjudication.from_dict(data)


def test_record_is_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        _make().rebase_required = False  # type: ignore[misc]


def test_module_budgets_and_layering() -> None:
    for path in (MODULE, Path(__file__).resolve()):
        source = path.read_text(encoding="utf-8")
        assert len(source.splitlines()) <= 550, path
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.end_lineno is not None
                assert node.end_lineno - node.lineno + 1 <= 49, (path, node.name)
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    allowed = {
        "smart_ads.contracts.activation_reconciliation",
        "smart_ads.contracts.effects",
        "smart_ads.contracts.jcs",
        "smart_ads.contracts.scalars",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("smart_ads"):
            assert node.module in allowed, node.module
        if isinstance(node, ast.Import):
            assert not any(alias.name.startswith("smart_ads") for alias in node.names)
