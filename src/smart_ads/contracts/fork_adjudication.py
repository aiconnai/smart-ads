"""Closed P1 `smart_ads/decomposition_fork_adjudication/v1` envelope (ADR-0001 §9.2)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar, Final

from smart_ads.contracts.effects import (
    _P1EnvelopeBase, _require_json_list, _require_locator_digest_pair, _sorted_locator_tuple,
    _split_p1_envelope, _strict_id, _strict_str, _typed_locator, _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.scalars import (
    ClosedValidationError, validate_envelope_timestamp_utc, validate_opaque_ref, validate_sha256_prefixed,
)

_DECOMP_HEAD_SCHEMA: Final[str] = "smart_ads/decomposition_manifest_head/v1"
_LEGACY_REPOSITORY: Final[str] = "mbras-tech/mbras-campaigns"
_LEGACY_BASELINE_COMMIT: Final[str] = "d26c73d8508c7c3d43161fe36a80c44a46bf0f2d"
_LEGACY_BASELINE_TREE: Final[str] = "68ff6d6dbd6d7ecaafa3bca7d5de85a54d705798"
_MIN_COMPETING_TIPS: Final[int] = 2
_LABEL: Final[str] = "decomposition_fork_adjudication"


def _require_literal(value: object, expected: str, *, field_name: str) -> str:
    checked = _strict_str(value, field_name=field_name)
    if checked != expected:
        raise ClosedValidationError(f"{field_name}: expected {expected!r}, got {checked!r}")
    return checked


def _validate_partition(
    competing: tuple[ArtifactLocator, ...], selected: ArtifactLocator, rejected: tuple[ArtifactLocator, ...]
) -> None:
    if len(competing) < _MIN_COMPETING_TIPS:
        raise ClosedValidationError(f"{_LABEL}.competing_tip_locators: expected at least {_MIN_COMPETING_TIPS} tips")
    if selected not in competing:
        raise ClosedValidationError(f"{_LABEL}.selected_basis_locator: must be a member of competing_tip_locators")
    if selected in rejected:
        raise ClosedValidationError(f"{_LABEL}.selected_basis_locator: must not be a member of rejected_tip_locators")
    if set(competing) != {selected, *rejected}:
        raise ClosedValidationError(
            f"{_LABEL}: competing_tip_locators must equal {{selected_basis_locator}} ∪ rejected_tip_locators"
        )


def _head_tuple_from_json(m: Any, key: str) -> tuple[ArtifactLocator, ...]:
    raw = _require_json_list(m, key, label=_LABEL)
    return tuple(ArtifactLocator.from_dict(r, expected_type=_DECOMP_HEAD_SCHEMA) for r in raw)


@dataclass(frozen=True, slots=True)
class DecompositionForkAdjudication(_P1EnvelopeBase):
    """Closed P1 decomposition fork adjudication (15 core + `integrity` = 16 keys, ADR-0001 §9.2)."""

    SCHEMA: ClassVar[str] = "smart_ads/decomposition_fork_adjudication/v1"
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema adjudication_id repository commit_sha source_tree_oid scope_digest "
        "observed_head_locator observed_head_digest competing_tip_locators selected_basis_locator "
        "rejected_tip_locators adjudicated_by_ref adjudication_reason rebase_required adjudicated_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = _LABEL

    adjudication_id: str
    repository: str
    commit_sha: str
    source_tree_oid: str
    scope_digest: str
    observed_head_locator: ArtifactLocator
    observed_head_digest: str
    competing_tip_locators: tuple[ArtifactLocator, ...]
    selected_basis_locator: ArtifactLocator
    rejected_tip_locators: tuple[ArtifactLocator, ...]
    adjudicated_by_ref: str
    adjudication_reason: str
    rebase_required: bool
    adjudicated_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = _LABEL
        _strict_id(self.adjudication_id, field_name=f"{label}.adjudication_id")
        _require_literal(self.repository, _LEGACY_REPOSITORY, field_name=f"{label}.repository")
        _require_literal(self.commit_sha, _LEGACY_BASELINE_COMMIT, field_name=f"{label}.commit_sha")
        _require_literal(self.source_tree_oid, _LEGACY_BASELINE_TREE, field_name=f"{label}.source_tree_oid")
        validate_sha256_prefixed(_strict_str(self.scope_digest, field_name=f"{label}.scope_digest"), field_name=f"{label}.scope_digest")
        _require_locator_digest_pair(
            self.observed_head_locator, self.observed_head_digest, expected_type=_DECOMP_HEAD_SCHEMA,
            loc_field=f"{label}.observed_head_locator", digest_field=f"{label}.observed_head_digest",
        )
        self._validate_tips()
        validate_opaque_ref(
            _strict_str(self.adjudicated_by_ref, field_name=f"{label}.adjudicated_by_ref"),
            field_name=f"{label}.adjudicated_by_ref", expected_prefix="principal",
        )
        _strict_id(self.adjudication_reason, field_name=f"{label}.adjudication_reason")
        if type(self.rebase_required) is not bool or self.rebase_required is not True:
            raise ClosedValidationError(f"{label}.rebase_required: must be literal bool True")
        validate_envelope_timestamp_utc(self.adjudicated_at_utc, field_name=f"{label}.adjudicated_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_tips(self) -> None:
        label = _LABEL
        competing = _sorted_locator_tuple(
            self.competing_tip_locators, field_name=f"{label}.competing_tip_locators",
            expected_type=_DECOMP_HEAD_SCHEMA, allow_empty=False,
        )
        selected = _typed_locator(
            self.selected_basis_locator, field_name=f"{label}.selected_basis_locator", expected_type=_DECOMP_HEAD_SCHEMA
        )
        rejected = _sorted_locator_tuple(
            self.rejected_tip_locators, field_name=f"{label}.rejected_tip_locators",
            expected_type=_DECOMP_HEAD_SCHEMA, allow_empty=False,
        )
        _validate_partition(competing, selected, rejected)
        object.__setattr__(self, "competing_tip_locators", competing)
        object.__setattr__(self, "rejected_tip_locators", rejected)

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> DecompositionForkAdjudication:
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=_LABEL, require_signed=require_signed
        )
        return cls(
            adjudication_id=m["adjudication_id"], repository=m["repository"], commit_sha=m["commit_sha"],
            source_tree_oid=m["source_tree_oid"], scope_digest=m["scope_digest"],
            observed_head_locator=ArtifactLocator.from_dict(m["observed_head_locator"], expected_type=_DECOMP_HEAD_SCHEMA),
            observed_head_digest=m["observed_head_digest"],
            competing_tip_locators=_head_tuple_from_json(m, "competing_tip_locators"),
            selected_basis_locator=ArtifactLocator.from_dict(m["selected_basis_locator"], expected_type=_DECOMP_HEAD_SCHEMA),
            rejected_tip_locators=_head_tuple_from_json(m, "rejected_tip_locators"),
            adjudicated_by_ref=m["adjudicated_by_ref"], adjudication_reason=m["adjudication_reason"],
            rebase_required=m["rebase_required"], adjudicated_at_utc=m["adjudicated_at_utc"], integrity=integrity,
        )


__all__ = ["DecompositionForkAdjudication"]
