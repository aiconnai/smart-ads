"""Gate-3 selection chain and authenticated clock monotonicity verifiers (ADR-0001 §5.3).

``verify_gate3_selection_chain`` resolves a stored ``smart_ads/gate3_selection_receipt/v1`` and every
artifact it transitively binds (freshness profile, evidence packet, each ``L_off`` Git provenance
locator and, for ``operational_renewal``, the certification-role receipt) through the immutable
cell object store, enforcing Layer-3 locator digests, P1 parsing/signatures and the exact
cross-artifact consistency rules before projecting a ``ResolvedGate3SelectionState``.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, TypeVar

from smart_ads.application.predecessor_validators import (
    _check_store_and_verifier,
    _invoke_sig_verifier,
    _load_verified_p1_model,
    _ts_us,
)
from smart_ads.contracts.effects import _typed_locator
from smart_ads.contracts.gate3 import (
    MAXIMUM_CLOCK_UNCERTAINTY_MS,
    MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
    SELECTION_RECEIPT_SCHEMA,
    Gate3EvidencePacket,
    Gate3FreshnessProfile,
    Gate3ReferenceClientIdentity,
    Gate3SelectionReceipt,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    parse_timestamp_utc_micros,
    validate_opaque_ref,
    validate_sha256_prefixed,
)
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedGate3SelectionState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_DRIVER_CONTRACT_SCHEMA: Final[str] = "smart_ads/pipeboard_phase1_contract/v1"
_MICROS_PER_SECOND: Final[int] = 1_000_000
_MICROS_PER_MS: Final[int] = 1_000

PINNED_UPSTREAM_REPOSITORY: Final[str] = "pipeboard-co/meta-ads-mcp"
PINNED_UPSTREAM_COMMIT_SHA: Final[str] = "2ef198e266ca6a37b6dc2c42335f0a0885002771"
PINNED_UPSTREAM_PATH: Final[str] = "meta_ads_mcp/core/insights.py"

_LABEL: Final[str] = "gate3_selection_chain"
_CLOCK_DOMAIN_PREFIX: Final[str] = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
# Official client package names whose canonical source repository is not ``<owner>/<client_name>``.
_KNOWN_CLIENT_REPOSITORIES: Final[Mapping[str, str]] = MappingProxyType({
    "facebook-business": "facebook/facebook-python-business-sdk",
})


_R = TypeVar("_R")


def _labelled(label: str, action: Callable[[], _R]) -> _R:
    """Run ``action``; re-raise ``ClosedValidationError`` prefixed with ``label`` unless it already carries it."""
    try:
        return action()
    except ClosedValidationError as exc:
        if str(exc).startswith(label):
            raise
        raise ClosedValidationError(f"{label}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class VerifiedGate3SelectionChain:
    """Fully resolved and cross-checked Gate-3 selection chain."""

    freshness_profile: Gate3FreshnessProfile
    evidence_packet: Gate3EvidencePacket
    selection_receipt: Gate3SelectionReceipt
    certification_receipt: Gate3SelectionReceipt | None
    official_sources: tuple[GitArtifactProvenance, ...]
    resolved_state: ResolvedGate3SelectionState


@dataclass(frozen=True, slots=True)
class _Expectations:
    run_context_locator: ArtifactLocator | None
    driver_contract_locator: ArtifactLocator | None
    canonical_query_digest: str | None
    scope_ref: str | None
    schema_bundle_digest: str | None
    resource_mapping_digest: str | None


@dataclass(frozen=True, slots=True)
class _Loader:
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort | None
    require_signed: bool

    def load(self, locator: ArtifactLocator, cls: type, *, label: str) -> object:
        return _labelled(label, lambda: _load_verified_p1_model(
            self.store, locator, cls, signature_verifier=self.verifier, require_signed=self.require_signed, label=label,
        ))


# ---------------------------------------------------------------------------
# Clock helpers
# ---------------------------------------------------------------------------


def _fresh_clock(value: object, *, field_name: str, require_signed: bool = False) -> ClockAttestation:
    """Structurally re-parse an in-memory ``ClockAttestation`` (no signature check)."""
    if type(value) is not ClockAttestation:
        raise ClosedValidationError(f"{field_name}: expected ClockAttestation, got {type(value).__name__}")
    try:
        fresh = _labelled(field_name, lambda: ClockAttestation.from_dict(value.to_dict(), require_signed=require_signed))
    except ClosedValidationError:
        raise
    except Exception as exc:
        raise ClosedValidationError(f"{field_name}: corrupted ClockAttestation: {exc}") from None
    if fresh != value:
        raise ClosedValidationError(f"{field_name}: corrupted in-memory ClockAttestation")
    return fresh


def authenticate_clock_attestation(
    clock: object,
    *,
    field_name: str,
    store: CellObjectStorePort,
    signature_verifier: P1SignatureVerifierPort | None,
    require_signed: bool,
) -> ClockAttestation:
    """Re-parse ``clock`` and authenticate its P1 Ed25519 signature (``SMART-ADS:CLOCK:V1``).

    The signature is verified through ``signature_verifier`` whenever ``require_signed`` is true or
    the attestation carries a signed ``integrity`` block; a signed clock that cannot be verified
    (no verifier) is rejected. Every rejection raises ``ClosedValidationError``.
    """
    if type(require_signed) is not bool:
        raise ClosedValidationError("require_signed: expected bool")
    fresh = _fresh_clock(clock, field_name=field_name, require_signed=require_signed)
    signed = fresh.integrity is not None and fresh.integrity.is_signed
    if not (require_signed or signed):
        return fresh
    if signature_verifier is None:
        raise ClosedValidationError(f"{field_name}: signature_verifier required to authenticate ClockAttestation")
    _labelled(field_name, lambda: _invoke_sig_verifier(
        signature_verifier, envelope=fresh.to_dict(), domain_prefix=_CLOCK_DOMAIN_PREFIX, store=store
    ))
    return fresh


def _clock_point_us(clock: ClockAttestation, *, field_name: str) -> tuple[int, int]:
    now_us = parse_timestamp_utc_micros(clock.now_utc, field_name=f"{field_name}.now_utc")
    issued_us = parse_timestamp_utc_micros(
        clock.issued_at_utc, field_name=f"{field_name}.issued_at_utc", allow_whole_seconds=True
    )
    return now_us, issued_us


def verify_clock_monotonicity(previous: ClockAttestation, current: ClockAttestation) -> None:
    """Reject a clock attestation that regresses relative to a previously accepted attestation.

    Replaying the identical attestation (same ``attestation_id`` and identical content) is permitted.
    Reusing an ``attestation_id`` with different content is rejected, as is any ``current`` whose
    ``now_utc``, uncertainty lower bound (``now_utc - uncertainty_ms``) or ``issued_at_utc`` is earlier
    than that of ``previous``. Both inputs are re-parsed structurally only; callers that need
    authenticated clocks must first pass each through :func:`authenticate_clock_attestation`.
    """
    prev = _fresh_clock(previous, field_name="previous_clock")
    cur = _fresh_clock(current, field_name="clock")
    prev_now, prev_issued = _clock_point_us(prev, field_name="previous_clock")
    cur_now, cur_issued = _clock_point_us(cur, field_name="clock")
    if cur.attestation_id == prev.attestation_id and cur != prev:
        raise ClosedValidationError("clock: attestation_id reused with different content")
    if cur_now < prev_now:
        raise ClosedValidationError("clock: now_utc regresses relative to previous_clock")
    prev_lower = prev_now - prev.uncertainty_ms * _MICROS_PER_MS
    cur_lower = cur_now - cur.uncertainty_ms * _MICROS_PER_MS
    if cur_lower < prev_lower:
        raise ClosedValidationError("clock: uncertainty lower bound regresses relative to previous_clock")
    if cur_issued < prev_issued:
        raise ClosedValidationError("clock: issued_at_utc regresses relative to previous_clock")


def _verify_freshness(
    state: ResolvedGate3SelectionState, clock: ClockAttestation, *, pre_dispatch_check: bool
) -> None:
    """Mirror ``admission.py`` Gate-3 freshness: 1000ms uncertainty, window containment, 60s deadline."""
    if clock.uncertainty_ms > state.maximum_clock_uncertainty_ms:
        raise ClosedValidationError(
            "gate3_clock_uncertainty_exceeded: clock uncertainty exceeds Gate-3 maximum_clock_uncertainty_ms"
        )
    lower_us, upper_us = clock.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)
    revalidated_us = parse_timestamp_utc_micros(
        state.revalidated_at_utc, field_name="gate3.revalidated_at_utc", allow_whole_seconds=True
    )
    valid_until_us = parse_timestamp_utc_micros(
        state.valid_until_utc, field_name="gate3.valid_until_utc", allow_whole_seconds=True
    )
    if lower_us < revalidated_us:
        raise ClosedValidationError(
            "gate3_selection_not_yet_valid: authenticated clock lower bound precedes revalidated_at_utc"
        )
    if upper_us > valid_until_us:
        raise ClosedValidationError(
            "expired_gate3_selection: authenticated clock upper bound exceeds valid_until_utc"
        )
    deadline_us = state.maximum_provider_dispatch_deadline_seconds * _MICROS_PER_SECOND
    if pre_dispatch_check and upper_us + deadline_us > valid_until_us:
        raise ClosedValidationError(
            "gate3_dispatch_deadline_exceeds_validity: upper bound + "
            f"{MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS}s exceeds valid_until_utc"
        )


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------


def _required_locator(value: object, *, field_name: str, expected_type: str) -> ArtifactLocator:
    return _labelled(field_name, lambda: _typed_locator(value, field_name=field_name, expected_type=expected_type))


def _optional_locator(value: object, *, field_name: str, expected_type: str) -> ArtifactLocator | None:
    if value is None:
        return None
    return _required_locator(value, field_name=field_name, expected_type=expected_type)


def _optional_sha256(value: object, *, field_name: str) -> str | None:
    if value is None:
        return None
    return _required_sha256(value, field_name=field_name)


def _required_sha256(value: object, *, field_name: str) -> str:
    if type(value) is not str:
        raise ClosedValidationError(f"{field_name}: expected str, got {type(value).__name__}")
    return validate_sha256_prefixed(value, field_name=field_name)


def _optional_scope(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise ClosedValidationError(f"expected_scope_ref: expected str, got {type(value).__name__}")
    return validate_opaque_ref(value, field_name="expected_scope_ref", expected_prefix="scope")


def _build_expectations(
    run_ctx: object, driver: object, query: object, scope: object, bundle: object, mapping: object
) -> _Expectations:
    return _Expectations(
        run_context_locator=_optional_locator(
            run_ctx, field_name="expected_run_context_locator", expected_type=_RUN_CONTEXT_SCHEMA
        ),
        driver_contract_locator=_optional_locator(
            driver, field_name="expected_driver_contract_locator", expected_type=_DRIVER_CONTRACT_SCHEMA
        ),
        canonical_query_digest=_optional_sha256(query, field_name="expected_canonical_query_digest"),
        scope_ref=_optional_scope(scope),
        schema_bundle_digest=_optional_sha256(bundle, field_name="expected_schema_bundle_digest"),
        resource_mapping_digest=_optional_sha256(mapping, field_name="expected_resource_mapping_digest"),
    )


def _check_clocks(
    clock: object, previous_clock: object, pre_dispatch_check: object, loader: _Loader
) -> ClockAttestation | None:
    if type(pre_dispatch_check) is not bool:
        raise ClosedValidationError("pre_dispatch_check: expected bool")
    if clock is None:
        if previous_clock is not None:
            raise ClosedValidationError("previous_clock: requires clock")
        return None
    auth = {"store": loader.store, "signature_verifier": loader.verifier, "require_signed": loader.require_signed}
    fresh = authenticate_clock_attestation(clock, field_name="clock", **auth)
    if previous_clock is not None:
        previous = authenticate_clock_attestation(previous_clock, field_name="previous_clock", **auth)
        verify_clock_monotonicity(previous, fresh)
    return fresh


# ---------------------------------------------------------------------------
# Chain rules
# ---------------------------------------------------------------------------


def _require_equal(actual: object, expected: object, *, field_name: str) -> None:
    if actual != expected:
        raise ClosedValidationError(f"{_LABEL}.{field_name}: mismatch")


def _check_packet_against_receipt(receipt: Gate3SelectionReceipt, packet: Gate3EvidencePacket) -> None:
    pairs = (
        ("migration_run_context_locator", packet.migration_run_context_locator, receipt.migration_run_context_locator),
        ("freshness_profile_locator", packet.freshness_profile_locator, receipt.freshness_profile_locator),
        ("authorized_certification_scope", packet.authorized_certification_scope, receipt.authorized_certification_scope),
        ("canonical_query_digest", packet.canonical_query_digest, receipt.canonical_query_digest),
        ("candidate_driver_contract_locator", packet.candidate_driver_contract_locator, receipt.candidate_driver_contract_locator),
        ("candidate_driver_contract_digest", packet.candidate_driver_contract_digest, receipt.candidate_driver_contract_digest),
        ("supported_versions_observed_digest", packet.supported_versions_observed_digest, receipt.supported_versions_observed_digest),
        ("revalidated_at_utc", packet.revalidated_at_utc, receipt.revalidated_at_utc),
        ("valid_until_utc", packet.valid_until_utc, receipt.valid_until_utc),
        (
            "certification_fingerprint.official_source_locators_digest",
            packet.official_source_locators_digest,
            receipt.certification_fingerprint.official_source_locators_digest,
        ),
    )
    for name, packet_value, receipt_value in pairs:
        _require_equal(packet_value, receipt_value, field_name=f"evidence_packet.{name}")
    if receipt.selected_meta_api_version not in packet.supported_versions:
        raise ClosedValidationError(
            f"{_LABEL}.selected_meta_api_version: {receipt.selected_meta_api_version!r} "
            "not in evidence_packet.supported_versions"
        )


def _check_profile_window(profile: Gate3FreshnessProfile, receipt: Gate3SelectionReceipt) -> None:
    issued = _ts_us(profile.issued_at_utc, field_name="freshness_profile.issued_at_utc")
    until = _ts_us(profile.valid_until_utc, field_name="freshness_profile.valid_until_utc")
    revalidated = _ts_us(receipt.revalidated_at_utc, field_name="selection.revalidated_at_utc")
    receipt_until = _ts_us(receipt.valid_until_utc, field_name="selection.valid_until_utc")
    if revalidated < issued:
        raise ClosedValidationError(f"{_LABEL}: revalidated_at_utc precedes freshness_profile.issued_at_utc")
    if receipt_until > until:
        raise ClosedValidationError(f"{_LABEL}: valid_until_utc exceeds freshness_profile.valid_until_utc")
    if receipt.maximum_age_seconds != profile.maximum_age_seconds:
        raise ClosedValidationError(f"{_LABEL}.maximum_age_seconds: freshness_profile mismatch")


def _is_pinned_upstream(source: GitArtifactProvenance) -> bool:
    return (
        source.repository == PINNED_UPSTREAM_REPOSITORY
        and source.commit_sha == PINNED_UPSTREAM_COMMIT_SHA
        and source.path == PINNED_UPSTREAM_PATH
    )


def _matches_client(source: GitArtifactProvenance, client: Gate3ReferenceClientIdentity) -> bool:
    """Client source repository binds ``client_name`` by exact ``owner/repo`` identity.

    A ``client_name`` containing ``/`` must equal the repository exactly (owner included). A bare
    package name must equal the repository segment of a non-empty-owner ``owner/repo`` slug, or the
    pinned canonical repository for that official package. The whole-package digest is never compared
    against a single source file's content digest.
    """
    owner, _, repo = source.repository.partition("/")
    if not owner or not repo or "/" in repo:
        return False
    name = client.client_name
    if "/" in name:
        return source.repository == name
    return repo == name or _KNOWN_CLIENT_REPOSITORIES.get(name) == source.repository


def _check_official_sources(
    sources: tuple[GitArtifactProvenance, ...], client: Gate3ReferenceClientIdentity
) -> None:
    _required_sha256(
        client.package_or_binary_digest, field_name=f"{_LABEL}.reference_client_identity.package_or_binary_digest"
    )
    if not any(_is_pinned_upstream(s) for s in sources):
        raise ClosedValidationError(
            f"{_LABEL}.official_source_locators: missing pinned upstream "
            f"{PINNED_UPSTREAM_REPOSITORY}@{PINNED_UPSTREAM_COMMIT_SHA} ({PINNED_UPSTREAM_PATH})"
        )
    if not any(_matches_client(s, client) for s in sources if not _is_pinned_upstream(s)):
        raise ClosedValidationError(
            f"{_LABEL}.official_source_locators: no client source matches reference_client_identity"
        )


def _load_official_sources(
    loader: _Loader, packet: Gate3EvidencePacket
) -> tuple[GitArtifactProvenance, ...]:
    out: list[GitArtifactProvenance] = []
    for idx, loc in enumerate(packet.official_source_locators):
        source = loader.load(loc, GitArtifactProvenance, label=f"official_source_locators[{idx}]")
        if type(source) is not GitArtifactProvenance:
            raise ClosedValidationError(f"{_LABEL}.official_source_locators[{idx}]: unresolved provenance")
        out.append(source)
    return tuple(out)


def _check_expectations(receipt: Gate3SelectionReceipt, exp: _Expectations) -> None:
    fp = receipt.certification_fingerprint
    pairs = (
        ("migration_run_context_locator", receipt.migration_run_context_locator, exp.run_context_locator),
        ("candidate_driver_contract_locator", receipt.candidate_driver_contract_locator, exp.driver_contract_locator),
        ("canonical_query_digest", receipt.canonical_query_digest, exp.canonical_query_digest),
        ("authorized_certification_scope", receipt.authorized_certification_scope, exp.scope_ref),
        ("schema_bundle_digest", fp.schema_bundle_digest, exp.schema_bundle_digest),
        ("resource_mapping_contract_digest", fp.resource_mapping_contract_digest, exp.resource_mapping_digest),
    )
    for name, actual, expected in pairs:
        if expected is not None:
            _require_equal(actual, expected, field_name=f"expected.{name}")


def _load_certification(loader: _Loader, receipt: Gate3SelectionReceipt) -> Gate3SelectionReceipt | None:
    if receipt.selection_role == "certification":
        return None
    cert_loc = receipt.certification_selection_locator
    if cert_loc is None:
        raise ClosedValidationError(f"{_LABEL}.certification_selection_locator: required for renewal")
    cert = loader.load(cert_loc, Gate3SelectionReceipt, label="certification_selection")
    if type(cert) is not Gate3SelectionReceipt:
        raise ClosedValidationError(f"{_LABEL}.certification_selection: unresolved receipt")
    if cert.selection_role != "certification":
        raise ClosedValidationError(f"{_LABEL}.certification_selection.selection_role: expected 'certification'")
    _require_equal(
        cert.migration_run_context_locator, receipt.migration_run_context_locator,
        field_name="certification_selection.migration_run_context_locator",
    )
    _load_dependencies(loader, cert, prefix="certification_selection.")
    pairs = (
        ("certification_fingerprint", cert.certification_fingerprint, receipt.certification_fingerprint),
        ("selected_meta_api_version", cert.selected_meta_api_version, receipt.selected_meta_api_version),
        ("implementation_kind", cert.implementation_kind, receipt.implementation_kind),
        (
            "official_source_locators_digest",
            cert.certification_fingerprint.official_source_locators_digest,
            receipt.certification_fingerprint.official_source_locators_digest,
        ),
    )
    for name, cert_value, renewal_value in pairs:
        _require_equal(renewal_value, cert_value, field_name=f"certification_selection.{name}")
    renewal_at = _ts_us(receipt.revalidated_at_utc, field_name="selection.revalidated_at_utc")
    cert_at = _ts_us(cert.revalidated_at_utc, field_name="certification_selection.revalidated_at_utc")
    if renewal_at <= cert_at:
        raise ClosedValidationError(
            f"{_LABEL}: renewal revalidated_at_utc must be later than certification revalidated_at_utc"
        )
    return cert


def _load_dependencies(
    loader: _Loader, receipt: Gate3SelectionReceipt, *, prefix: str = ""
) -> tuple[Gate3FreshnessProfile, Gate3EvidencePacket]:
    """Resolve the receipt's freshness profile and evidence packet and enforce their binding rules."""
    profile = loader.load(
        receipt.freshness_profile_locator, Gate3FreshnessProfile, label=f"{prefix}gate3_freshness_profile"
    )
    packet = loader.load(receipt.evidence_packet_locator, Gate3EvidencePacket, label=f"{prefix}gate3_evidence_packet")
    if type(profile) is not Gate3FreshnessProfile or type(packet) is not Gate3EvidencePacket:
        raise ClosedValidationError(f"{_LABEL}: unresolved {prefix}freshness profile or evidence packet")
    _labelled(f"{_LABEL}.{prefix.rstrip('.')}" if prefix else _LABEL, lambda: (
        _check_packet_against_receipt(receipt, packet), _check_profile_window(profile, receipt),
    ))
    return profile, packet


def _load_receipt_and_dependencies(
    loader: _Loader, selection_locator: ArtifactLocator
) -> tuple[Gate3SelectionReceipt, Gate3FreshnessProfile, Gate3EvidencePacket]:
    receipt = loader.load(selection_locator, Gate3SelectionReceipt, label="gate3_selection_receipt")
    if type(receipt) is not Gate3SelectionReceipt or receipt.locator() != selection_locator:
        raise ClosedValidationError(f"{_LABEL}: selection_locator does not resolve the receipt")
    profile, packet = _load_dependencies(loader, receipt)
    return receipt, profile, packet


def verify_gate3_selection_chain(
    *,
    store: CellObjectStorePort,
    selection_locator: ArtifactLocator,
    expected_run_context_locator: ArtifactLocator | None = None,
    expected_driver_contract_locator: ArtifactLocator | None = None,
    expected_canonical_query_digest: str | None = None,
    expected_scope_ref: str | None = None,
    expected_schema_bundle_digest: str | None = None,
    expected_resource_mapping_digest: str | None = None,
    clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None,
    pre_dispatch_check: bool = True,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
) -> VerifiedGate3SelectionChain:
    """Resolve and verify the full Gate-3 selection chain addressed by ``selection_locator``.

    Freshness is evaluated only when ``clock`` is supplied; ``clock`` and ``previous_clock`` are
    authenticated via :func:`authenticate_clock_attestation` and ``previous_clock`` additionally
    enforces :func:`verify_clock_monotonicity`. Every rejection raises ``ClosedValidationError``.
    """
    checked_store, checked_ver, checked_req = _check_store_and_verifier(store, signature_verifier, require_signed)
    sel_loc = _required_locator(selection_locator, field_name="selection_locator", expected_type=SELECTION_RECEIPT_SCHEMA)
    expectations = _build_expectations(
        expected_run_context_locator, expected_driver_contract_locator, expected_canonical_query_digest,
        expected_scope_ref, expected_schema_bundle_digest, expected_resource_mapping_digest,
    )
    loader = _Loader(checked_store, checked_ver, checked_req)
    fresh_clock = _check_clocks(clock, previous_clock, pre_dispatch_check, loader)
    receipt, profile, packet = _load_receipt_and_dependencies(loader, sel_loc)
    sources = _load_official_sources(loader, packet)
    _check_official_sources(sources, receipt.reference_client_identity)
    _check_expectations(receipt, expectations)
    certification = _load_certification(loader, receipt)
    state = ResolvedGate3SelectionState(**receipt.to_resolved_state_dict(sel_loc))
    if fresh_clock is not None:
        _verify_freshness(state, fresh_clock, pre_dispatch_check=pre_dispatch_check)
    return VerifiedGate3SelectionChain(
        freshness_profile=profile,
        evidence_packet=packet,
        selection_receipt=receipt,
        certification_receipt=certification,
        official_sources=sources,
        resolved_state=state,
    )


__all__ = [
    "PINNED_UPSTREAM_COMMIT_SHA",
    "PINNED_UPSTREAM_PATH",
    "PINNED_UPSTREAM_REPOSITORY",
    "VerifiedGate3SelectionChain",
    "authenticate_clock_attestation",
    "verify_clock_monotonicity",
    "verify_gate3_selection_chain",
]
