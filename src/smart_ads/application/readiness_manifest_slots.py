"""Subprojeto 15 readiness-manifest slot verifiers (ADR-0001 §§12.3, 12.5, 12.7; Spec v3 §§3.1–3.2): shared signer-pinned
`S15CheckContext` (B6/M11), JCS-exact predecessors (M2/M10), live-certification (B1) / delivery-mode (B2) loaders, Gate-3
historical freshness (M5), pre-cutover effects (M2) and the signer-pinned PR4 7B pair (M12/M-3); the M3 digests, M4 identity
and the full 7B recomputation live in `readiness_manifest_verification`. Rejections raise ``ClosedValidationError``."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeVar

from smart_ads.application.gate3_verification import VerifiedGate3SelectionChain, verify_gate3_selection_chain
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import PREDECESSOR_P1_DOMAIN_PREFIXES, _check_store_and_verifier, _load_verified_p1_dict
from smart_ads.application.predecessor_validators import _load_verified_p1_model, _ts_us
from smart_ads.application.predecessor_validators import verify_stored_deployment_config_result
from smart_ads.application.retention_service import _check_store_and_codec
from smart_ads.application.rollback_drill_checks import check_role_key_ids, require_equal, same_locator
from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA
from smart_ads.contracts.consumer import ConsumerDeploymentReadback
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.effects import EffectProof, ExecutionReceipt, _typed_locator, verify_four_record_effect_proof
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.pre_cutover_effects import DeploymentConfigExecutionResult, DeploymentTarget
from smart_ads.contracts.pre_cutover_effects import WorkloadIdentityExecutionResult, WorkloadIdentityTarget
from smart_ads.contracts.pre_cutover_effects import validate_deployment_subject, validate_workload_identity_subject
from smart_ads.contracts.readiness_manifest import LIVE_CERTIFICATION_HEAD_SCHEMA as _HEAD_SCHEMA
from smart_ads.contracts.readiness_manifest import LIVE_CERTIFICATION_TRANSITION_SCHEMA as _TRANSITION_SCHEMA
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping, validate_ed25519_key_id, validate_opaque_ref, validate_sha256_prefixed
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA as _CERTIFICATE_SCHEMA
from smart_ads.ports.cell_runtime import ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort

_T = TypeVar("_T")
# Exact, pairwise-distinct S15 manifest/attestation signer roles (Spec v3 §3.1, B6).
S15_MANIFEST_ROLE_KEYS: Final[tuple[str, ...]] = (
    "readiness_builder", "readiness_validator", "readiness_authorizer", "reservation_service", "consumption_ledger", "readiness_attestation_executor",
    "readiness_attestor", "workload_identity_verifier", "deployment_verifier", "certification_head_service", "certification_transition_authority",
    "delivery_decision_owner")
# Dedicated PR4 7B signer roles: the two provider-call execution receipts and the certification 7B record (M-3).
S15_CERT_7B_ROLE_KEYS: Final[tuple[str, ...]] = ("candidate_execution", "reference_execution", "certification_7b_record")
# Shared infrastructure roles whose key must be identical across the S14 rollback / S13 effect maps (M11).
_SHARED_ROLLBACK_ROLES: Final[tuple[str, ...]] = ("reservation_service", "consumption_ledger", "readiness_builder")
_SHARED_SHADOW_EFFECT: Final[tuple[tuple[str, str], ...]] = (("reservation", "reservation_service"), ("consumption", "consumption_ledger"))
# S13 non-PR4 effect record slot -> S15 signer role (the execution role is per action).
_EFFECT_SLOT_ROLES: Final[tuple[tuple[str, str], ...]] = (("authorization", "readiness_authorizer"), ("reservation", "reservation_service"),
                                                         ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"))
_DELIVERY_SCHEMA: Final[str] = "smart_ads/delivery_mode_decision_receipt/v1"
_DELIVERY_DOMAIN: Final[str] = PREDECESSOR_P1_DOMAIN_PREFIXES[_DELIVERY_SCHEMA]  # registered predecessor profile (B2)
_DELIVERY_CORE_KEYS: Final[frozenset[str]] = frozenset("$schema gate2_receipt_locator approved_adr_git_identity run_context_locator"
                                                       " delivery_mode decided_by_principal_ref decided_at_utc".split())
_HEAD_CORE_KEYS: Final[frozenset[str]] = frozenset("$schema migration_run_context_locator head_epoch transition_locator"
                                                   " certificate_locator certified_fingerprint_digest previous_head_locator published_at_utc".split())
_TRANSITION_CORE_KEYS: Final[frozenset[str]] = frozenset(
    "$schema migration_run_context_locator transition_kind certification_7b_locator gate3_selection_locator candidate_effect_proof_locator"
    " reference_effect_proof_locator certified_fingerprint_digest previous_head_locator finalized_at_utc".split())
_CERTIFICATE_CORE_KEYS: Final[frozenset[str]] = frozenset(
    "$schema migration_run_context_locator transition_locator certified_fingerprint_digest issued_at_utc valid_until_utc".split())
_GATE3_SCHEMA: Final[str] = "smart_ads/gate3_selection_receipt/v1"
_CERT_7B_SCHEMA, _CERT_7B_LBL = "smart_ads/certification_7b_record/v1", "certification_7b_record"
_ACTIVATION_SCHEMA: Final[str] = "smart_ads/smart_ads_live_read_activation_receipt/v1"


def _key_map(value: object, *, label: str, required: tuple[str, ...] | None = None) -> Mapping[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping) or not value:
        raise ClosedValidationError(f"{label}: expected non-empty mapping of role -> key id")
    if any(type(role) is not str or not role for role in value):
        raise ClosedValidationError(f"{label}: role names must be non-empty str")
    checked = {role: validate_ed25519_key_id(key_id, field_name=f"{label}[{role!r}]") for role, key_id in value.items()}
    if required is not None and set(checked) != set(required):
        raise ClosedValidationError(f"{label}: must pin exactly the roles {list(required)!r}")
    return MappingProxyType(checked)


def _check_shared_roles(roles: Mapping[str, str], rollback: Mapping[str, str] | None, effect: Mapping[str, str] | None) -> None:
    for role in _SHARED_ROLLBACK_ROLES:
        if rollback is not None and role in roles and roles[role] != rollback[role]:
            raise ClosedValidationError(f"rollback_role_key_ids[{role!r}]: must equal role_key_ids[{role!r}] (shared service)")
    for slot, role in _SHARED_SHADOW_EFFECT:
        if effect is not None and role in roles and slot in effect and effect[slot] != roles[role]:
            raise ClosedValidationError(f"shadow_effect_key_ids[{slot!r}]: must equal role_key_ids[{role!r}] (shared service)")


@dataclass(frozen=True, slots=True)
class S15RoleMaps:
    """Validated S15 role pins plus the nested S14 rollback and S13 shadow maps (``None`` = unpinned)."""
    roles: Mapping[str, str] | None
    rollback: Mapping[str, str] | None
    shadow_operator: Mapping[str, str] | None
    shadow_effect: Mapping[str, str] | None
    cert_7b: Mapping[str, str] | None = None


def _cert_7b_map(value: object, required: tuple[str, ...]) -> Mapping[str, str] | None:
    """Exact 3 namespaced 7B pins (disjoint from the S15 role names); the two provider-call sides use distinct keys."""
    if set(S15_CERT_7B_ROLE_KEYS) & set(required):
        raise ClosedValidationError("required_roles: must not reuse the namespaced S15_CERT_7B_ROLE_KEYS")
    cert = _key_map(value, label="cert_7b_role_key_ids", required=S15_CERT_7B_ROLE_KEYS)
    if cert is not None and cert["candidate_execution"] == cert["reference_execution"]:
        raise ClosedValidationError("cert_7b_role_key_ids: candidate_execution and reference_execution must be distinct keys")
    return cert


def check_s15_role_map(
    role_key_ids: object, *, required_roles: Iterable[str] = S15_MANIFEST_ROLE_KEYS, rollback_role_key_ids: object = None,
    shadow_operator_key_ids: object = None, shadow_effect_key_ids: object = None, require_signed: object, allow_unpinned: object,
    cert_7b_role_key_ids: object = None,
) -> S15RoleMaps:
    """B6: exact, pairwise-distinct S15 pins; nested S14/S13 maps; shared-service key equality (M11); exact 7B pins (M-3)."""
    for name, flag in (("require_signed", require_signed), ("allow_unpinned", allow_unpinned)):
        if type(flag) is not bool:
            raise ClosedValidationError(f"{name}: expected bool")
    required = tuple(required_roles)
    if len(set(required)) != len(required) or any(type(role) is not str for role in required):
        raise ClosedValidationError("required_roles: expected distinct role names")
    roles = _key_map(role_key_ids, label="role_key_ids", required=required)
    if roles is not None and len(set(roles.values())) != len(required):
        raise ClosedValidationError(f"role_key_ids: the {len(required)} role key ids must be pairwise distinct")
    rollback = check_role_key_ids(rollback_role_key_ids, require_signed=require_signed, allow_unpinned=allow_unpinned)
    operator = _key_map(shadow_operator_key_ids, label="shadow_operator_key_ids")
    effect = _key_map(shadow_effect_key_ids, label="shadow_effect_key_ids")
    cert_7b = _cert_7b_map(cert_7b_role_key_ids, required)
    if require_signed and not allow_unpinned and None in (roles, operator, effect, cert_7b):
        raise ClosedValidationError("role_key_ids / shadow / cert_7b_role_key_ids maps: required when require_signed=True and allow_unpinned=False")
    if roles is not None:
        _check_shared_roles(roles, rollback, effect)
    return S15RoleMaps(roles, rollback, operator, effect, cert_7b)


@dataclass(frozen=True, slots=True)
class S15CheckContext:
    """Validated store / signature / pin settings shared by every S15 manifest, attestation and Gate-4 check."""
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort | None
    require_signed: bool
    allow_unpinned: bool
    role_key_ids: Mapping[str, str] | None
    clock_key_id: str | None
    rollback_role_key_ids: Mapping[str, str] | None
    shadow_operator_key_ids: Mapping[str, str] | None
    shadow_effect_key_ids: Mapping[str, str] | None
    parquet_codec: ParquetLandingCodecPort | None = None
    cert_7b_role_key_ids: Mapping[str, str] | None = None

    def model(self, locator: object, cls: type[_T], *, label: str) -> _T:
        checked = _typed_locator(locator, field_name=label, expected_type=cls.SCHEMA)  # type: ignore[attr-defined]
        return _load_verified_p1_model(self.store, checked, cls, signature_verifier=self.verifier, require_signed=self.require_signed, label=label)

    def load_dict(self, locator: object, schema: str, core_keys: frozenset[str] | None, *, label: str) -> dict[str, Any]:
        checked = _typed_locator(locator, field_name=label, expected_type=schema)
        return _load_verified_p1_dict(self.store, checked, expected_schema=schema, core_keys=core_keys, signature_verifier=self.verifier,
                                      require_signed=self.require_signed, label=label)

    def _pinned(self, integrity: P1Integrity | None, role: str, *, label: str, pins: str = "role_key_ids") -> None:
        keys, hist = getattr(self, pins), getattr(self.verifier, "is_authenticated_historical_role_key", None)
        if keys is not None and (integrity is None or (integrity.key_id != keys[role] and not (callable(hist) and hist(integrity, role)))):
            raise ClosedValidationError(f"{label}.integrity.key_id: does not match {pins}[{role!r}]")

    def require_signer(self, record: Any, role: str, *, label: str, pins: str = "role_key_ids") -> None:
        """Pin ``record``'s signer to ``role`` in the ``pins`` map (``role_key_ids`` or ``cert_7b_role_key_ids``)."""
        self._pinned(getattr(record, "integrity", None), role, label=label, pins=pins)

    def require_dict_signer(self, record: Mapping[str, Any], role: str, *, label: str) -> None:
        raw = record.get("integrity")
        self._pinned(None if raw is None else P1Integrity.from_dict(raw, require_signed=False), role, label=label)

    def effect_keys(self, exec_role: str) -> Mapping[str, str] | None:
        """S13 5-slot effect key map: shared S15 services plus ``exec_role`` for the execution receipt."""
        if self.role_key_ids is None:
            return None
        keys = {slot: self.role_key_ids[role] for slot, role in _EFFECT_SLOT_ROLES}
        return MappingProxyType({**keys, "execution": self.role_key_ids[exec_role]})


def make_s15_check_context(
    *, store: object, signature_verifier: object, require_signed: object, role_key_ids: object = None,
    rollback_role_key_ids: object = None, shadow_operator_key_ids: object = None, shadow_effect_key_ids: object = None,
    allow_unpinned: object = False, expected_clock_key_id: object = None, required_roles: Iterable[str] = S15_MANIFEST_ROLE_KEYS,
    parquet_codec: object = None, cert_7b_role_key_ids: object = None,
) -> S15CheckContext:
    """Validate store/verifier/flags, every role map (B6/M11/M-3), the clock pin and the optional Parquet codec."""
    checked_store, checked_ver, checked_req = _check_store_and_verifier(store, signature_verifier, require_signed)
    _check_store_and_codec(checked_store, parquet_codec)
    maps = check_s15_role_map(role_key_ids, required_roles=required_roles, rollback_role_key_ids=rollback_role_key_ids,
                              shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids,
                              require_signed=checked_req, allow_unpinned=allow_unpinned, cert_7b_role_key_ids=cert_7b_role_key_ids)
    clock_key = None if expected_clock_key_id is None else validate_ed25519_key_id(expected_clock_key_id, field_name="expected_clock_key_id")
    return S15CheckContext(checked_store, checked_ver, checked_req, bool(allow_unpinned), maps.roles, clock_key, maps.rollback,
                           maps.shadow_operator, maps.shadow_effect, parquet_codec, maps.cert_7b)  # type: ignore[arg-type]


def dict_locator(record: Mapping[str, Any], key: str, expected_type: str, *, label: str, nullable: bool = False) -> ArtifactLocator | None:
    """Typed locator member of a verified P1 dict (``None`` only when ``nullable``)."""
    raw = record.get(key)
    if raw is None and nullable and key in record:
        return None
    try:
        return ArtifactLocator.from_dict(raw, expected_type=expected_type)
    except ClosedValidationError as exc:
        raise ClosedValidationError(f"{label}.{key}: {exc}") from None
    except (KeyError, TypeError, ValueError) as exc:
        raise ClosedValidationError(f"{label}.{key}: malformed locator: {exc!r}") from None


def require_exact_predecessors(auth: Mapping[str, Any], expected_locators: Iterable[ArtifactLocator], *, label: str) -> frozenset[bytes]:
    """M2/M10: every expected locator must appear byte-for-byte (JCS) in ``auth['predecessor_locators']``."""
    raw = require_mapping(auth, label=label).get("predecessor_locators")
    if type(raw) is not list:
        raise ClosedValidationError(f"{label}.predecessor_locators: expected JSON list")
    try:
        present = frozenset(canonicalize_jcs(ArtifactLocator.from_dict(item).to_dict()) for item in raw)
    except (ClosedValidationError, KeyError, TypeError, ValueError) as exc:
        raise ClosedValidationError(f"{label}.predecessor_locators: malformed locator: {exc}") from None
    for loc in expected_locators:
        checked = _typed_locator(loc, field_name=f"{label}.expected_predecessor")
        if canonicalize_jcs(checked.to_dict()) not in present:
            raise ClosedValidationError(f"{label}.predecessor_locators: missing exact {checked.artifact_type} predecessor")
    return present


def _distinct(left: object, right: object, *, field_name: str) -> None:
    if canonicalize_jcs(left.to_dict()) == canonicalize_jcs(right.to_dict()):  # type: ignore[attr-defined]
        raise ClosedValidationError(f"{field_name}: candidate and reference must be distinct")


def verify_delivery_mode_decision(
    ctx: S15CheckContext, decision_loc: object, *, expected_run: ArtifactLocator, run_ctx_dict: Mapping[str, Any],
) -> tuple[dict[str, Any], int]:
    """Signed ``manual`` decision bound to the run's exact Gate-2 receipt and approved ADR identity; returns its time."""
    lbl = "delivery_mode_decision"
    decision = ctx.load_dict(decision_loc, _DELIVERY_SCHEMA, _DELIVERY_CORE_KEYS, label=lbl)
    ctx.require_dict_signer(decision, "delivery_decision_owner", label=lbl)
    require_equal(decision["delivery_mode"], "manual", field_name=f"{lbl}.delivery_mode")
    same_locator(dict_locator(decision, "run_context_locator", RUN_CONTEXT_SCHEMA, label=lbl), expected_run, field_name=f"{lbl}.run_context_locator")
    for key in ("gate2_receipt_locator", "approved_adr_git_identity"):
        if canonicalize_jcs(decision[key]) != canonicalize_jcs(run_ctx_dict[key]):
            raise ClosedValidationError(f"{lbl}.{key}: must equal migration_run_context.{key} byte-for-byte")
    validate_opaque_ref(decision["decided_by_principal_ref"], field_name=f"{lbl}.decided_by_principal_ref", expected_prefix="principal")
    return decision, _ts_us(decision["decided_at_utc"], field_name=f"{lbl}.decided_at_utc")


@dataclass(frozen=True, slots=True)
class VerifiedLiveCertBundle:
    """Protected current head with its finalized transition and covering certificate (B1)."""
    head_locator: ArtifactLocator
    head_epoch: int
    head_digest: str
    head_bytes: bytes
    transition_locator: ArtifactLocator
    certificate_locator: ArtifactLocator
    certified_fingerprint_digest: str
    certificate_issued_us: int
    certificate_valid_until_us: int
    latest_us: int


def _load_live_cert(ctx: S15CheckContext, loc: object, spec: tuple[str, frozenset[str], str, str], run: ArtifactLocator) -> dict[str, Any]:
    schema, keys, role, label = spec
    doc = ctx.load_dict(loc, schema, keys, label=label)
    ctx.require_dict_signer(doc, role, label=label)
    same_locator(dict_locator(doc, "migration_run_context_locator", RUN_CONTEXT_SCHEMA, label=label), run, field_name=f"{label}.migration_run_context_locator")
    validate_sha256_prefixed(doc["certified_fingerprint_digest"], field_name=f"{label}.certified_fingerprint_digest")
    return doc


def _check_lineage(head: Mapping[str, Any], transition: Mapping[str, Any]) -> int:
    """Epoch >= 1; head and transition name the same predecessor head; ``initial`` <=> genesis <=> epoch 1."""
    epoch = head["head_epoch"]
    if type(epoch) is not int or epoch < 1:
        raise ClosedValidationError("live_certification_head.head_epoch: expected int >= 1")
    prev = dict_locator(head, "previous_head_locator", _HEAD_SCHEMA, label="live_certification_head", nullable=True)
    t_prev = dict_locator(transition, "previous_head_locator", _HEAD_SCHEMA, label="live_certification_transition", nullable=True)
    if (prev is None) != (t_prev is None) or (prev is not None and canonicalize_jcs(prev.to_dict()) != canonicalize_jcs(t_prev.to_dict())):  # type: ignore[union-attr]
        raise ClosedValidationError("live_certification_transition.previous_head_locator: forked predecessor head")
    kind = transition["transition_kind"]
    if kind not in ("initial", "recertification"):
        raise ClosedValidationError("live_certification_transition.transition_kind: expected 'initial' or 'recertification'")
    if (kind == "initial") != (prev is None) or (prev is None) != (epoch == 1):
        raise ClosedValidationError("live_certification_head: forked or stale lineage (epoch / predecessor / transition_kind)")
    return epoch


def _check_live_times(head: Mapping[str, Any], transition: Mapping[str, Any], cert: Mapping[str, Any], min_finalized_us: int | None = None) -> tuple[int, int, int]:
    finalized = _ts_us(transition["finalized_at_utc"], field_name="live_certification_transition.finalized_at_utc")
    if min_finalized_us is not None and finalized < min_finalized_us:
        raise ClosedValidationError("live_certification_transition.finalized_at_utc: precedes 7B candidate/reference retrieval")
    issued = _ts_us(cert["issued_at_utc"], field_name="live_certification_certificate.issued_at_utc")
    until = _ts_us(cert["valid_until_utc"], field_name="live_certification_certificate.valid_until_utc")
    published = _ts_us(head["published_at_utc"], field_name="live_certification_head.published_at_utc")
    if not finalized <= issued <= published < until:
        raise ClosedValidationError("live_certification: finalized <= issued <= published < certificate.valid_until violated")
    return issued, until, published


def _check_resolved_live_state(state: object, bundle: VerifiedLiveCertBundle) -> None:
    if type(state) is not ResolvedLiveCertificationState:
        raise ClosedValidationError("resolved_state: expected ResolvedLiveCertificationState")
    for name, expected in (("head_locator", bundle.head_locator), ("transition_locator", bundle.transition_locator),
                           ("certificate_locator", bundle.certificate_locator)):
        same_locator(getattr(state, name), expected, field_name=f"resolved_state.{name}")
    require_equal(state.certified_fingerprint_digest, bundle.certified_fingerprint_digest, field_name="resolved_state.certified_fingerprint_digest")
    if (_ts_us(state.certificate_issued_at_utc, field_name="resolved_state.certificate_issued_at_utc") != bundle.certificate_issued_us
            or _ts_us(state.certificate_valid_until_utc, field_name="resolved_state.certificate_valid_until_utc") != bundle.certificate_valid_until_us):
        raise ClosedValidationError("resolved_state: certificate validity differs from the protected certificate")


def verify_live_certification_head_chain(
    ctx: S15CheckContext, head_loc: object, *, expected_run: ArtifactLocator, expected_transition_loc: ArtifactLocator,
    expected_certificate_loc: ArtifactLocator, expected_selection_loc: ArtifactLocator, expected_7b_loc: ArtifactLocator,
    expected_fingerprint: str | None = None, expected_effect_proof_locs: tuple[ArtifactLocator, ArtifactLocator] | None = None,
    resolved_state: ResolvedLiveCertificationState | None = None,
) -> VerifiedLiveCertBundle:
    """B1: protected head -> transition/certificate equal the manifest slots, one lineage and one fingerprint."""
    lbl, authority = "live_certification_head", "certification_transition_authority"
    checked = _typed_locator(head_loc, field_name=lbl, expected_type=_HEAD_SCHEMA)
    head = _load_live_cert(ctx, checked, (_HEAD_SCHEMA, _HEAD_CORE_KEYS, "certification_head_service", lbl), expected_run)
    for key, schema, expected in (("transition_locator", _TRANSITION_SCHEMA, expected_transition_loc),
                                  ("certificate_locator", _CERTIFICATE_SCHEMA, expected_certificate_loc)):
        same_locator(dict_locator(head, key, schema, label=lbl), expected, field_name=f"{lbl}.{key}")
    transition = _load_live_cert(ctx, expected_transition_loc, (
        _TRANSITION_SCHEMA, _TRANSITION_CORE_KEYS, authority, "live_certification_transition"), expected_run)
    cert = _load_live_cert(ctx, expected_certificate_loc, (
        _CERTIFICATE_SCHEMA, _CERTIFICATE_CORE_KEYS, authority, "live_certification_certificate"), expected_run)
    same_locator(dict_locator(cert, "transition_locator", _TRANSITION_SCHEMA, label="live_certification_certificate"),
                 expected_transition_loc, field_name="live_certification_certificate.transition_locator")
    epoch = _check_lineage(head, transition)
    proofs = (None, None) if expected_effect_proof_locs is None else expected_effect_proof_locs
    for key, schema, loc in (("gate3_selection_locator", _GATE3_SCHEMA, expected_selection_loc), ("certification_7b_locator", _CERT_7B_SCHEMA, expected_7b_loc),
                             ("candidate_effect_proof_locator", EffectProof.SCHEMA, proofs[0]), ("reference_effect_proof_locator", EffectProof.SCHEMA, proofs[1])):
        if loc is not None:
            same_locator(dict_locator(transition, key, schema, label="live_certification_transition"), loc, field_name=f"live_certification_transition.{key}")
    fingerprint = head["certified_fingerprint_digest"]
    for name, doc in (("live_certification_transition", transition), ("live_certification_certificate", cert)):
        require_equal(doc["certified_fingerprint_digest"], fingerprint, field_name=f"{name}.certified_fingerprint_digest")
    if expected_fingerprint is not None:
        require_equal(fingerprint, expected_fingerprint, field_name=f"{lbl}.certified_fingerprint_digest")
    from smart_ads.reconciliation.bundle_record import Certification7BRecord
    c7b = ctx.model(expected_7b_loc, Certification7BRecord, label=_CERT_7B_LBL)
    min_fin = max(_ts_us(getattr(c7b, a).retrieved_at_utc, field_name=f"{_CERT_7B_LBL}.{a}.retrieved_at_utc") for a in ("candidate_execution", "reference_execution"))
    issued, until, published = _check_live_times(head, transition, cert, min_fin)
    bundle = VerifiedLiveCertBundle(checked, epoch, checked.content_digest, canonicalize_jcs(head), expected_transition_loc, expected_certificate_loc, fingerprint, issued, until, published)
    if resolved_state is not None:
        _check_resolved_live_state(resolved_state, bundle)
    return bundle


def verify_slot_gate3_selection(
    ctx: S15CheckContext, selection_loc: object, *, expected_run: ArtifactLocator, expected_cert_7b: str,
    expected_fingerprint: str, cand_executed_us: int, ref_executed_us: int,
) -> VerifiedGate3SelectionChain:
    """Certification-role selection matching both fingerprints, fresh at both recorded 7B executions (historical, M5)."""
    lbl = "gate3_selection"
    loc = _typed_locator(selection_loc, field_name=lbl, expected_type=_GATE3_SCHEMA)
    chain = verify_gate3_selection_chain(store=ctx.store, selection_locator=loc, expected_run_context_locator=expected_run,
                                         pre_dispatch_check=False, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    state = chain.resolved_state
    same_locator(state.locator, loc, field_name=f"{lbl}.resolved_state.locator")
    require_equal(state.selection_role, "certification", field_name=f"{lbl}.selection_role")
    for name, fingerprint in (("certification_7b", expected_cert_7b), ("live_certification_certificate", expected_fingerprint)):
        require_equal(state.certification_fingerprint_digest, fingerprint, field_name=f"{lbl}.certification_fingerprint_digest[{name}]")
    revalidated = _ts_us(state.revalidated_at_utc, field_name=f"{lbl}.revalidated_at_utc")
    valid_until = _ts_us(state.valid_until_utc, field_name=f"{lbl}.valid_until_utc")
    for side, executed in (("candidate", cand_executed_us), ("reference", ref_executed_us)):
        if type(executed) is not int or not revalidated <= executed <= valid_until:
            raise ClosedValidationError(f"{lbl}: not fresh at the recorded {side} 7B pre-I/O execution")
    return chain


@dataclass(frozen=True, slots=True)
class VerifiedPreCutoverEffect:
    """S13-verified pre-cutover effect chain with its typed subject and signed execution result."""
    proof_locator: ArtifactLocator
    authorization: Mapping[str, Any]
    result_locator: ArtifactLocator
    result: Any
    subject: Any
    verified_us: int


def _pre_cutover_effect(ctx: S15CheckContext, proof_loc: object, spec: tuple[str, str, type[Any], type[Any], str],
                        predecessor: ArtifactLocator, run: ArtifactLocator) -> VerifiedPreCutoverEffect:
    action, slot, result_cls, subject_cls, exec_role = spec
    loc = _typed_locator(proof_loc, field_name=slot, expected_type=EffectProof.SCHEMA)
    proof, auth, res_loc = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=loc, expected_action=action, expected_dag_slot=slot, expected_result_schema=result_cls.SCHEMA,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(exec_role),
        required_predecessor_types=(predecessor.artifact_type,), allow_unpinned=ctx.allow_unpinned)
    same_locator(dict_locator(auth, "migration_run_context_locator", RUN_CONTEXT_SCHEMA, label=f"{slot}.authorization"), run,
                 field_name=f"{slot}.authorization.migration_run_context_locator")
    require_exact_predecessors(auth, (predecessor,), label=f"{slot}.authorization")
    subject = subject_cls.from_dict(require_mapping(auth["subject"], label=f"{slot}.authorization.subject"))
    result = ctx.model(res_loc, result_cls, label=f"{slot}.result")
    ctx.require_signer(result, exec_role, label=f"{slot}.result")
    verified_us = _ts_us(proof["verified_at_utc"], field_name=f"{slot}.verified_at_utc")
    if _ts_us(result.verified_at_utc, field_name=f"{slot}.result.verified_at_utc") > verified_us:
        raise ClosedValidationError(f"{slot}: result.verified_at_utc must not be after effect_proof.verified_at_utc")
    return VerifiedPreCutoverEffect(loc, MappingProxyType(auth), res_loc, result, subject, verified_us)


def verify_slot_workload_identity(
    ctx: S15CheckContext, proof_loc: object, *, expected_run: ArtifactLocator, expected_activation_loc: ArtifactLocator,
) -> VerifiedPreCutoverEffect:
    """Slot 7: predecessors JCS-include the exact slot-3 activation; provisioned principal equals the target's."""
    activation = _typed_locator(expected_activation_loc, field_name="expected_activation_loc", expected_type=_ACTIVATION_SCHEMA)
    spec = ("workload_identity_provision", "workload_identity_effect_proof", WorkloadIdentityExecutionResult, WorkloadIdentityTarget, "workload_identity_verifier")
    effect = _pre_cutover_effect(ctx, proof_loc, spec, activation, expected_run)
    same_locator(effect.subject.live_read_activation_receipt_locator, activation,
                 field_name="workload_identity_effect_proof.subject.live_read_activation_receipt_locator")
    validate_workload_identity_subject(effect.subject, effect.result, require_signed=ctx.require_signed)
    return effect


def verify_slot_deployment_config(
    ctx: S15CheckContext, proof_loc: object, *, expected_run: ArtifactLocator, expected_wi_proof_loc: ArtifactLocator,
    expected_repo: str, expected_commit_sha: str, expected_readback: ConsumerDeploymentReadback | None = None,
) -> VerifiedPreCutoverEffect:
    """Slot 8: JCS-includes slot 7; ADR §12.7 parity with target, tripartite consumer side and the live readback."""
    wi = _typed_locator(expected_wi_proof_loc, field_name="expected_wi_proof_loc", expected_type=EffectProof.SCHEMA)
    spec = ("deployment_config_apply", "deployment_config_effect_proof", DeploymentConfigExecutionResult, DeploymentTarget, "deployment_verifier")
    effect = _pre_cutover_effect(ctx, proof_loc, spec, wi, expected_run)
    same_locator(effect.subject.workload_identity_effect_proof_locator, wi,
                 field_name="deployment_config_effect_proof.subject.workload_identity_effect_proof_locator")
    validate_deployment_subject(effect.subject, effect.result, require_signed=ctx.require_signed)
    release, binary = effect.result.deployed_release_id, effect.result.runtime_binary_sha256
    if expected_readback is not None:
        if type(expected_readback) is not ConsumerDeploymentReadback:
            raise ClosedValidationError("expected_readback: expected ConsumerDeploymentReadback")
        same_locator(expected_readback.deployment_config_result_locator, effect.result_locator,
                     field_name="consumer_deployment_readback.deployment_config_result_locator")
        for name, value in (("consumer_repository", expected_repo), ("consumer_commit_sha", expected_commit_sha)):
            require_equal(getattr(expected_readback, name), value, field_name=f"consumer_deployment_readback.{name}")
        release, binary = expected_readback.deployed_release_id, expected_readback.runtime_binary_sha256
    verify_stored_deployment_config_result(
        ctx.store, effect.result_locator, expected_run_locator=expected_run, expected_consumer_repo=expected_repo,
        expected_consumer_commit_sha=expected_commit_sha, expected_deployed_release_id=release,
        expected_runtime_binary_sha256=binary, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    return effect


@dataclass(frozen=True, slots=True)
class Verified7BPair:
    """Certification 7B record bound to two distinct, fully verified PR4 provider-call effect chains."""
    record: Any
    record_locator: ArtifactLocator
    cand_executed_us: int
    ref_executed_us: int
    cert_7b_ts_us: int
    fingerprint_digest: str
    cand_result_locator: ArtifactLocator
    ref_result_locator: ArtifactLocator


_7B_SIDES: Final[tuple[tuple[str, str, str, str], ...]] = (
    ("candidate", "provider_call_7b_candidate", "candidate_live_call_7b_effect_proof", "candidate_execution"),
    ("reference", "provider_call_7b_reference", "reference_live_call_7b_effect_proof", "reference_execution"),
)
# PR4 chain member -> shared S15 signer role (``None``: the side's dedicated 7B execution role, M-3).
_PR4_CHAIN: Final[tuple[tuple[str, type[Any], str | None], ...]] = (
    ("authorization_locator", AuthorizationReceipt, "readiness_authorizer"), ("reservation_locator", AuthorizationReservationRecord, "reservation_service"),
    ("execution_locator", ExecutionReceipt, None), ("consumption_locator", AuthorizationConsumptionRecord, "consumption_ledger"))


def _pr4_record(ctx: S15CheckContext, proof: Any, spec: tuple[str, type[Any], str | None], slot: str, exec_role: str) -> Any:
    attr, cls, role = spec
    label = f"{slot}.{attr.removesuffix('_locator')}"
    record = ctx.model(getattr(proof, attr), cls, label=label)
    ctx.require_signer(record, role or exec_role, label=label, pins="role_key_ids" if role else "cert_7b_role_key_ids")
    return record


def _load_pr4_side(ctx: S15CheckContext, proof_loc: ArtifactLocator, side: tuple[str, str, str, str]) -> tuple[Any, ...]:
    call_side, action, slot, exec_role = side
    proof = ctx.model(proof_loc, EffectProof, label=f"{slot}.effect_proof")
    ctx.require_signer(proof, "readiness_builder", label=f"{slot}.effect_proof")
    auth, resv, execution, cons = (_pr4_record(ctx, proof, spec, slot, exec_role) for spec in _PR4_CHAIN)
    verify_four_record_effect_proof(
        effect_proof=proof, authorization=auth, reservation=resv, execution=execution, consumption=cons, expected_action=action,
        expected_dag_slot=slot, expected_result_type="smart_ads/collection_result/v1", require_signed=ctx.require_signed)
    require_equal(auth.subject.call_side, call_side, field_name=f"{slot}.authorization.subject.call_side")
    return proof, auth, resv, execution, cons


def _check_7b_distinct(cand: tuple[Any, ...], ref: tuple[Any, ...]) -> None:
    """M12: no record, nonce, provider target or result is shared; one query and one run."""
    lbl = "certification_7b_pair"
    for attr in ("authorization_locator", "reservation_locator", "execution_locator", "consumption_locator", "action_result_locator"):
        _distinct(getattr(cand[0], attr), getattr(ref[0], attr), field_name=f"{lbl}.{attr}")
    c_subj, r_subj = cand[1].subject, ref[1].subject
    for name, left, right in (("provider_target_ref", c_subj.provider_target_ref, r_subj.provider_target_ref),
                              ("single_use_nonce", cand[1].single_use_nonce, ref[1].single_use_nonce)):
        if left == right:
            raise ClosedValidationError(f"{lbl}.{name}: candidate and reference must be distinct")
    require_equal(c_subj.canonical_query_digest, r_subj.canonical_query_digest, field_name=f"{lbl}.canonical_query_digest")
    same_locator(cand[1].migration_run_context_locator, ref[1].migration_run_context_locator, field_name=f"{lbl}.migration_run_context_locator")


def _check_7b_side(record: Any, chain: tuple[Any, ...], side: tuple[str, str, str, str], proof_loc: ArtifactLocator,
                   gate3: ArtifactLocator, run: ArtifactLocator) -> int:
    _, _, slot, execution_attr = side
    execution, auth = getattr(record, execution_attr), chain[1]
    same_locator(execution.effect_proof_locator, proof_loc, field_name=f"certification_7b_record.{execution_attr}.effect_proof_locator")
    same_locator(execution.admitted_collection_locator, auth.subject.admitted_collection_locator,
                 field_name=f"{slot}.authorization.subject.admitted_collection_locator")
    require_equal(auth.subject.provider_target_ref, execution.provider_target_ref, field_name=f"{slot}.subject.provider_target_ref")
    require_equal(auth.subject.canonical_query_digest, record.canonical_query_digest, field_name=f"{slot}.subject.canonical_query_digest")
    same_locator(auth.migration_run_context_locator, run, field_name=f"{slot}.authorization.migration_run_context_locator")
    require_exact_predecessors(auth.to_dict(), (gate3,), label=f"{slot}.authorization")
    return _ts_us(chain[3].executed_at_utc, field_name=f"{slot}.execution.executed_at_utc")


def verify_slots_7b_pair(
    ctx: S15CheckContext, *, expected_run: ArtifactLocator, cand_proof_loc: object, ref_proof_loc: object, cert_7b_loc: object,
    expected_gate3_loc: ArtifactLocator, expected_fingerprint: str | None = None, driver_loc: ArtifactLocator | None = None,
) -> Verified7BPair:
    """Slots 9–11: two distinct PR4 provider-call chains bound by the certification 7B record (M12)."""
    from smart_ads.reconciliation.bundle_record import Certification7BRecord

    cand_loc = _typed_locator(cand_proof_loc, field_name="candidate_live_call_7b_effect_proof", expected_type=EffectProof.SCHEMA)
    ref_loc = _typed_locator(ref_proof_loc, field_name="reference_live_call_7b_effect_proof", expected_type=EffectProof.SCHEMA)
    _distinct(cand_loc, ref_loc, field_name="certification_7b_pair.effect_proof_locator")
    cand, ref = _load_pr4_side(ctx, cand_loc, _7B_SIDES[0]), _load_pr4_side(ctx, ref_loc, _7B_SIDES[1])
    _check_7b_distinct(cand, ref)
    record_loc = _typed_locator(cert_7b_loc, field_name="certification_7b", expected_type=_CERT_7B_SCHEMA)
    record = ctx.model(record_loc, Certification7BRecord, label=_CERT_7B_LBL)
    ctx.require_signer(record, "certification_7b_record", label=_CERT_7B_LBL, pins="cert_7b_role_key_ids")
    same_locator(record.migration_run_context_locator, expected_run, field_name="certification_7b_record.migration_run_context_locator")
    same_locator(record.gate3_selection_locator, expected_gate3_loc, field_name="certification_7b_record.gate3_selection_locator")
    cand_us = _check_7b_side(record, cand, _7B_SIDES[0], cand_loc, expected_gate3_loc, expected_run)
    ref_us = _check_7b_side(record, ref, _7B_SIDES[1], ref_loc, expected_gate3_loc, expected_run)
    fingerprint = Gate3CertificationFingerprintContract.from_dict(record.candidate_execution.gate3_certification_fingerprint.to_dict()).digest()
    if expected_fingerprint is not None:
        require_equal(fingerprint, expected_fingerprint, field_name="certification_7b_record.gate3_certification_fingerprint")
    if driver_loc is not None:
        same_locator(record.candidate_execution.driver_contract_locator, driver_loc, field_name=f"{_CERT_7B_LBL}.candidate_execution.driver_contract_locator")
    retrieved = max(_ts_us(getattr(record, attr).retrieved_at_utc, field_name=f"certification_7b_record.{attr}.retrieved_at_utc")
                    for attr in ("candidate_execution", "reference_execution"))
    return Verified7BPair(record, record_loc, cand_us, ref_us, max(retrieved, cand_us, ref_us), fingerprint,
                          cand[0].action_result_locator, ref[0].action_result_locator)


__all__ = [
    "S15CheckContext", "S15RoleMaps", "S15_CERT_7B_ROLE_KEYS", "S15_MANIFEST_ROLE_KEYS", "Verified7BPair", "VerifiedLiveCertBundle", "VerifiedPreCutoverEffect",
    "check_s15_role_map", "dict_locator", "make_s15_check_context", "require_exact_predecessors", "verify_delivery_mode_decision",
    "verify_live_certification_head_chain", "verify_slot_deployment_config", "verify_slot_gate3_selection",
    "verify_slot_workload_identity", "verify_slots_7b_pair",
]
