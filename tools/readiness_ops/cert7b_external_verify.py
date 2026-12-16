"""Full external cryptographic verification of a ``certification_7b_record/v1`` (NON-PRODUCTION).

``validate-7b-shape`` only parses grammar. ``verify_7b_externally`` closes the gaps listed in
``smart_ads.reconciliation.bundle_7b`` against a trusted ``CellObjectStorePort``, an injected
``P1SignatureVerifierPort`` and one trusted, anchor-verified ``key_authorization_registry/v1`` snapshot:

1. the registry snapshot is loaded by locator, Layer-3 checked and signature-verified;
2. ``verify_slots_7b_pair`` loads BOTH PR4 four-record ``effect_proof/v1`` chains (authorization,
   reservation, execution, consumption) with Ed25519 verification, exact signer pins, distinctness
   (records, nonces, provider targets, results) and the record-to-chain bindings;
3. ``verify_slot_gate3_selection`` verifies the historical certification-role selection chain;
4. the record, both effect proofs, every record they bind (authorization, reservation, execution,
   consumption, collection result) and both native request projections must be signed under the trusted
   registry snapshot by a key whose entry is ``active``, has the expected ``role``, grants the exact
   ``{schema, action}`` and whose validity interval covers the envelope's signing instant;
5. all eleven ``Gate3CertificationFingerprint`` members are compared member-by-member across the
   candidate execution, reference execution, Gate-3 receipt and the injected expected fingerprint,
   and ``certification_fingerprint_digest`` is recomputed;
6. ``wheel_digest`` and the three reference digests must equal an injected trusted manifest;
7. the whole record is recomputed through ``build_and_verify_7b_record(..., require_signed=True)`` from
   the store-resolved, signer-pinned evidence (driver contract, admissions, results, profiles);
8. every other envelope the stages above resolved (Gate-3 selection, evidence packet, freshness profile,
   official sources, admissions, driver contract, tolerance profiles) must pass the grant check of stage 4
   under ``RESOLVED_GRANTS``; a resolved envelope without a grant profile fails closed;
9. when the subject names a ``live_certification_head``, the head -> transition -> certificate chain is
   verified against the same record, selection and proofs, with the same grant check on all three.

Between stages 1 and 2 the migration run context and the Gate-2 receipt, authority policy and protected merge
evidence it derives from are resolved, signature-verified, grant-checked and compared with each other, possibly
under older registry snapshots: see ``cert7b_run_lineage``.

Errors raised by the injected store or signature verifier are reported only by stage, operation and type name.

The verdict is evidence only: ``effect_authorized`` is always ``False``.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, TypeVar

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.readiness_manifest_slots import (
    Verified7BPair,
    make_s15_check_context,
    verify_live_certification_head_chain,
    verify_slot_gate3_selection,
    verify_slots_7b_pair,
)
from smart_ads.application.readiness_manifest_verification import (
    _7b_tolerance_profiles,
    _load_7b_evidence,
    _native_projector_from_evidence,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
)
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.readiness_manifest import LIVE_CERTIFICATION_HEAD_SCHEMA, LIVE_CERTIFICATION_TRANSITION_SCHEMA
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros, validate_sha256_prefixed
from smart_ads.contracts.schemas import CollectionResult
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA
from smart_ads.reconciliation.bundle_executions import Gate3CertificationFingerprint
import tools.governance.p1 as gov_p1
from tools.governance.decomposition_fs import validate_dir_nofollow
from tools.readiness_ops.cert7b_cli import build_and_verify_7b_record
from tools.readiness_ops.cert7b_run_lineage import (
    GATE2_POLICY_SCHEMA,
    GATE2_RECEIPT_SCHEMA,
    KEY_REGISTRY_SCHEMA,
    MERGE_SCHEMA,
    RUN_SCHEMA,
    External7BVerificationError,
    RunLineage,
    check_run_context,
    envelope_time,
    load_trusted_registry,
    raw_doc,
)

_T = TypeVar("_T")
KEY_REGISTRY_DOMAIN_PREFIX: Final[str] = gov_p1.DOMAIN_PREFIXES["key_authorization_registry/v1"]
SHARED_7B_ROLES: Final[tuple[str, ...]] = ("readiness_builder", "readiness_authorizer", "reservation_service", "consumption_ledger")
CERT_7B_ROLES: Final[tuple[str, ...]] = ("candidate_execution", "reference_execution", "certification_7b_record")
_GATE3_SCHEMA: Final[str] = "smart_ads/gate3_selection_receipt/v1"
_HISTORICAL_ROLE_HOOK: Final[str] = "is_authenticated_historical_role_key"
_SIDE_GRANTS: Final[tuple[tuple[str, str, str], ...]] = (
    ("candidate", "candidate_execution", "provider_call_7b_candidate"),
    ("reference", "reference_execution", "provider_call_7b_reference"),
)
# effect_proof member -> (schema, registry role or ``None`` for the side's execution role, signing-time field).
_PROOF_GRANTS: Final[tuple[tuple[str, str, str | None, str], ...]] = (
    ("authorization", AuthorizationReceipt.SCHEMA, "readiness_authorizer", "issued_at_utc"),
    ("reservation", AuthorizationReservationRecord.SCHEMA, "reservation_service", "reserved_at_utc"),
    ("execution", ExecutionReceipt.SCHEMA, None, "executed_at_utc"),
    ("consumption", AuthorizationConsumptionRecord.SCHEMA, "consumption_ledger", "consumed_at_utc"),
)
# live certification schema -> (registry role, signing-time field); the granted action is always ``sign``.
LIVE_CERT_GRANTS: Final[Mapping[str, tuple[str, str]]] = {
    LIVE_CERTIFICATION_TRANSITION_SCHEMA: ("certification_transition_authority", "finalized_at_utc"),
    LIVE_CERTIFICATION_CERTIFICATE_SCHEMA: ("certification_transition_authority", "issued_at_utc"),
    LIVE_CERTIFICATION_HEAD_SCHEMA: ("certification_head_service", "published_at_utc"),
}
# Remaining envelopes the chain resolves -> (registry role, granted action, signing-time field), per ADR-0001 section 12.7.
# ``None``: the schema carries no signing instant, so the key must have been valid when its registry was issued.
RESOLVED_GRANTS: Final[Mapping[str, tuple[str, str, str | None]]] = {
    _GATE3_SCHEMA: ("gate3_selector", "sign", "revalidated_at_utc"),
    "smart_ads/gate3_evidence_packet/v1": ("gate3_verifier", "sign", "revalidated_at_utc"),
    "smart_ads/gate3_freshness_profile/v1": ("gate3_policy_owner", "sign", "issued_at_utc"),
    "smart_ads/git_artifact_provenance/v1": ("git_provenance_verifier", "git_artifact_provenance_issue", "resolved_at_utc"),
    "smart_ads/admitted_collection/v1": ("admission_runtime", "sign", "admitted_at_utc"),
    "smart_ads/pipeboard_phase1_contract/v1": ("provider_port_policy_owner", "pipeboard_phase1_contract_issue", None),
    "smart_ads/tolerance_profile/v1": ("gate3_tolerance_authority", "sign", None),
    RUN_SCHEMA: ("trust_anchor", "run_context_initialize", "created_at_utc"),
    GATE2_RECEIPT_SCHEMA: ("gate2_approver", "gate2_approve", "approved_at_utc"),
    GATE2_POLICY_SCHEMA: ("trust_anchor", "policy_issue", None),
    MERGE_SCHEMA: ("trust_anchor", "merge_evidence_issue", None),
}
FULL_7B_STATUS: Final[str] = "full_7b_verification_passed"


def _stage(name: str, action: Callable[[], _T]) -> _T:
    try:
        return action()
    except ClosedValidationError as exc:
        if str(exc).startswith("cert7b_external["):
            raise
        raise External7BVerificationError(f"cert7b_external[{name}]: {exc}") from None
    except Exception as exc:  # noqa: BLE001 - injected ports may raise anything; only the type name is reported
        raise External7BVerificationError(f"cert7b_external[{name}]: malformed evidence ({type(exc).__name__})") from None


def _sha(value: object, field_name: str) -> str:
    return validate_sha256_prefixed(value, field_name=field_name)


def _exact_key_map(value: object, roles: tuple[str, ...], label: str) -> Mapping[str, str]:
    if not isinstance(value, Mapping) or set(value) != set(roles):
        raise External7BVerificationError(f"{label}: must pin exactly {list(roles)!r}")
    return {role: str(value[role]) for role in roles}


@dataclass(frozen=True, slots=True)
class ExpectedReferenceDigests:
    """Trusted manifest of the externally built candidate wheel and the reference workload."""

    wheel_digest: str
    reference_workload_binary_digest: str
    reference_code_digest: str
    reference_run_digest: str

    def __post_init__(self) -> None:
        for name in self.KEYS:
            _sha(getattr(self, name), f"expected_reference_digests.{name}")

    KEYS = ("wheel_digest", "reference_workload_binary_digest", "reference_code_digest", "reference_run_digest")

    @classmethod
    def from_dict(cls, data: object) -> ExpectedReferenceDigests:
        if not isinstance(data, Mapping) or set(data) != set(cls.KEYS):
            raise External7BVerificationError(f"expected_reference_digests: expected exactly {list(cls.KEYS)!r}")
        return cls(**{k: data[k] for k in cls.KEYS})


@dataclass(frozen=True, slots=True)
class Trusted7BAnchors:
    """Trusted registry snapshot, exact signer pins, projection algorithm digests and collection executor roles.

    ``collection_result_roles`` names, per side, the registry role that must have signed the side's
    ``collection_result/v1``. It has no default: the ADR only says "collection executor".
    """

    trusted_key_registry_locator: ArtifactLocator
    role_key_ids: Mapping[str, str]
    cert_7b_role_key_ids: Mapping[str, str]
    cert_7b_algorithm_digests: Mapping[str, str]
    collection_result_roles: Mapping[str, str]

    def __post_init__(self) -> None:
        loc = self.trusted_key_registry_locator
        if type(loc) is not ArtifactLocator or loc.artifact_type != KEY_REGISTRY_SCHEMA:
            raise External7BVerificationError("anchors.trusted_key_registry_locator: must reference key registry")
        _exact_key_map(self.role_key_ids, SHARED_7B_ROLES, "anchors.role_key_ids")
        _exact_key_map(self.cert_7b_role_key_ids, CERT_7B_ROLES, "anchors.cert_7b_role_key_ids")
        algos = _exact_key_map(self.cert_7b_algorithm_digests, ("candidate", "reference"), "anchors.cert_7b_algorithm_digests")
        for side, digest in algos.items():
            _sha(digest, f"anchors.cert_7b_algorithm_digests[{side!r}]")
        roles = self.collection_result_roles
        _exact_key_map(roles, ("candidate", "reference"), "anchors.collection_result_roles")
        if any(type(role) is not str or not role for role in roles.values()):
            raise External7BVerificationError("anchors.collection_result_roles: expected non-empty role names")


@dataclass(frozen=True, slots=True)
class Full7BSubject:
    """Locators of the record under test, the run / selection / proofs it must bind and optionally its live head."""

    record_locator: ArtifactLocator
    candidate_effect_proof_locator: ArtifactLocator
    reference_effect_proof_locator: ArtifactLocator
    migration_run_context_locator: ArtifactLocator
    gate3_selection_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator | None = None

    def __post_init__(self) -> None:
        for name, schema in (
            ("record_locator", CERTIFICATION_7B_RECORD_SCHEMA), ("candidate_effect_proof_locator", EffectProof.SCHEMA),
            ("reference_effect_proof_locator", EffectProof.SCHEMA), ("migration_run_context_locator", RUN_SCHEMA),
            ("gate3_selection_locator", _GATE3_SCHEMA), ("live_certification_head_locator", LIVE_CERTIFICATION_HEAD_SCHEMA),
        ):
            loc = getattr(self, name)
            if loc is None and name == "live_certification_head_locator":
                continue
            if type(loc) is not ArtifactLocator or loc.artifact_type != schema:
                raise External7BVerificationError(f"subject.{name}: expected locator of {schema!r}")


@dataclass(frozen=True, slots=True)
class Full7BVerdict:
    """Successful full 7B verification evidence (never an effect authorization)."""

    record_locator: ArtifactLocator
    gate3_selection_locator: ArtifactLocator
    candidate_effect_proof_locator: ArtifactLocator
    reference_effect_proof_locator: ArtifactLocator
    certification_fingerprint_digest: str
    candidate_executed_at_us: int
    reference_executed_at_us: int
    live_certification_head_locator: ArtifactLocator | None = None
    status: str = FULL_7B_STATUS
    effect_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "effect_authorized": self.effect_authorized,
            "record_locator": self.record_locator.to_dict(),
            "gate3_selection_locator": self.gate3_selection_locator.to_dict(),
            "candidate_effect_proof_locator": self.candidate_effect_proof_locator.to_dict(),
            "reference_effect_proof_locator": self.reference_effect_proof_locator.to_dict(),
            "certification_fingerprint_digest": self.certification_fingerprint_digest,
            "live_certification_head_locator": (
                None if self.live_certification_head_locator is None else self.live_certification_head_locator.to_dict()),
        }


def check_registry_grant(
    registry: Mapping[str, Any], envelope: Mapping[str, Any], *, trusted_loc: ArtifactLocator, role: str, action: str, at_us: int, label: str,
) -> None:
    """Signer of ``envelope`` is the single ``active`` ``role`` entry granting ``{schema, action}`` at ``at_us``."""
    try:
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
    except ClosedValidationError:
        raise External7BVerificationError(f"{label}: envelope is not P1-signed") from None
    if integ.key_registry_snapshot_locator != trusted_loc:
        raise External7BVerificationError(f"{label}: signed under an untrusted key registry snapshot")
    matches = [e for e in registry["entries"] if isinstance(e, Mapping) and e.get("key_id") == integ.key_id]
    if len(matches) != 1:
        raise External7BVerificationError(f"{label}: signer must match exactly one trusted registry entry")
    entry, schema = matches[0], envelope.get("$schema")
    if entry.get("lifecycle_state") != "active" or entry.get("role") != role:
        raise External7BVerificationError(f"{label}: signer is not an active {role!r} key")
    allowed = entry.get("allowed_actions")
    if not isinstance(allowed, list) or {"schema": schema, "action": action} not in allowed:
        raise External7BVerificationError(f"{label}: signer lacks grant {{schema: {schema!r}, action: {action!r}}}")
    validity = entry.get("validity")
    if not isinstance(validity, Mapping):
        raise External7BVerificationError(f"{label}: signer entry has no validity interval")
    lo = parse_timestamp_utc_micros(validity.get("from"), field_name=f"{label}.validity.from", allow_whole_seconds=True)
    hi = parse_timestamp_utc_micros(validity.get("until"), field_name=f"{label}.validity.until", allow_whole_seconds=True)
    issued = parse_timestamp_utc_micros(registry.get("issued_at_utc"), field_name="trusted_key_registry.issued_at_utc", allow_whole_seconds=True)
    if not (lo <= at_us < hi) or issued > at_us:
        raise External7BVerificationError(f"{label}: signer key outside its validity interval at signing time")


def check_live_cert_grant(registry: Mapping[str, Any], envelope: Mapping[str, Any], *, trusted_loc: ArtifactLocator) -> None:
    """Transition / certificate / head signer holds its registry role and ``sign`` grant at the envelope's own time."""
    schema = str(envelope.get("$schema"))
    if schema not in LIVE_CERT_GRANTS:
        raise External7BVerificationError("live_certification: not a live certification envelope")
    (role, time_field), label = LIVE_CERT_GRANTS[schema], schema.split("/")[1]
    check_registry_grant(registry, envelope, trusted_loc=trusted_loc, role=role, action="sign",
                         at_us=envelope_time(envelope, time_field, label), label=label)


def _redacted_call(message: str, call: Callable[[], _T]) -> _T:
    """Call an injected port; its exception text (paths, driver details) never leaves this boundary."""
    try:
        return call()
    except Exception as exc:  # noqa: BLE001 - whatever the exception type, closed domain errors included
        raise External7BVerificationError(f"{message} ({type(exc).__name__})") from None


class RedactingStore:
    """``CellObjectStorePort`` proxy: any injected store failure becomes one static message plus its type name."""

    def __init__(self, inner: CellObjectStorePort) -> None:
        self._inner = inner

    def _call(self, name: str, *args: Any, **kwargs: Any) -> Any:
        return _redacted_call(f"object_store: {name} failed", lambda: getattr(self._inner, name)(*args, **kwargs))

    def put_bytes(self, raw: bytes) -> str:
        return self._call("put_bytes", raw)

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        return self._call("get_bytes", object_ref, expected_size_bytes=expected_size_bytes)

    def has_object(self, object_ref: str) -> bool:
        return self._call("has_object", object_ref)

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        return self._call("put_json_artifact", schema_id, payload)

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        return self._call("get_json_artifact", locator)


class _RecordingVerifier(P1SignatureVerifierPort):
    """Delegates to the injected verifier, redacts its failures and remembers every envelope it accepted."""

    def __init__(self, inner: P1SignatureVerifierPort) -> None:
        self._inner = inner
        self.resolved: dict[bytes, Mapping[str, Any]] = {}

    def __getattr__(self, name: str) -> Any:
        """Expose only the optional historical-role predicate; its lookup, call and truth value may all raise."""
        if name != _HISTORICAL_ROLE_HOOK:
            raise AttributeError(name)
        try:
            hook = getattr(self._inner, name)
        except AttributeError:
            raise AttributeError(name) from None  # absent: the exact signer pins apply
        except Exception as exc:  # noqa: BLE001 - whatever the exception type, closed domain errors included
            raise External7BVerificationError(f"signature_verifier: optional hook lookup failed ({type(exc).__name__})") from None
        if not callable(hook):
            return None
        return lambda *args, **kwargs: _redacted_call("signature_verifier: optional hook failed", lambda: bool(hook(*args, **kwargs)))

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        _redacted_call("signature_verifier: P1 signature verification failed", lambda: self._inner.verify_p1_envelope_signature(
            envelope=envelope, domain_prefix=domain_prefix, store=store))
        raw = canonicalize_jcs(dict(envelope))
        self.resolved[raw] = loads_strict_json(raw)


class _GrantChecks:
    """Grant checks under one trusted registry snapshot, remembering which envelopes already passed."""

    def __init__(self, registry: Mapping[str, Any], trusted_loc: ArtifactLocator) -> None:
        self.registry, self.trusted = registry, trusted_loc
        self._passed: set[bytes] = set()

    def under(self, registry: Mapping[str, Any], loc: ArtifactLocator) -> _GrantChecks:
        """The same checks under another registry snapshot."""
        return _GrantChecks(registry, loc)

    def check(self, envelope: Mapping[str, Any], *, role: str, action: str, at_us: int, label: str) -> None:
        check_registry_grant(self.registry, envelope, trusted_loc=self.trusted, role=role, action=action, at_us=at_us, label=label)
        self._passed.add(canonicalize_jcs(dict(envelope)))

    def check_live_cert(self, envelope: Mapping[str, Any]) -> None:
        check_live_cert_grant(self.registry, envelope, trusted_loc=self.trusted)
        self._passed.add(canonicalize_jcs(dict(envelope)))

    def check_resolved(self, envelope: Mapping[str, Any]) -> None:
        """The envelope holds the grant ``RESOLVED_GRANTS`` ratifies for its schema."""
        schema = str(envelope.get("$schema"))
        if schema not in RESOLVED_GRANTS:
            raise External7BVerificationError(f"{schema!r}: resolved envelope has no registry grant profile")
        (role, action, time_field), label = RESOLVED_GRANTS[schema], schema.split("/")[1]
        source, name = (self.registry, "issued_at_utc") if time_field is None else (envelope, time_field)
        self.check(envelope, role=role, action=action, at_us=envelope_time(source, name, label), label=label)

    def check_remaining(self, resolved: Mapping[bytes, Mapping[str, Any]]) -> None:
        """Every resolved envelope not checked yet must hold its ratified grant."""
        for raw, envelope in resolved.items():
            if raw not in self._passed:
                self.check_resolved(envelope)


def _check_side_grants(
    store: CellObjectStorePort, grants: _GrantChecks, anchors: Trusted7BAnchors, side_grant: tuple[str, str, str],
    proof_loc: ArtifactLocator, native: Mapping[str, Any],
) -> None:
    """Grants of one side's effect proof, the four records it binds, its collection result and its native request."""
    side, exec_role, action = side_grant

    def check(envelope: Mapping[str, Any], role: str, act: str, at_us: int, name: str) -> None:
        grants.check(envelope, role=role, action=act, at_us=at_us, label=f"{side}_{name}")

    proof = raw_doc(store, proof_loc, f"{side}.effect_proof")
    check(proof, "readiness_builder", action, envelope_time(proof, "verified_at_utc", f"{side}_effect_proof"), "effect_proof")
    for name, schema, role, time_field in _PROOF_GRANTS:
        doc = raw_doc(store, ArtifactLocator.from_dict(proof[f"{name}_locator"], expected_type=schema), f"{side}.{name}")
        check(doc, role or exec_role, action, envelope_time(doc, time_field, f"{side}_{name}"), name)
    result_loc = ArtifactLocator.from_dict(proof["action_result_locator"], expected_type=CollectionResult.SCHEMA)
    result = raw_doc(store, result_loc, f"{side}.collection_result")
    retrieved_us = envelope_time(result["retrieval_context"], "retrieved_at_utc", f"{side}_collection_result")
    check(result, anchors.collection_result_roles[side], "sign", retrieved_us, "collection_result")
    check(native, exec_role, "sign", retrieved_us, "native_request_projection")


def _check_grants(
    store: CellObjectStorePort, grants: _GrantChecks, anchors: Trusted7BAnchors, subject: Full7BSubject, pair: Verified7BPair,
) -> None:
    record = raw_doc(store, subject.record_locator, "certification_7b_record")
    grants.check(record, role="certification_7b_record", action="sign", at_us=pair.cert_7b_ts_us, label="certification_7b_record")
    for side_grant, proof_loc in zip(_SIDE_GRANTS, (subject.candidate_effect_proof_locator, subject.reference_effect_proof_locator), strict=True):
        native = record[f"{side_grant[0]}_execution"]["native_request_projection"]
        _check_side_grants(store, grants, anchors, side_grant, proof_loc, native)


def _check_live_head(
    store: CellObjectStorePort, verifier: _RecordingVerifier, grants: _GrantChecks, subject: Full7BSubject, fingerprint_digest: str,
) -> None:
    """The named head's transition / certificate chain binds exactly this subject and every signer is granted."""
    head_loc = subject.live_certification_head_locator
    if head_loc is None:
        return
    head = raw_doc(store, head_loc, "live_certification_head")
    trn_loc = ArtifactLocator.from_dict(head["transition_locator"], expected_type=LIVE_CERTIFICATION_TRANSITION_SCHEMA)
    cert_loc = ArtifactLocator.from_dict(head["certificate_locator"], expected_type=LIVE_CERTIFICATION_CERTIFICATE_SCHEMA)
    # Signer roles are enforced by the registry grants below, so this context carries no S15 role pins.
    ctx = make_s15_check_context(store=store, signature_verifier=verifier, require_signed=True, allow_unpinned=True)
    verify_live_certification_head_chain(
        ctx, head_loc, expected_run=subject.migration_run_context_locator, expected_transition_loc=trn_loc, expected_certificate_loc=cert_loc,
        expected_selection_loc=subject.gate3_selection_locator, expected_7b_loc=subject.record_locator, expected_fingerprint=fingerprint_digest,
        expected_effect_proof_locs=(subject.candidate_effect_proof_locator, subject.reference_effect_proof_locator),
    )
    for doc in (raw_doc(store, trn_loc, "live_certification_transition"), raw_doc(store, cert_loc, "live_certification_certificate"), head):
        grants.check_live_cert(doc)
    grants.check_remaining(verifier.resolved)


def _check_fingerprint(pair: Verified7BPair, receipt_fp: Gate3CertificationFingerprintContract, expected: Gate3CertificationFingerprintContract) -> str:
    rec = pair.record
    sources = {
        "candidate_execution": rec.candidate_execution.gate3_certification_fingerprint.to_dict(),
        "reference_execution": rec.reference_execution.gate3_certification_fingerprint.to_dict(),
        "gate3_selection_receipt": receipt_fp.to_dict(),
    }
    want = expected.to_dict()
    for member in Gate3CertificationFingerprintContract.KEYS:
        for name, fp in sources.items():
            if fp.get(member) != want[member]:
                raise External7BVerificationError(f"fingerprint.{member}: {name} differs from the trusted expected fingerprint")
    digest = expected.digest()
    if pair.fingerprint_digest != digest or Gate3CertificationFingerprintContract.from_dict(sources["candidate_execution"]).digest() != digest:
        raise External7BVerificationError("fingerprint: certification_fingerprint_digest recomputation mismatch")
    return digest


def _check_external_digests(pair: Verified7BPair, expected: ExpectedReferenceDigests) -> None:
    rec = pair.record
    observed = {
        "wheel_digest": rec.candidate_execution.wheel_digest,
        "reference_workload_binary_digest": rec.reference_execution.reference_workload_binary_digest,
        "reference_code_digest": rec.reference_execution.reference_code_digest,
        "reference_run_digest": rec.reference_execution.reference_run_digest,
    }
    for name, value in observed.items():
        if value != getattr(expected, name):
            raise External7BVerificationError(f"external_digest.{name}: does not match the trusted reference manifest")


def _recompute(ctx: Any, pair: Verified7BPair, gate3_state: Any, anchors: Trusted7BAnchors, subject: Full7BSubject,
               expected_fp: Gate3CertificationFingerprintContract) -> None:
    result_locs = (pair.cand_result_locator, pair.ref_result_locator)
    evidence = _load_7b_evidence(ctx, pair.record, result_locs)
    profiles = _7b_tolerance_profiles(ctx, pair.record, None)
    project = _native_projector_from_evidence(evidence, anchors.cert_7b_algorithm_digests)
    raw = ctx.load_dict(subject.record_locator, CERTIFICATION_7B_RECORD_SCHEMA, None, label="certification_7b_record")
    verify_args = {
        "migration_run_context_locator": subject.migration_run_context_locator,
        "gate3_certification_fingerprint": Gate3CertificationFingerprint.from_dict(expected_fp.to_dict()),
        **evidence,
        "candidate_effect_proof_locator": subject.candidate_effect_proof_locator,
        "candidate_effect_result_locator": result_locs[0],
        "reference_effect_proof_locator": subject.reference_effect_proof_locator,
        "reference_effect_result_locator": result_locs[1],
        "tolerance_profiles": profiles,
        "project_native_request": project,
    }
    record, loc = build_and_verify_7b_record(record_payload=raw, verify_args=verify_args, gate3_selection=gate3_state, require_signed=True)
    if loc != subject.record_locator or canonicalize_jcs(record.to_dict()) != canonicalize_jcs(raw):
        raise External7BVerificationError("recompute: record bytes diverge from the verified store object")


def _normalize_fp(expected_fingerprint: object) -> Gate3CertificationFingerprintContract:
    if type(expected_fingerprint) is Gate3CertificationFingerprintContract:
        return expected_fingerprint
    return _stage("expected_fingerprint", lambda: Gate3CertificationFingerprintContract.from_dict(expected_fingerprint))


def _check_inputs(store: object, signature_verifier: object, anchor_check: object, typed: tuple[tuple[object, type], ...]) -> None:
    if not isinstance(store, CellObjectStorePort) or not isinstance(signature_verifier, P1SignatureVerifierPort):
        raise External7BVerificationError("cert7b_external: expected CellObjectStorePort and P1SignatureVerifierPort")
    for value, cls in typed:
        if type(value) is not cls:
            raise External7BVerificationError(f"cert7b_external: expected {cls.__name__}")
    if anchor_check is not None and not callable(anchor_check):
        raise External7BVerificationError("cert7b_external: registry_anchor_check must be callable or None")


def verify_7b_externally(
    *,
    store: CellObjectStorePort,
    signature_verifier: P1SignatureVerifierPort,
    anchors: Trusted7BAnchors,
    subject: Full7BSubject,
    expected_fingerprint: Gate3CertificationFingerprintContract | Mapping[str, Any],
    expected_reference_digests: ExpectedReferenceDigests,
    registry_anchor_check: Callable[[Mapping[str, Any]], None] | None = None,
) -> Full7BVerdict:
    """Run every stage; any failure raises ``External7BVerificationError`` naming the stage.

    ``registry_anchor_check`` (e.g. ``RegistryPinnedEd25519Verifier.verify_registry_anchor``) verifies the
    trust-anchor signature of the pinned registry snapshot (its locator already binds its bytes) and of any
    older snapshot the run context or its Gate-2 evidence names; without it only the pinned one is accepted.
    """
    _check_inputs(store, signature_verifier, registry_anchor_check, (
        (anchors, Trusted7BAnchors), (subject, Full7BSubject), (expected_reference_digests, ExpectedReferenceDigests)))
    expected_fp = _normalize_fp(expected_fingerprint)
    store = store if type(store) is RedactingStore else RedactingStore(store)
    registry = _stage("trusted_registry", lambda: load_trusted_registry(
        store, anchors.trusted_key_registry_locator, anchor_check=registry_anchor_check))
    verifier, grants = _RecordingVerifier(signature_verifier), _GrantChecks(registry, anchors.trusted_key_registry_locator)
    ctx = _stage("context", lambda: make_s15_check_context(
        store=store, signature_verifier=verifier, require_signed=True, role_key_ids=dict(anchors.role_key_ids),
        required_roles=SHARED_7B_ROLES, cert_7b_role_key_ids=dict(anchors.cert_7b_role_key_ids), allow_unpinned=True,
    ))
    lineage, fp_digest = RunLineage(store, verifier, grants, registry_anchor_check), expected_fp.digest()
    _stage("migration_run_context", lambda: check_run_context(lineage, subject.migration_run_context_locator))
    pair = _stage("effect_proof_pair", lambda: verify_slots_7b_pair(
        ctx, expected_run=subject.migration_run_context_locator, cand_proof_loc=subject.candidate_effect_proof_locator,
        ref_proof_loc=subject.reference_effect_proof_locator, cert_7b_loc=subject.record_locator,
        expected_gate3_loc=subject.gate3_selection_locator, expected_fingerprint=fp_digest,
    ))
    g3 = _stage("gate3_selection", lambda: verify_slot_gate3_selection(
        ctx, subject.gate3_selection_locator, expected_run=subject.migration_run_context_locator, expected_cert_7b=pair.fingerprint_digest,
        expected_fingerprint=fp_digest, cand_executed_us=pair.cand_executed_us, ref_executed_us=pair.ref_executed_us,
    ))
    _stage("registry_grants", lambda: _check_grants(store, grants, anchors, subject, pair))
    digest = _stage("fingerprint", lambda: _check_fingerprint(pair, g3.selection_receipt.certification_fingerprint, expected_fp))
    _stage("external_digests", lambda: _check_external_digests(pair, expected_reference_digests))
    _stage("recompute", lambda: _recompute(ctx, pair, g3.resolved_state, anchors, subject, expected_fp))
    _stage("registry_grants", lambda: grants.check_remaining(verifier.resolved))
    _stage("live_certification_head", lambda: _check_live_head(store, verifier, grants, subject, digest))
    return Full7BVerdict(subject.record_locator, subject.gate3_selection_locator, subject.candidate_effect_proof_locator,
                         subject.reference_effect_proof_locator, digest, pair.cand_executed_us, pair.ref_executed_us,
                         subject.live_certification_head_locator)


class RegistryPinnedEd25519Verifier(P1SignatureVerifierPort):
    """Real Ed25519 ``P1SignatureVerifierPort`` for the CLI: public keys come only from the anchor and the pinned registry.

    The registry snapshot itself must be signed by the out-of-band trust anchor; every other envelope must
    name the pinned registry snapshot and an ``active`` entry whose public key verifies the P1 message.
    """

    def __init__(self, *, trust_anchor_public_key: Mapping[str, Any], trusted_key_registry_locator: ArtifactLocator) -> None:
        try:
            self._anchor_raw32 = gov_p1.decode_public_key_entry(dict(trust_anchor_public_key), "trust_anchor")
        except (TypeError, ValueError):
            raise External7BVerificationError("verifier: invalid trust anchor public key") from None
        if type(trusted_key_registry_locator) is not ArtifactLocator or trusted_key_registry_locator.artifact_type != KEY_REGISTRY_SCHEMA:
            raise External7BVerificationError("verifier: trusted_key_registry_locator must reference key registry")
        self._anchor_kid = gov_p1.key_id_for(self._anchor_raw32)
        self._trusted = trusted_key_registry_locator
        self._keys: dict[str, bytes] | None = None

    def _verify(self, envelope: Mapping[str, Any], domain_prefix: str, raw32: bytes) -> None:
        try:
            gov_p1.verify_envelope(loads_strict_json(canonicalize_jcs(dict(envelope))), domain_prefix, raw32)
        except (KeyError, TypeError, ValueError):
            raise External7BVerificationError("verifier: Ed25519 P1 signature verification failed") from None

    def _registry_keys(self, store: CellObjectStorePort) -> dict[str, bytes]:
        if self._keys is None:
            doc = raw_doc(store, self._trusted, "trusted_key_registry")
            self._verify_anchor(doc)
            keys: dict[str, bytes] = {}
            for entry in doc.get("entries", ()):
                if isinstance(entry, Mapping) and entry.get("lifecycle_state") == "active" and type(entry.get("key_id")) is str:
                    try:
                        keys[entry["key_id"]] = gov_p1.decode_public_key_entry(dict(entry), "registry_entry")
                    except ValueError:
                        raise External7BVerificationError("verifier: malformed registry public key entry") from None
            self._keys = keys
        return self._keys

    def verify_registry_anchor(self, doc: Mapping[str, Any]) -> None:
        """Verify the key registry snapshot is signed by the configured trust anchor."""
        self._verify_anchor(doc)

    def _verify_anchor(self, doc: Mapping[str, Any]) -> None:
        integ = doc.get("integrity")
        if not isinstance(integ, Mapping) or integ.get("key_id") != self._anchor_kid:
            raise External7BVerificationError("verifier: key registry is not signed by the trust anchor")
        self._verify(doc, KEY_REGISTRY_DOMAIN_PREFIX, self._anchor_raw32)

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        schema = envelope.get("$schema")
        if schema == KEY_REGISTRY_SCHEMA:
            if domain_prefix != KEY_REGISTRY_DOMAIN_PREFIX:
                raise External7BVerificationError("verifier: key registry domain prefix mismatch")
            self._verify_anchor(envelope)
            return
        if type(schema) is not str or ADR_P1_DOMAIN_PREFIXES.get(schema, domain_prefix) != domain_prefix:
            raise External7BVerificationError("verifier: schema / domain prefix mismatch")
        try:
            integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        except ClosedValidationError:
            raise External7BVerificationError("verifier: signed P1 integrity required") from None
        if integ.key_registry_snapshot_locator != self._trusted:
            raise External7BVerificationError("verifier: envelope not signed under the pinned key registry snapshot")
        raw32 = self._registry_keys(store).get(integ.key_id)
        if raw32 is None:
            raise External7BVerificationError("verifier: signer key not active in the pinned key registry")
        self._verify(envelope, domain_prefix, raw32)


_CLI_KEYS: Final[frozenset[str]] = frozenset({
    "trust_anchor_public_key", "trusted_key_registry_locator", "role_key_ids", "cert_7b_role_key_ids",
    "cert_7b_algorithm_digests", "collection_result_roles", "subject", "expected_fingerprint", "expected_reference_digests",
})
_SUBJECT_KEYS: Final[tuple[str, ...]] = (
    "record_locator", "candidate_effect_proof_locator", "reference_effect_proof_locator",
    "migration_run_context_locator", "gate3_selection_locator",
)


_HEAD_KEY: Final[str] = "live_certification_head_locator"


def _cli_subject(raw: object) -> Full7BSubject:
    """Closed subject keys; ``live_certification_head_locator`` is the only optional one."""
    if not isinstance(raw, Mapping) or set(raw) - {_HEAD_KEY} != set(_SUBJECT_KEYS):
        raise External7BVerificationError(f"params.subject: expected exactly {list(_SUBJECT_KEYS)!r} plus optional {_HEAD_KEY!r}")
    return Full7BSubject(**{k: ArtifactLocator.from_dict(v) for k, v in raw.items()})


def run_full_verification_cli(params: Mapping[str, Any], *, store_dir: str) -> dict[str, Any]:
    """``verify-7b-full``: read-only filesystem store + anchor-pinned Ed25519 verifier; returns the verdict dict."""
    if not isinstance(params, Mapping) or set(params) != _CLI_KEYS:
        raise External7BVerificationError(f"params: expected exactly {sorted(_CLI_KEYS)!r}")
    try:
        store = FilesystemCellObjectStore(validate_dir_nofollow(store_dir, label="store"), read_only=True)
    except (ValueError, OSError):
        raise External7BVerificationError("params: --store must be an existing non-symlink object store directory") from None
    reg_loc = ArtifactLocator.from_dict(params["trusted_key_registry_locator"], expected_type=KEY_REGISTRY_SCHEMA)
    anchor = params["trust_anchor_public_key"]
    if not isinstance(anchor, Mapping) or set(anchor) != {"public_key_base64", "public_key_sha256"}:
        raise External7BVerificationError("params.trust_anchor_public_key: expected {public_key_base64, public_key_sha256}")
    verifier = RegistryPinnedEd25519Verifier(trust_anchor_public_key=anchor, trusted_key_registry_locator=reg_loc)
    anchors = Trusted7BAnchors(reg_loc, params["role_key_ids"], params["cert_7b_role_key_ids"], params["cert_7b_algorithm_digests"],
                               params["collection_result_roles"])
    verdict = verify_7b_externally(
        store=store, signature_verifier=verifier, anchors=anchors, subject=_cli_subject(params["subject"]),
        expected_fingerprint=params["expected_fingerprint"],
        expected_reference_digests=ExpectedReferenceDigests.from_dict(params["expected_reference_digests"]),
        registry_anchor_check=verifier.verify_registry_anchor,
    )
    return verdict.to_dict()
