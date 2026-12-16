"""Live certification head service: transition -> certificate -> linearizable CAS head (NON-PRODUCTION).

ADR B7 publication order for one ``(tenant, binding, resource_scope, driver, canonical_query_digest)`` identity:

1. ``publish_transition`` signs (certification transition authority) a ``live_certification_transition/v1``
   binding the signed 7B record, its Gate-3 certification selection, both effect proofs, the certified
   fingerprint digest and the exact previous head;
2. ``issue_certificate`` signs a ``live_certification_certificate/v1`` issued at/after finalization;
3. ``compare_and_set_head`` signs (certification head service) the ``live_certification_head/v1`` inside the
   store's linearizable epoch-CAS critical section, re-verifies the full chain with the wheel's
   ``verify_live_certification_head_chain`` and only then persists the row + append-only history.

Every step first runs ``cert7b_external_verify.verify_7b_externally`` on the record under the service's
``External7BPolicy`` (resolved effect proofs, registry grants, fingerprint, external digests, recompute), so a
record that ``verify-7b-full`` rejects can never reach a transition, a certificate or the head. The transition,
certificate and head signers must also hold their registry role and grant in the pinned registry snapshot.
``verify_operational_renewal_binding`` checks an ``operational_renewal`` Gate-3 selection against a head.
Signers are injected callables returning a signed envelope; this module never sees key material, replaces any
exception raised by an injected signer, verifier or object store with a static message, and never
authorizes a provider effect (``effect_authorized: false``).
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from smart_ads.application.predecessor_validators import _load_verified_p1_dict, _load_verified_p1_model, _ts_us
from smart_ads.application.readiness_manifest_slots import (
    _CERTIFICATE_CORE_KEYS,
    _HEAD_CORE_KEYS,
    _TRANSITION_CORE_KEYS,
    _check_lineage,
    _check_live_times,
    make_s15_check_context,
    verify_live_certification_head_chain,
)
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract, Gate3SelectionReceipt
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_envelope_timestamp_utc
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort
from smart_ads.reconciliation.bundle_record import Certification7BRecord
from tools.readiness_ops.cert7b_external_verify import (
    ExpectedReferenceDigests,
    Full7BSubject,
    RedactingStore,
    Trusted7BAnchors,
    check_live_cert_grant,
    load_trusted_registry,
    verify_7b_externally,
)
from tools.readiness_ops.live_certification_db import (
    CERTIFICATE_SCHEMA,
    HEAD_SCHEMA,
    TRANSITION_SCHEMA,
    HeadAdvance,
    LiveCertHeadConflictError,
    LiveCertHeadError,
    LiveCertHeadIdentity,
    LiveCertHeadRow,
    LiveCertHeadStore,
)

EnvelopeSigner = Callable[[dict[str, Any]], Mapping[str, Any]]
RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
EFFECT_PROOF_SCHEMA: Final[str] = "smart_ads/effect_proof/v1"
_CERT_7B_SCHEMA: Final[str] = Certification7BRecord.SCHEMA
_LIVE_CERT_EFFECT: Final[bool] = False


class _RedactingVerifier:
    """``P1SignatureVerifierPort`` proxy: any injected verifier failure becomes one static message."""

    def __init__(self, inner: P1SignatureVerifierPort) -> None:
        self._inner = inner

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        try:
            self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
        except Exception:  # noqa: BLE001 - redact verifier internals, whatever the exception type
            raise ClosedValidationError("signature_verifier: P1 signature verification failed") from None


def _redacting(store: object, signature_verifier: object) -> tuple[RedactingStore, _RedactingVerifier]:
    """Wrap both injected ports once; a missing verifier is refused (this module is signed-only)."""
    if isinstance(store, RedactingStore) and isinstance(signature_verifier, _RedactingVerifier):
        return store, signature_verifier
    if not isinstance(store, CellObjectStorePort):
        raise LiveCertHeadError("store: expected CellObjectStorePort")
    if not isinstance(signature_verifier, P1SignatureVerifierPort):
        raise LiveCertHeadError("signature_verifier: required (signed-only service)")
    return RedactingStore(store), _RedactingVerifier(signature_verifier)


@dataclass(frozen=True, slots=True)
class External7BPolicy:
    """Trusted inputs of the full external 7B verification that gates every publication step.

    A recertification with another fingerprint, wheel or reference build needs a service built with its own policy.
    ``registry_anchor_check`` verifies the trust-anchor signature of the pinned registry snapshot.
    """

    anchors: Trusted7BAnchors
    expected_fingerprint: Gate3CertificationFingerprintContract
    expected_reference_digests: ExpectedReferenceDigests
    registry_anchor_check: Callable[[Mapping[str, Any]], None]

    def __post_init__(self) -> None:
        for name, cls in (("anchors", Trusted7BAnchors), ("expected_fingerprint", Gate3CertificationFingerprintContract),
                          ("expected_reference_digests", ExpectedReferenceDigests)):
            if type(getattr(self, name)) is not cls:
                raise LiveCertHeadError(f"external_7b_policy.{name}: expected {cls.__name__}")
        if not callable(self.registry_anchor_check):
            raise LiveCertHeadError("external_7b_policy.registry_anchor_check: required callable")

    def check_anchor(self, registry: Mapping[str, Any]) -> None:
        try:
            self.registry_anchor_check(registry)
        except Exception:  # noqa: BLE001 - redact anchor verifier internals, whatever the exception type
            raise LiveCertHeadError("external_7b_policy: key registry trust anchor check failed") from None


def _same(left: ArtifactLocator | None, right: ArtifactLocator | None) -> bool:
    if left is None or right is None:
        return left is None and right is None
    return canonicalize_jcs(left.to_dict()) == canonicalize_jcs(right.to_dict())


def _locator(raw: object, expected_type: str, *, label: str, nullable: bool = False) -> ArtifactLocator | None:
    if raw is None and nullable:
        return None
    if type(raw) is ArtifactLocator:
        raw = raw.to_dict()
    try:
        return ArtifactLocator.from_dict(raw, expected_type=expected_type)
    except ClosedValidationError as exc:
        raise LiveCertHeadError(f"{label}: {exc}") from None
    except (KeyError, TypeError, ValueError):
        raise LiveCertHeadError(f"{label}: malformed {expected_type} locator") from None


@dataclass(frozen=True, slots=True)
class Verified7BBinding:
    """Signed 7B record facts the live certification chain must bind (derived, never caller-supplied)."""

    record_locator: ArtifactLocator
    identity: LiveCertHeadIdentity
    migration_run_context_locator: ArtifactLocator
    gate3_selection_locator: ArtifactLocator
    candidate_effect_proof_locator: ArtifactLocator
    reference_effect_proof_locator: ArtifactLocator
    certified_fingerprint_digest: str
    certified_fingerprint: dict[str, str]
    latest_retrieval_us: int


def load_7b_binding(store: Any, signature_verifier: Any, record_locator: object) -> Verified7BBinding:
    """Load the signed 7B record model and derive identity, lineage locators and the certified fingerprint."""
    store, signature_verifier = _redacting(store, signature_verifier)
    loc = _locator(record_locator, _CERT_7B_SCHEMA, label="certification_7b_locator")
    record = _load_verified_p1_model(store, loc, Certification7BRecord, signature_verifier=signature_verifier,
                                     require_signed=True, label="certification_7b_record")
    cand, ref, query = record.candidate_execution, record.reference_execution, record.canonical_query_contract
    cand_fp = cand.gate3_certification_fingerprint.to_dict()
    if canonicalize_jcs(cand_fp) != canonicalize_jcs(ref.gate3_certification_fingerprint.to_dict()):
        raise LiveCertHeadError("certification_7b_record: candidate/reference fingerprints diverge")
    identity = LiveCertHeadIdentity(query.tenant_ref, query.binding_ref, query.resource_scope_ref, cand.driver_id,
                                    record.canonical_query_digest)
    latest = max(_ts_us(cand.retrieved_at_utc, field_name="candidate_execution.retrieved_at_utc"),
                 _ts_us(ref.retrieved_at_utc, field_name="reference_execution.retrieved_at_utc"))
    return Verified7BBinding(loc, identity, record.migration_run_context_locator, record.gate3_selection_locator,
                             cand.effect_proof_locator, ref.effect_proof_locator,
                             Gate3CertificationFingerprintContract.from_dict(cand_fp).digest(), cand_fp, latest)


def _sign_and_put(store: Any, signature_verifier: Any, signer: EnvelopeSigner, body: dict[str, Any],
                  core_keys: frozenset[str], *, label: str) -> tuple[ArtifactLocator, dict[str, Any]]:
    try:
        signed = signer(dict(body))
    except Exception:  # noqa: BLE001 - redact signer internals, whatever the exception type
        raise LiveCertHeadError(f"{label}: signer failed") from None
    if not isinstance(signed, Mapping) or set(signed) != set(body) | {"integrity"}:
        raise LiveCertHeadError(f"{label}: signer must return the exact body plus integrity")
    if canonicalize_jcs({k: v for k, v in signed.items() if k != "integrity"}) != canonicalize_jcs(body):
        raise LiveCertHeadError(f"{label}: signer altered the envelope body")
    loc = store.put_json_artifact(body["$schema"], dict(signed))
    doc = _load_verified_p1_dict(store, loc, expected_schema=body["$schema"], core_keys=core_keys,
                                 signature_verifier=signature_verifier, require_signed=True, label=label)
    return loc, doc


@dataclass(frozen=True, slots=True)
class PublishedHead:
    """Result of a successful linearizable head publication."""

    row: LiveCertHeadRow
    head_document: dict[str, Any]
    effect_authorized: bool = _LIVE_CERT_EFFECT


class LiveCertificationHeadService:
    """Publishes transition -> certificate -> head for one store; all three documents are signed and re-verified."""

    def __init__(self, head_store: LiveCertHeadStore, *, store: Any, signature_verifier: Any,
                 transition_signer: EnvelopeSigner, head_signer: EnvelopeSigner, external_7b: External7BPolicy) -> None:
        if type(head_store) is not LiveCertHeadStore:
            raise LiveCertHeadError("head_store: expected LiveCertHeadStore")
        if type(external_7b) is not External7BPolicy:
            raise LiveCertHeadError("external_7b: expected External7BPolicy (full external 7B verification is mandatory)")
        for name, signer in (("transition_signer", transition_signer), ("head_signer", head_signer)):
            if not callable(signer) or isinstance(signer, (str, bytes)):
                raise LiveCertHeadError(f"{name}: expected signing callable (never key material)")
        self._store, self._verifier = _redacting(store, signature_verifier)
        self._heads, self._policy = head_store, external_7b
        self._transition_signer, self._head_signer = transition_signer, head_signer

    @property
    def head_store(self) -> LiveCertHeadStore:
        return self._heads

    def install_schema(self) -> bool:
        return self._heads.install_schema()

    def _require_external_7b(self, b: Verified7BBinding) -> None:
        """Full external verification of the record ``b`` was derived from; any failure blocks publication."""
        policy = self._policy
        subject = Full7BSubject(b.record_locator, b.candidate_effect_proof_locator, b.reference_effect_proof_locator,
                                b.migration_run_context_locator, b.gate3_selection_locator)
        try:
            verdict = verify_7b_externally(
                store=self._store, signature_verifier=self._verifier, anchors=policy.anchors, subject=subject,
                expected_fingerprint=policy.expected_fingerprint, expected_reference_digests=policy.expected_reference_digests,
                registry_anchor_check=policy.check_anchor,
            )
        except ClosedValidationError as exc:
            raise LiveCertHeadError(f"certification_7b_record: full external verification failed: {exc}") from None
        if verdict.certification_fingerprint_digest != b.certified_fingerprint_digest:
            raise LiveCertHeadError("certification_7b_record: externally verified fingerprint differs from the record")

    def _require_grant(self, envelope: Mapping[str, Any]) -> None:
        trusted = self._policy.anchors.trusted_key_registry_locator
        registry = load_trusted_registry(self._store, trusted, anchor_check=self._policy.check_anchor)
        try:
            check_live_cert_grant(registry, envelope, trusted_loc=trusted)
        except ClosedValidationError as exc:
            raise LiveCertHeadError(f"registry_grants: {exc}") from None

    def _publish_signed(self, signer: EnvelopeSigner, body: dict[str, Any], core_keys: frozenset[str],
                        *, label: str) -> tuple[ArtifactLocator, dict[str, Any]]:
        loc, doc = _sign_and_put(self._store, self._verifier, signer, body, core_keys, label=label)
        self._require_grant(doc)
        return loc, doc

    def publish_transition(
        self, *, certification_7b_locator: object, candidate_effect_proof_locator: object,
        reference_effect_proof_locator: object, previous_head_locator: object, finalized_at_utc: str,
    ) -> ArtifactLocator:
        """Sign a transition bound to the 7B record; ``initial`` iff there is no previous head (fail-fast staleness)."""
        b = load_7b_binding(self._store, self._verifier, certification_7b_locator)
        cand = _locator(candidate_effect_proof_locator, EFFECT_PROOF_SCHEMA, label="candidate_effect_proof_locator")
        ref = _locator(reference_effect_proof_locator, EFFECT_PROOF_SCHEMA, label="reference_effect_proof_locator")
        if not (_same(cand, b.candidate_effect_proof_locator) and _same(ref, b.reference_effect_proof_locator)):
            raise LiveCertHeadError("live_certification_transition: effect proofs differ from the 7B record executions")
        prev = _locator(previous_head_locator, HEAD_SCHEMA, label="previous_head_locator", nullable=True)
        current = self._heads.read_head(b.identity)
        if not _same(prev, None if current is None else current.head_locator):
            raise LiveCertHeadConflictError("live_certification_transition: previous_head_locator is not the current head")
        if _ts_us(finalized_at_utc, field_name="finalized_at_utc") < b.latest_retrieval_us:
            raise LiveCertHeadError("live_certification_transition.finalized_at_utc: precedes 7B retrieval")
        self._require_external_7b(b)
        body = {
            "$schema": TRANSITION_SCHEMA, "migration_run_context_locator": b.migration_run_context_locator.to_dict(),
            "transition_kind": "initial" if prev is None else "recertification",
            "certification_7b_locator": b.record_locator.to_dict(), "gate3_selection_locator": b.gate3_selection_locator.to_dict(),
            "candidate_effect_proof_locator": b.candidate_effect_proof_locator.to_dict(),
            "reference_effect_proof_locator": b.reference_effect_proof_locator.to_dict(),
            "certified_fingerprint_digest": b.certified_fingerprint_digest,
            "previous_head_locator": None if prev is None else prev.to_dict(), "finalized_at_utc": finalized_at_utc,
        }
        loc, _ = self._publish_signed(self._transition_signer, body, _TRANSITION_CORE_KEYS, label="live_certification_transition")
        return loc

    def _load_transition(self, transition_locator: object) -> tuple[ArtifactLocator, dict[str, Any], Verified7BBinding]:
        loc = _locator(transition_locator, TRANSITION_SCHEMA, label="transition_locator")
        doc = _load_verified_p1_dict(self._store, loc, expected_schema=TRANSITION_SCHEMA, core_keys=_TRANSITION_CORE_KEYS,
                                     signature_verifier=self._verifier, require_signed=True, label="live_certification_transition")
        b = load_7b_binding(self._store, self._verifier, doc["certification_7b_locator"])
        for key, expected in (("migration_run_context_locator", b.migration_run_context_locator),
                              ("gate3_selection_locator", b.gate3_selection_locator),
                              ("candidate_effect_proof_locator", b.candidate_effect_proof_locator),
                              ("reference_effect_proof_locator", b.reference_effect_proof_locator)):
            if canonicalize_jcs(doc[key]) != canonicalize_jcs(expected.to_dict()):
                raise LiveCertHeadError(f"live_certification_transition.{key}: diverges from the 7B record")
        if doc["certified_fingerprint_digest"] != b.certified_fingerprint_digest:
            raise LiveCertHeadError("live_certification_transition.certified_fingerprint_digest: diverges from the 7B record")
        self._require_grant(doc)
        self._require_external_7b(b)
        return loc, doc, b

    def issue_certificate(self, *, transition_locator: object, issued_at_utc: str, valid_until_utc: str) -> ArtifactLocator:
        """Sign a certificate for a verified transition: ``finalized <= issued < valid_until``."""
        loc, trn, _ = self._load_transition(transition_locator)
        finalized = _ts_us(trn["finalized_at_utc"], field_name="live_certification_transition.finalized_at_utc")
        issued = _ts_us(issued_at_utc, field_name="issued_at_utc")
        if not finalized <= issued < _ts_us(valid_until_utc, field_name="valid_until_utc"):
            raise LiveCertHeadError("live_certification_certificate: finalized <= issued < valid_until violated")
        body = {
            "$schema": CERTIFICATE_SCHEMA, "migration_run_context_locator": trn["migration_run_context_locator"],
            "transition_locator": loc.to_dict(), "certified_fingerprint_digest": trn["certified_fingerprint_digest"],
            "issued_at_utc": issued_at_utc, "valid_until_utc": valid_until_utc,
        }
        cert_loc, _ = self._publish_signed(self._transition_signer, body, _CERTIFICATE_CORE_KEYS, label="live_certification_certificate")
        return cert_loc

    def _load_certificate(self, certificate_locator: object, transition_loc: ArtifactLocator, trn: Mapping[str, Any]) -> tuple[ArtifactLocator, dict[str, Any]]:
        loc = _locator(certificate_locator, CERTIFICATE_SCHEMA, label="certificate_locator")
        cert = _load_verified_p1_dict(self._store, loc, expected_schema=CERTIFICATE_SCHEMA, core_keys=_CERTIFICATE_CORE_KEYS,
                                      signature_verifier=self._verifier, require_signed=True, label="live_certification_certificate")
        if canonicalize_jcs(cert["transition_locator"]) != canonicalize_jcs(transition_loc.to_dict()):
            raise LiveCertHeadError("live_certification_certificate.transition_locator: does not name the transition")
        for key in ("migration_run_context_locator", "certified_fingerprint_digest"):
            if canonicalize_jcs(cert[key]) != canonicalize_jcs(trn[key]):
                raise LiveCertHeadError(f"live_certification_certificate.{key}: diverges from the transition")
        self._require_grant(cert)
        return loc, cert

    def compare_and_set_head(
        self, *, expected_previous_head_locator: object, transition_locator: object, certificate_locator: object,
        published_at_utc: str,
    ) -> PublishedHead:
        """Linearizable publication: the head is signed and persisted iff the current head is the expected predecessor."""
        trn_loc, trn, b = self._load_transition(transition_locator)
        cert_loc, cert = self._load_certificate(certificate_locator, trn_loc, trn)
        expected = _locator(expected_previous_head_locator, HEAD_SCHEMA, label="expected_previous_head_locator", nullable=True)
        if canonicalize_jcs(trn["previous_head_locator"]) != canonicalize_jcs(None if expected is None else expected.to_dict()):
            raise LiveCertHeadConflictError("live_certification_transition.previous_head_locator: is not the expected predecessor")
        validate_envelope_timestamp_utc(published_at_utc, field_name="published_at_utc")
        holder: dict[str, Any] = {}

        def build(epoch: int, current: LiveCertHeadRow | None) -> HeadAdvance:
            body = {
                "$schema": HEAD_SCHEMA, "migration_run_context_locator": trn["migration_run_context_locator"], "head_epoch": epoch,
                "transition_locator": trn_loc.to_dict(), "certificate_locator": cert_loc.to_dict(),
                "certified_fingerprint_digest": b.certified_fingerprint_digest,
                "previous_head_locator": None if current is None else current.head_locator.to_dict(), "published_at_utc": published_at_utc,
            }
            _check_lineage(body, trn)
            _check_live_times(body, trn, cert, b.latest_retrieval_us)
            head_loc, head_doc = self._publish_signed(self._head_signer, body, _HEAD_CORE_KEYS, label="live_certification_head")
            self._verify_chain(head_loc, trn_loc, cert_loc, b)
            holder["doc"] = head_doc
            return HeadAdvance(head_loc, trn_loc, cert_loc, b.certified_fingerprint_digest, published_at_utc)

        row = self._heads.compare_and_set(b.identity, expected_previous=expected, build=build)
        return PublishedHead(row, holder["doc"])

    def _verify_chain(self, head_loc: ArtifactLocator, trn_loc: ArtifactLocator, cert_loc: ArtifactLocator,
                      b: Verified7BBinding) -> None:
        ctx = make_s15_check_context(store=self._store, signature_verifier=self._verifier, require_signed=True, allow_unpinned=True)
        verify_live_certification_head_chain(
            ctx, head_loc, expected_run=b.migration_run_context_locator, expected_transition_loc=trn_loc,
            expected_certificate_loc=cert_loc, expected_selection_loc=b.gate3_selection_locator, expected_7b_loc=b.record_locator,
            expected_fingerprint=b.certified_fingerprint_digest,
            expected_effect_proof_locs=(b.candidate_effect_proof_locator, b.reference_effect_proof_locator),
        )

    def read_current_head(self, identity: LiveCertHeadIdentity) -> LiveCertHeadRow | None:
        """Verified current head row; also re-verifies the signed head document against the row."""
        row = self._heads.read_head(identity)
        if row is not None:
            head = _load_verified_p1_dict(self._store, row.head_locator, expected_schema=HEAD_SCHEMA, core_keys=_HEAD_CORE_KEYS,
                                          signature_verifier=self._verifier, require_signed=True, label="live_certification_head")
            if (head["head_epoch"] != row.head_epoch or head["certified_fingerprint_digest"] != row.certified_fingerprint_digest
                    or canonicalize_jcs(head["transition_locator"]) != canonicalize_jcs(row.transition_locator.to_dict())
                    or canonicalize_jcs(head["certificate_locator"]) != canonicalize_jcs(row.certificate_locator.to_dict())):
                raise LiveCertHeadError("live_certification_head: signed document diverges from the persisted row")
        return row

    def list_history(self, identity: LiveCertHeadIdentity) -> tuple[Any, ...]:
        return self._heads.list_history(identity)


@dataclass(frozen=True, slots=True)
class OperationalRenewalBinding:
    """Verified ``operational_renewal`` selection bound to the head's certification selection."""

    renewal_selection_locator: ArtifactLocator
    certification_selection_locator: ArtifactLocator
    certified_fingerprint_digest: str
    effect_authorized: bool = _LIVE_CERT_EFFECT


def _load_selection(store: Any, verifier: Any, loc: ArtifactLocator, *, label: str) -> Gate3SelectionReceipt:
    return _load_verified_p1_model(store, loc, Gate3SelectionReceipt, signature_verifier=verifier, require_signed=True, label=label)


def verify_operational_renewal_binding(
    *, store: Any, signature_verifier: Any, renewal_selection_locator: object, head: LiveCertHeadRow,
) -> OperationalRenewalBinding:
    """ADR B7: a later renewal of the head's certification selection with all 11 fingerprint members byte-equal."""
    if type(head) is not LiveCertHeadRow:
        raise LiveCertHeadError("head: expected verified LiveCertHeadRow")
    store, signature_verifier = _redacting(store, signature_verifier)
    loc = _locator(renewal_selection_locator, Gate3SelectionReceipt.SCHEMA, label="renewal_selection_locator")
    renewal = _load_selection(store, signature_verifier, loc, label="operational_renewal_selection")
    if renewal.selection_role != "operational_renewal" or renewal.certification_selection_locator is None:
        raise LiveCertHeadError("operational_renewal_selection.selection_role: expected 'operational_renewal'")
    trn = _load_verified_p1_dict(store, head.transition_locator, expected_schema=TRANSITION_SCHEMA, core_keys=_TRANSITION_CORE_KEYS,
                                 signature_verifier=signature_verifier, require_signed=True, label="live_certification_transition")
    cert_sel_loc = _locator(trn["gate3_selection_locator"], Gate3SelectionReceipt.SCHEMA, label="live_certification_transition.gate3_selection_locator")
    if not _same(renewal.certification_selection_locator, cert_sel_loc):
        raise LiveCertHeadError("operational_renewal_selection.certification_selection_locator: is not the head's certification selection")
    certification = _load_selection(store, signature_verifier, cert_sel_loc, label="certification_selection")
    if certification.selection_role != "certification":
        raise LiveCertHeadError("certification_selection.selection_role: expected 'certification'")
    if _ts_us(renewal.revalidated_at_utc, field_name="operational_renewal_selection.revalidated_at_utc") <= _ts_us(
            certification.revalidated_at_utc, field_name="certification_selection.revalidated_at_utc"):
        raise LiveCertHeadError("operational_renewal_selection.revalidated_at_utc: must be later than the certification selection")
    _check_renewal_fingerprint(renewal, certification, head)
    return OperationalRenewalBinding(loc, cert_sel_loc, head.certified_fingerprint_digest)


def _check_renewal_fingerprint(renewal: Gate3SelectionReceipt, certification: Gate3SelectionReceipt, head: LiveCertHeadRow) -> None:
    ren_fp, cert_fp = renewal.certification_fingerprint.to_dict(), certification.certification_fingerprint.to_dict()
    for member in type(renewal.certification_fingerprint).KEYS:
        if canonicalize_jcs(ren_fp[member]) != canonicalize_jcs(cert_fp[member]):
            raise LiveCertHeadError(f"operational_renewal_selection.certification_fingerprint.{member}: differs from certification")
    if renewal.certification_fingerprint.digest() != head.certified_fingerprint_digest:
        raise LiveCertHeadError("operational_renewal_selection: fingerprint digest differs from the certified head")
    ident = head.identity
    if renewal.canonical_query_digest != ident.canonical_query_digest:
        raise LiveCertHeadError("operational_renewal_selection.canonical_query_digest: differs from the head identity")
    if not _same(renewal.migration_run_context_locator, certification.migration_run_context_locator):
        raise LiveCertHeadError("operational_renewal_selection.migration_run_context_locator: differs from certification")
