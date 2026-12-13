"""Shared signed read, curation and catalog fixtures for in-memory and durable stores."""
from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
from typing import TYPE_CHECKING, Any

from smart_ads.adapters.storage import InMemoryCellObjectStore, StdlibParquetLandingCodec
from smart_ads.application import (
    PREDECESSOR_P1_DOMAIN_PREFIXES,
    GlobalDatasetCatalogService,
    build_sanitized_candidate_fact_set,
    materialize_parquet_generation,
)
from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES,
    AdmittedCollection,
    ArtifactLocator,
    CanonicalQueryContract,
    ClosedValidationError,
    CollectionResult,
    DateRange,
    IbviAdsDelegationContext,
    P1Integrity,
    PurposePrerequisiteLocators,
    p1_content_digest,
    p1_signing_message,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
    ProviderCallTarget,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance, compute_git_blob_oid
from smart_ads.contracts.operational_evidence import (
    AlgorithmProvenanceIdentity,
    OperationalReadEvidence,
    SanitizedCandidateFactSet,
)
from smart_ads.domain import (
    FORBIDDEN_PIPEBOARD_ARGUMENTS,
    PINNED_LEGACY_COMMIT,
    PINNED_LEGACY_REPO,
    PINNED_PIPEBOARD_D26_SPECS,
    PIPEBOARD_PHASE1_METRIC_SOURCE_MAPPINGS,
    ActivePartitionHead,
    AuthorizedScopeRelation,
    CatalogCasRequestProjection,
    CurationExecution,
    DatasetCatalog,
    DatasetCatalogCutReceipt,
    DatasetCatalogGenesisConsumptionRecord,
    DatasetCatalogGenesisRecord,
    DatasetSnapshot,
    DriverCapabilityEntry,
    ExpectedResourceInventory,
    ExpectedResourceKey,
    GenerationManifest,
    LegacySourcePacket,
    PinnedGitArtifactMember,
    PinnedUpstreamReference,
    PipeboardPhase1Contract,
    PipeboardTransportLimits,
    PrivateRegistrySnapshot,
    RegistryBinding,
    compute_curation_window,
)
from smart_ads.ports import CellObjectStorePort, P1SignatureVerifierPort
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.transports.mcp import McpDelegationContext, McpRuntimeContext

if TYPE_CHECKING:
    from tools.catalog_runtime import DurableCatalogTransactionService


CAMPAIGN_CAPABILITY = "cap:campaign-basic-v1"
METRICS = ("metric:clicks_v1", "metric:impressions_v1", "metric:spend_v1")


@dataclass(frozen=True)
class CampaignScope:
    binding_ref: str
    account_ref: str
    resource_scope_ref: str
    front_ref: str
    profile_ref: str

    @property
    def key(self) -> tuple[str, str, str]:
        return "tenant:ibvi", self.binding_ref, self.resource_scope_ref


PINNA_SCOPE = CampaignScope(
    "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active", "front:pinna", "profile:pinna-ops",
)


@dataclass(frozen=True)
class ReadTimeline:
    admitted: str
    reserved: str
    retrieved: str
    executed: str
    consumed: str
    verified: str
    curated: str
    generated: str


INITIAL_READ = ReadTimeline(
    admitted="2026-11-11T03:00:00Z", reserved="2026-11-11T03:01:00Z",
    retrieved="2026-11-11T03:02:00.000000Z", executed="2026-11-11T03:02:00Z",
    consumed="2026-11-11T03:02:00Z", verified="2026-11-11T03:03:00Z",
    curated="2026-11-11T03:05:00Z", generated="2026-11-11T03:06:00Z",
)


@dataclass(frozen=True)
class ReservedRead:
    tag: str
    timeline: ReadTimeline
    admission: AdmittedCollection
    admission_locator: ArtifactLocator
    inventory: ExpectedResourceInventory
    inventory_locator: ArtifactLocator
    authorization: AuthorizationReceipt
    authorization_locator: ArtifactLocator
    reservation_locator: ArtifactLocator


_KEY_ID = "key:ed25519:" + ("9" * 64)
_TEST_MAC_SECRET = b"smart-ads-task3-domain-separated-p1-secret"
_DOMAINS: dict[str, str] = {**ADR_P1_DOMAIN_PREFIXES, **PREDECESSOR_P1_DOMAIN_PREFIXES}
_ADR_PIN: dict[str, str] = {
    "repository": "aiconnai/smart-ads",
    "commit_sha": "a3f19ef668748c64c5c679710c231426c5e05f6a",
    "path": "docs/adr/ADR-0001-smart-ads-read-gateway.md",
    "git_blob_oid": "1" * 40,
    "file_content_sha256": "sha256:239b53e0af44c176b78c363dc271c9fd882910bd4ab2ffb6844cb8fb2458640e",
}


def _compute_domain_sig(
    envelope: Mapping[str, Any], domain_prefix: str, *, secret: bytes = _TEST_MAC_SECRET
) -> str:
    msg = p1_signing_message(envelope, domain_prefix)
    mac32 = hmac.new(secret, msg, hashlib.sha256).digest()
    return base64.b64encode(mac32 + mac32).decode("ascii")


class DeterministicDomainP1Verifier(P1SignatureVerifierPort):
    """Domain-separated P1 verifier checking key registry, preimage digest, and MAC signature."""

    def __init__(self, *, secret: bytes = _TEST_MAC_SECRET) -> None:
        self._secret = secret
        self.verified_schemas: list[str] = []

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        schema_id = envelope.get("$schema")
        if type(schema_id) is not str or _DOMAINS.get(schema_id) != domain_prefix:
            raise ClosedValidationError("P1 verifier: schema_id / domain_prefix mismatch")
        integrity = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        key_reg = store.get_json_artifact(integrity.key_registry_snapshot_locator)
        if integrity.key_id not in key_reg.get("keys", ()):
            raise ClosedValidationError("P1 verifier: unauthorized key_id")
        if integrity.content_digest != p1_content_digest(envelope):
            raise ClosedValidationError("P1 verifier: content_digest mismatch")
        if integrity.signature_base64 != _compute_domain_sig(envelope, domain_prefix, secret=self._secret):
            raise ClosedValidationError("P1 verifier: cryptographic signature mismatch")
        self.verified_schemas.append(schema_id)


def _sign_dict(
    envelope_without_integrity: Mapping[str, Any], key_reg_loc: ArtifactLocator, *, secret: bytes = _TEST_MAC_SECRET
) -> dict[str, Any]:
    schema_id = str(envelope_without_integrity["$schema"])
    unsigned = P1Integrity(key_id=_KEY_ID, key_registry_snapshot_locator=key_reg_loc)
    preimage = {**envelope_without_integrity, "integrity": unsigned.to_dict()}
    signature = _compute_domain_sig(preimage, _DOMAINS[schema_id], secret=secret)
    integrity = P1Integrity(_KEY_ID, key_reg_loc, p1_content_digest(preimage), signature)
    return {**envelope_without_integrity, "integrity": integrity.to_dict()}


def _put_signed_env(
    store: CellObjectStorePort, schema_id: str, body: Mapping[str, Any], key_reg_loc: ArtifactLocator,
    *, secret: bytes = _TEST_MAC_SECRET,
) -> tuple[dict[str, Any], ArtifactLocator]:
    envelope = {"$schema": schema_id, **{k: v for k, v in body.items() if k != "integrity"}}
    signed_envelope = _sign_dict(envelope, key_reg_loc, secret=secret)
    return signed_envelope, store.put_json_artifact(schema_id, signed_envelope)


def _put_signed_obj(
    store: CellObjectStorePort, obj: Any, key_reg_loc: ArtifactLocator, *, secret: bytes = _TEST_MAC_SECRET
) -> tuple[Any, ArtifactLocator]:
    signed, loc = _put_signed_env(store, obj.SCHEMA, obj.to_dict(), key_reg_loc, secret=secret)
    return type(obj).from_dict(signed, require_signed=True), loc


def _put_git_prov(
    store: CellObjectStorePort, key_reg_loc: ArtifactLocator, repo: str, commit: str, path: str, raw: bytes,
    *, secret: bytes = _TEST_MAC_SECRET,
) -> tuple[GitArtifactProvenance, ArtifactLocator]:
    prov = GitArtifactProvenance(
        repo, commit, path, compute_git_blob_oid(raw), "sha256:" + hashlib.sha256(raw).hexdigest(), "2026-11-10T00:00:00Z"
    )
    return _put_signed_obj(store, prov, key_reg_loc, secret=secret)


def _prereq_result_body(result_schema: str, run_loc: ArtifactLocator) -> dict[str, Any]:
    """Complete closed core body (no integrity) for a pre-cutover effect result (ADR-0001 §12.7)."""
    common = {
        "$schema": result_schema, "migration_run_context_locator": run_loc.to_dict(),
        "tenant_ref": "tenant:ibvi", "cell_ref": "cell:ibvi-primary",
        "verification_status": "VERIFIED", "verified_at_utc": "2026-11-10T00:02:00Z",
    }
    if result_schema == "smart_ads/workload_identity_execution_result/v1":
        return {
            **common, "workload_identity_spec_digest": "sha256:" + ("a" * 64),
            "provisioned_principal_ref": "principal:workload-01",
        }
    if result_schema == "smart_ads/deployment_config_execution_result/v1":
        return {
            **common, "deployment_configuration_digest": "sha256:" + ("d" * 64),
            "target_runtime_ref": "runtime:hermes-prod", "consumer_repository": "limaronaldo/hermes-ronaldo",
            "consumer_commit_sha": "c" * 40, "deployed_release_id": "release:hermes-001",
            "runtime_binary_sha256": "sha256:" + ("c" * 64),
        }
    raise ValueError(f"unsupported pre-cutover result schema: {result_schema}")


def _put_prereq_chain(
    store: CellObjectStorePort, run_loc: ArtifactLocator, key_reg_loc: ArtifactLocator,
    *, action: str, slot: str, subject_kind: str, result_schema: str, tag: str, secret: bytes = _TEST_MAC_SECRET,
) -> ArtifactLocator:
    _, res_loc = _put_signed_env(store, result_schema, _prereq_result_body(result_schema, run_loc), key_reg_loc, secret=secret)
    subj = {"subject_kind": subject_kind, "migration_run_context_locator": run_loc.to_dict(), "tag": tag}
    nonce = f"nonce-pre-{tag}"
    _, a_loc = _put_signed_env(store, AuthorizationReceipt.SCHEMA, {"authorization_id": f"auth:{tag}", "migration_run_context_locator": run_loc.to_dict(), "action": action, "dag_slot": slot, "subject": subj, "parameters_digest": "sha256:" + ("1" * 64), "predecessor_locators": [], "approving_principal_ref": "principal:ops-01", "issued_at_utc": "2026-11-10T00:00:00Z", "valid_until_utc": "2026-11-12T00:00:00Z", "single_use_nonce": nonce}, key_reg_loc, secret=secret)
    _, r_loc = _put_signed_env(store, AuthorizationReservationRecord.SCHEMA, {"reservation_id": f"resv:{tag}", "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": a_loc.to_dict(), "authorization_receipt_digest": a_loc.content_digest, "single_use_nonce": nonce, "action": action, "dag_slot": slot, "subject": subj, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": "2026-11-10T00:01:00Z"}, key_reg_loc, secret=secret)
    _, e_loc = _put_signed_env(store, ExecutionReceipt.SCHEMA, {"execution_id": f"exec:{tag}", "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": a_loc.to_dict(), "reservation_locator": r_loc.to_dict(), "single_use_nonce": nonce, "action": action, "dag_slot": slot, "subject": subj, "execution_status": "succeeded", "action_result_locator": res_loc.to_dict(), "executed_at_utc": "2026-11-10T00:02:00Z"}, key_reg_loc, secret=secret)
    _, c_loc = _put_signed_env(store, AuthorizationConsumptionRecord.SCHEMA, {"consumption_id": f"cons:{tag}", "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": a_loc.to_dict(), "authorization_receipt_digest": a_loc.content_digest, "reservation_locator": r_loc.to_dict(), "execution_locator": e_loc.to_dict(), "single_use_nonce": nonce, "action": action, "dag_slot": slot, "consumption_status": "consumed", "consumed_at_utc": "2026-11-10T00:02:00Z"}, key_reg_loc, secret=secret)
    _, p_loc = _put_signed_env(store, EffectProof.SCHEMA, {"effect_proof_id": f"proof:{tag}", "migration_run_context_locator": run_loc.to_dict(), "action": action, "dag_slot": slot, "authorization_locator": a_loc.to_dict(), "reservation_locator": r_loc.to_dict(), "execution_locator": e_loc.to_dict(), "consumption_locator": c_loc.to_dict(), "action_result_locator": res_loc.to_dict(), "verified_at_utc": "2026-11-10T00:03:00Z"}, key_reg_loc, secret=secret)
    return p_loc


class SignedReadWorld:
    """Hermetic signed world for snapshot rows, read index, and MCP handler verification."""

    def __init__(
        self,
        *,
        scope: CampaignScope,
        store: CellObjectStorePort | None = None,
        run_loc: ArtifactLocator | None = None,
        key_reg_loc: ArtifactLocator | None = None,
        verifier: P1SignatureVerifierPort | None = None,
        secret: bytes = _TEST_MAC_SECRET,
    ) -> None:
        self.scope = scope
        self._secret = secret
        self.store, self.codec = store or InMemoryCellObjectStore(), StdlibParquetLandingCodec()
        self.verifier = verifier or DeterministicDomainP1Verifier(secret=secret)
        self.cell_ref = "cell:ibvi-primary"
        self.key_reg_loc = key_reg_loc or self.store.put_json_artifact("smart_ads/key_authorization_registry/v1", {"$schema": "smart_ads/key_authorization_registry/v1", "keys": [_KEY_ID]})
        if run_loc is None:
            g2_rec = ArtifactLocator.from_digest("smart_ads/gate2_approval_receipt/v1", "sha256:" + ("5" * 64))
            _, self.run_loc = _put_signed_env(self.store, "smart_ads/migration_run_context/v1", {"gate2_receipt_locator": g2_rec.to_dict(), "approved_adr_git_identity": _ADR_PIN, "legacy_source_identity": {"repository": PINNED_LEGACY_REPO, "commit_sha": PINNED_LEGACY_COMMIT}, "tenant_ref": "tenant:ibvi", "cell_ref": self.cell_ref, "run_id": "run:mcp-001", "created_at_utc": "2026-11-10T00:00:00Z"}, self.key_reg_loc, secret=self._secret)
        else:
            self.run_loc = run_loc
        self._init_registry_and_prereqs()
        self._init_algorithms()
        self._init_genesis()

    def _put_signed(self, obj: Any) -> tuple[Any, ArtifactLocator]:
        return _put_signed_obj(self.store, obj, self.key_reg_loc, secret=self._secret)

    def _init_registry_and_prereqs(self) -> None:
        d26_fixed = []
        for role, path, blob_oid, file_sha in PINNED_PIPEBOARD_D26_SPECS:
            _, m_loc = self._put_signed(GitArtifactProvenance(PINNED_LEGACY_REPO, PINNED_LEGACY_COMMIT, path, blob_oid, file_sha, "2026-11-10T00:00:00Z"))
            d26_fixed.append(PinnedGitArtifactMember(role, PINNED_LEGACY_REPO, PINNED_LEGACY_COMMIT, path, blob_oid, file_sha, m_loc))
        raw_drv = PipeboardPhase1Contract("driver-contract:pipeboard-phase1-v1", "pipeboard_hosted", LegacySourcePacket(PINNED_LEGACY_REPO, PINNED_LEGACY_COMMIT, tuple(d26_fixed)), PinnedUpstreamReference(), PipeboardTransportLimits(forbidden_arguments=FORBIDDEN_PIPEBOARD_ARGUMENTS), dict(PIPEBOARD_PHASE1_METRIC_SOURCE_MAPPINGS))
        self.driver_contract, self.driver_loc = self._put_signed(raw_drv)
        cap = DriverCapabilityEntry(CAMPAIGN_CAPABILITY, "1.0.0", "pipeboard_hosted", self.driver_loc, self.driver_loc.content_digest, self.scope.resource_scope_ref, "live_certified", METRICS)
        raw_reg = PrivateRegistrySnapshot(
            "registry-snapshot:ibvi-001", "tenant:ibvi", "2026-11-10T00:00:00Z", "2026-11-15T00:00:00Z",
            "hmac-sha256-b32-v1", "key:tenant-ibvi-hmac-v1",
            (RegistryBinding(self.scope.binding_ref, self.scope.account_ref, "provider:pipeboard", "meta", "BRL", "pipeboard_hosted"),),
            (AuthorizedScopeRelation(self.scope.front_ref, self.scope.profile_ref, self.scope.binding_ref, self.scope.resource_scope_ref),), (cap,),
        )
        self.registry, self.reg_loc = self._put_signed(raw_reg)
        p_locs = {k: _put_signed_env(self.store, s, {"migration_run_context_locator": self.run_loc.to_dict(), "slot": k}, self.key_reg_loc, secret=self._secret)[1] for k, s in (("step2", "smart_ads/legacy_step2_implementation_evidence/v1"), ("act", "smart_ads/smart_ads_live_read_activation_receipt/v1"), ("head", "smart_ads/live_certification_head/v1"), ("trans", "smart_ads/live_certification_transition/v1"), ("cert", "smart_ads/live_certification_certificate/v1"), ("gate3", "smart_ads/gate3_selection_receipt/v1"))}
        _, del_loc = self._put_signed(IbviAdsDelegationContext("/ibvi-ads", "conductor:hermes", self.scope.front_ref, self.scope.profile_ref, "tenant:ibvi", self.scope.binding_ref, self.scope.resource_scope_ref, "smart_ads.queries.get_campaign_performance_v1", "sha256:" + ("8" * 64), "2026-11-11T02:55:00Z", "2026-11-11T04:00:00Z", "nonce-mcp-001"))
        wi_pf = _put_prereq_chain(self.store, self.run_loc, self.key_reg_loc, action="workload_identity_provision", slot="workload_identity_effect_proof", subject_kind="workload_identity_target", result_schema="smart_ads/workload_identity_execution_result/v1", tag="wi", secret=self._secret)
        dp_pf = _put_prereq_chain(self.store, self.run_loc, self.key_reg_loc, action="deployment_config_apply", slot="deployment_config_effect_proof", subject_kind="deployment_target", result_schema="smart_ads/deployment_config_execution_result/v1", tag="dp", secret=self._secret)
        self.prereqs = PurposePrerequisiteLocators(purpose="operational_read", legacy_step2_evidence_locator=p_locs["step2"], live_read_activation_receipt_locator=p_locs["act"], live_certification_head_locator=p_locs["head"], live_certification_transition_locator=p_locs["trans"], live_certification_certificate_locator=p_locs["cert"], gate3_operational_renewal_locator=p_locs["gate3"], workload_identity_effect_proof_locator=wi_pf, deployment_effect_proof_locator=dp_pf, delegation_context_locator=del_loc)

    def _init_algorithms(self) -> None:
        sp, sp_loc = _put_git_prov(self.store, self.key_reg_loc, "aiconnai/smart-ads", "a" * 40, "src/smart_ads/application/curation_pipeline.py", b"# sanitize", secret=self._secret)
        cp, cp_loc = _put_git_prov(self.store, self.key_reg_loc, "aiconnai/smart-ads", "a" * 40, "src/smart_ads/domain/curation.py", b"# curate", secret=self._secret)
        self.san_alg = AlgorithmProvenanceIdentity("algorithm:sanitize-v1", "1.0.0", sp_loc, sp.repository, sp.commit_sha, sp.path, sp.git_blob_oid, sp.file_content_sha256, "cpython-3.12", SanitizedCandidateFactSet.SCHEMA)
        self.cur_alg = AlgorithmProvenanceIdentity("algorithm:curate-v1", "1.0.0", cp_loc, cp.repository, cp.commit_sha, cp.path, cp.git_blob_oid, cp.file_content_sha256, "cpython-3.12", CurationExecution.SCHEMA)

    def _reserve_read(
        self, metric_date: str, tag: str, campaigns: tuple[str, ...], *, timeline: ReadTimeline = INITIAL_READ,
    ) -> ReservedRead:
        scope = self.scope
        now = datetime.fromisoformat(timeline.admitted)
        _, clock_loc = self._put_signed(ClockAttestation(
            f"clock:{tag}", now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), 250,
            (now - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (now + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), 30,
        ))
        dr = DateRange(metric_date, metric_date, True)
        caps = (CAMPAIGN_CAPABILITY,)
        cqc = CanonicalQueryContract(
            "tenant:ibvi", scope.binding_ref, scope.account_ref, scope.resource_scope_ref, "meta",
            "previous_local_day", dr, "America/Sao_Paulo", "2026a", "campaign", METRICS, caps,
        )
        raw_adm = AdmittedCollection(
            f"admission:{tag}", "operational_read", "sha256:" + ("5" * 64), "tenant:ibvi",
            scope.binding_ref, scope.account_ref, scope.resource_scope_ref, "campaign", caps,
            timeline.admitted, clock_loc, 250, "2026a", "America/Sao_Paulo", dr,
            self.reg_loc, self.reg_loc.content_digest, "BRL", "pipeboard_hosted",
            self.driver_loc, self.driver_loc.content_digest, "sha256:" + ("6" * 64), cqc,
            cqc.canonical_query_digest, self.prereqs, ("operational_provider_read",),
        )
        adm, adm_loc = self._put_signed(raw_adm)
        keys = tuple(
            ExpectedResourceKey(scope.binding_ref, scope.account_ref, ref, "campaign", metric_date)
            for ref in campaigns
        )
        inventory, inv_loc = self._put_signed(
            ExpectedResourceInventory(
                f"inventory:{tag}", self.reg_loc, self.reg_loc.content_digest, "tenant:ibvi",
                scope.binding_ref, scope.account_ref, scope.resource_scope_ref, dr, keys,
            ),
        )
        subj = ProviderCallTarget(
            self.run_loc, adm_loc, "operational", "provider-target:pipeboard", adm.canonical_query_digest,
            self.reg_loc, "tenant:ibvi", scope.binding_ref, scope.account_ref, scope.resource_scope_ref,
            self.prereqs.delegation_context_locator,
        )
        nonce = f"nonce-op-{tag}"
        auth, a_loc = self._put_signed(
            AuthorizationReceipt(
                f"auth:{tag}", self.run_loc, "provider_operational_read", "operational_provider_read_effect_proof",
                subj, "sha256:" + ("7" * 64), (adm_loc,), "principal:op-01",
                timeline.admitted, "2026-11-11T04:00:00Z", nonce,
            ),
        )
        _, rv_loc = self._put_signed(
            AuthorizationReservationRecord(
                f"rv:{tag}", self.run_loc, a_loc, a_loc.content_digest, nonce, auth.action, auth.dag_slot,
                subj, "consumed", None, timeline.reserved,
            ),
        )
        return ReservedRead(tag, timeline, adm, adm_loc, inventory, inv_loc, auth, a_loc, rv_loc)

    def _record_read(self, read: ReservedRead, result: CollectionResult, fact_digest: str) -> ArtifactLocator:
        tag, adm, auth = read.tag, read.admission, read.authorization
        a_loc, rv_loc = read.authorization_locator, read.reservation_locator
        _, res_loc = self._put_signed(result)
        _, ex_loc = self._put_signed(
            ExecutionReceipt(
                f"ex:{tag}", self.run_loc, a_loc, rv_loc, auth.single_use_nonce, auth.action, auth.dag_slot,
                auth.subject, "succeeded", res_loc, read.timeline.executed,
            ),
        )
        _, cn_loc = self._put_signed(
            AuthorizationConsumptionRecord(
                f"cn:{tag}", self.run_loc, a_loc, a_loc.content_digest, rv_loc, ex_loc, auth.single_use_nonce,
                auth.action, auth.dag_slot, "consumed", read.timeline.consumed,
            ),
        )
        _, pf_loc = self._put_signed(
            EffectProof(
                f"pf:{tag}", self.run_loc, auth.action, auth.dag_slot, a_loc, rv_loc, ex_loc, cn_loc, res_loc,
                read.timeline.verified,
            ),
        )
        _, ev_loc = self._put_signed(
            OperationalReadEvidence(
                self.run_loc, adm.tenant_ref, adm.binding_ref, adm.account_ref, adm.resource_scope_ref,
                adm.canonical_query_digest, self.reg_loc, self.reg_loc.content_digest, read.inventory_locator,
                read.admission_locator, read.admission_locator.content_digest, res_loc, res_loc.content_digest,
                fact_digest, a_loc, rv_loc, ex_loc, cn_loc, pf_loc,
            ),
        )
        return ev_loc

    def _materialize_gen(
        self, tag: str, mode: str, date_str: str, ev_loc: ArtifactLocator, base_cat_loc: ArtifactLocator,
        snap_loc: ArtifactLocator | None, cut_loc: ArtifactLocator | None, hist_locs: tuple[ArtifactLocator, ...],
        parent_loc: ArtifactLocator | None, *, timeline: ReadTimeline = INITIAL_READ,
    ) -> tuple[GenerationManifest, ArtifactLocator, ArtifactLocator]:
        raw_cs = build_sanitized_candidate_fact_set(migration_run_context_locator=self.run_loc, sanitization_algorithm_identity=self.san_alg, store=self.store, evidence_locators=(ev_loc,), require_signed_inputs=True)
        _, cs_loc = self._put_signed(raw_cs)
        win = compute_curation_window(date_str, "America/Sao_Paulo", "2026a", 1)
        raw_cur = CurationExecution(self.run_loc, f"cur:{tag}", mode, date_str, "America/Sao_Paulo", "2026a", 1, win, cs_loc, self.cur_alg, self.genesis_loc if mode == "genesis" else None, base_cat_loc, snap_loc, cut_loc, hist_locs, timeline.curated)  # type: ignore[arg-type]
        _, cur_loc = self._put_signed(raw_cur)
        raw_gm, _ = materialize_parquet_generation(generation_id=f"gen:{tag}", created_at_utc=timeline.generated, registry_snapshot_locator=self.reg_loc, curation_locator=cur_loc, store=self.store, parquet_codec=self.codec, parent_generation_manifest_locator=parent_loc)
        gm, gm_loc = self._put_signed(raw_gm)
        return gm, gm_loc, cur_loc

    def _signed(self, obj: Any) -> Any:
        """Compute the exact envelope in memory. The catalog service owns the write."""
        signed = _sign_dict(obj.to_dict(), self.key_reg_loc, secret=self._secret)
        return type(obj).from_dict(signed, require_signed=True)

    def _commit_signed_cut(
        self, svc: GlobalDatasetCatalogService | DurableCatalogTransactionService,
        gm: GenerationManifest, gm_loc: ArtifactLocator,
    ) -> tuple[str, DatasetSnapshot]:
        """Commit a signed cut and prepare its signed snapshot without publishing it."""
        old_loc, old_cat = svc.current_head()
        idx = old_cat.catalog_epoch + 1
        cut_id, linearization_id = f"cut:{idx}", f"lin:{idx}"
        ts = f"2026-11-11T03:{6 + idx:02d}:00Z"
        heads = {head.partition_key: head for head in old_cat.partition_heads}
        previous = heads.get(gm.partition_key)
        seq = 1 if previous is None else previous.head_sequence_number + 1
        heads[gm.partition_key] = ActivePartitionHead(gm.partition_key, seq, gm_loc)
        catalog = self._signed(DatasetCatalog(
            f"catalog:{idx}", self.cell_ref, idx, ts, tuple(heads[key] for key in sorted(heads)),
        ))
        cat_loc = catalog.locator()
        genesis = self.genesis_loc if old_cat.catalog_epoch == 0 else None
        consumption = None
        if genesis is not None:
            consumption = self._signed(DatasetCatalogGenesisConsumptionRecord(
                genesis, genesis.content_digest, old_loc, old_loc.content_digest, cat_loc,
                cat_loc.content_digest, cut_id, linearization_id, ts,
            ))
        projection = CatalogCasRequestProjection(
            "add_partition" if previous is None else "replace_partition",
            old_cat.catalog_epoch, old_loc.content_digest, gm.partition_key, seq, gm_loc,
        )
        receipt = self._signed(DatasetCatalogCutReceipt(
            cut_id, self.cell_ref, self.run_loc, old_loc, old_loc.content_digest, old_cat.catalog_epoch,
            cat_loc, cat_loc.content_digest, idx, projection, linearization_id, ts,
            genesis, genesis.content_digest if genesis else None,
            consumption.locator() if consumption else None,
            consumption.locator().content_digest if consumption else None,
        ))
        committed, catalog_loc, _, receipt_loc = svc.commit_partition_cut(
            cut_id=cut_id, cas_linearization_id=linearization_id, committed_at_utc=ts,
            expected_old_catalog_locator=old_loc, expected_old_catalog_epoch=old_cat.catalog_epoch,
            generation_manifest_locator=gm_loc, new_catalog_id=catalog.catalog_id,
            genesis_record_locator=genesis, consumption_integrity=consumption.integrity if consumption else None,
            catalog_integrity=catalog.integrity, receipt_integrity=receipt.integrity,
        )
        return cut_id, self._signed(DatasetSnapshot(
            f"snapshot:{idx}", committed.catalog_epoch, catalog_loc, receipt_loc, ts, committed.partition_heads,
        ))

    def _init_genesis(self) -> None:
        _, self.epoch0_loc = self._put_signed(DatasetCatalog("catalog:0", self.cell_ref, 0, "2026-11-10T00:00:00Z", ()))
        _, self.genesis_loc = self._put_signed(DatasetCatalogGenesisRecord("genesis:001", self.cell_ref, self.run_loc, self.epoch0_loc, self.epoch0_loc.content_digest, "authority:root", "2026-11-10T00:01:00Z"))


def mcp_context(
    method: str,
    *,
    front_ref: str = PINNA_SCOPE.front_ref,
    profile_ref: str = PINNA_SCOPE.profile_ref,
    tenant_ref: str = "tenant:ibvi",
    binding_ref: str = PINNA_SCOPE.binding_ref,
    resource_scope_ref: str = PINNA_SCOPE.resource_scope_ref,
    clock_lower_utc: str = "2026-11-12T12:01:00Z",
    clock_upper_utc: str = "2026-11-12T12:01:02Z",
    issued_at_utc: str = "2026-11-12T12:00:00Z",
    valid_until_utc: str = "2026-11-12T12:15:00Z",
) -> McpRuntimeContext:
    del_loc = ArtifactLocator.from_digest("smart_ads/ibvi_ads_delegation_context/v1", "sha256:" + ("e" * 64))
    deleg = McpDelegationContext(
        schema="smart_ads/ibvi_ads_delegation_context/v1", route="/ibvi-ads", host_conductor_ref="conductor:hermes",
        front_ref=front_ref, profile_ref=profile_ref, tenant_ref=tenant_ref, binding_ref=binding_ref,
        resource_scope_ref=resource_scope_ref, allowed_method=method, policy_digest="sha256:" + ("d" * 64),
        issued_at_utc=issued_at_utc, valid_until_utc=valid_until_utc, nonce="nonce-mcp-test-01", locator=del_loc,
    )
    return McpRuntimeContext(clock_lower_utc=clock_lower_utc, clock_upper_utc=clock_upper_utc, delegation_context=deleg)
