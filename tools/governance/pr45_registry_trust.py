"""Multi-key registry trust shared by the Gate 3 and shadow verifiers: CLI flags plus embedded worker source.

Trust modes of the signed verifiers:

* registry-pinned: `--key-registry-snapshot-digest` pins the Layer-3 digest of one `key_authorization_registry/v1`
  snapshot and `--pubkey-raw-base64` is the external trust anchor that signed it (ADR-0001 §12.1). Every artifact
  signer is then resolved, per role and per schema, from that authenticated snapshot;
* single-key: `--pubkey-raw-base64` alone pins the one key that signed every artifact;
* unpinned: `--allow-unpinned`, which can never be combined with a pinned snapshot.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from collections.abc import Mapping
import re
from typing import Any, Final

PINNED_REGISTRY_PARAM: Final[str] = "_cli_pinned_registry_digest"
_CLI_PARAM_PREFIX: Final[str] = "_cli_"
_SHA256_PREFIXED_RE: Final[re.Pattern[str]] = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def add_registry_trust_args(parser: argparse.ArgumentParser) -> None:
    """Register the trust-anchor, registry-pin, unpinned and signed/unsigned flags (signed by default)."""
    parser.add_argument(
        "--pubkey-raw-base64", default=None,
        help="raw Ed25519 public key: the registry trust anchor with --key-registry-snapshot-digest, else the sole signer",
    )
    parser.add_argument(
        "--key-registry-snapshot-digest", default=None,
        help="sha256:<hex> digest of the pinned key_authorization_registry/v1 snapshot that resolves every role signer",
    )
    parser.add_argument(
        "--allow-unpinned", action="store_true",
        help="explicitly allow signed mode without --pubkey-raw-base64 trust anchor",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--require-signed", action="store_true")
    mode.add_argument(
        "--allow-unsigned", action="store_false", dest="require_signed",
        help="explicitly skip signature verification (default: signed-by-default)",
    )
    parser.set_defaults(require_signed=True)


def _check_anchor_pubkey(pubkey: object, *, label: str) -> None:
    if type(pubkey) is not str or not pubkey:
        raise ValueError(f"{label}: --key-registry-snapshot-digest requires the trust anchor --pubkey-raw-base64")
    try:
        raw = base64.b64decode(pubkey, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label}: --pubkey-raw-base64 is not valid base64") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != pubkey:
        raise ValueError(f"{label}: --pubkey-raw-base64 expected canonical base64 of a 32-byte Ed25519 key")


def resolve_registry_trust(args: argparse.Namespace, *, label: str) -> tuple[bool, str | None, str | None]:
    """Return `(require_signed, pubkey, registry_digest)`, rejecting every contradictory flag combination."""
    require_signed = bool(getattr(args, "require_signed", True))
    allow_unpinned = bool(getattr(args, "allow_unpinned", False))
    pubkey = getattr(args, "pubkey_raw_base64", None)
    digest = getattr(args, "key_registry_snapshot_digest", None)
    if digest is None:
        if require_signed and not pubkey and not allow_unpinned:
            raise ValueError(f"{label}: --pubkey-raw-base64 required when signed (pass --allow-unpinned to opt out)")
        return require_signed, pubkey, None
    if type(digest) is not str or not _SHA256_PREFIXED_RE.fullmatch(digest):
        raise ValueError(f"{label}: --key-registry-snapshot-digest expected 'sha256:<64_lowercase_hex>'")
    if not require_signed:
        raise ValueError(f"{label}: --allow-unsigned contradicts --key-registry-snapshot-digest")
    if allow_unpinned:
        raise ValueError(f"{label}: --allow-unpinned contradicts --key-registry-snapshot-digest")
    _check_anchor_pubkey(pubkey, label=label)
    return require_signed, pubkey, digest


def attach_registry_pin(params: Mapping[str, Any], digest: str | None) -> dict[str, Any]:
    """Attach the CLI-owned registry pin to the worker params; callers can never supply `_cli_*` names."""
    owned = sorted(k for k in params if k.startswith(_CLI_PARAM_PREFIX))
    if owned:
        raise ValueError(f"params: CLI-owned names forbidden (use CLI flags): {owned}")
    if digest is None:
        return dict(params)
    if "allow_unpinned" in params:
        raise ValueError("params: allow_unpinned is forbidden with --key-registry-snapshot-digest")
    return {**params, PINNED_REGISTRY_PARAM: digest}


WORKER_REGISTRY_TRUST_SOURCE: Final[str] = r'''_TRUST_PIN_PARAM = "_cli_pinned_registry_digest"
# Issuance/action instants that do not end in `_at_utc`; kept in lockstep with the Gate 4 worker.
_TRUST_TS_FIELDS = ("lower_bound_utc", "upper_bound_utc", "now_utc", "created_at", "generated_at")
# Future deadlines, never signing instants: bounding them by the signer key validity would be wrong.
_TRUST_TS_EXCLUDED = frozenset({"valid_until_utc", "shadow_authorization_expires_at_utc"})
_TRUST_NESTED_TS = {
    "smart_ads/certification_7b_record/v1": (("candidate_execution", "retrieved_at_utc"), ("reference_execution", "retrieved_at_utc")),
    "smart_ads/collection_result/v1": (("retrieval_context", "retrieved_at_utc"),),
}
# Schemas that genuinely carry no signing/execution instant; every other signed envelope fails closed without one.
_TRUST_TIMELESS_SCHEMAS = frozenset({
    "smart_ads/business_calendar/v1", "smart_ads/consumer_feature_flag_contract/v1", "smart_ads/ibvi_ads_delegation_contract/v1",
    "smart_ads/legacy_seam_contract/v1", "smart_ads/legacy_seam_release/v1", "smart_ads/decomposition_manifest/v1",
    "smart_ads/native_request_projection/v1", "smart_ads/pipeboard_phase1_contract/v1", "smart_ads/expected_resource_inventory/v1",
    "smart_ads/tolerance_profile/v1", "smart_ads/operational_read_evidence/v1", "smart_ads/sanitized_candidate_fact_set/v1",
    "smart_ads/certification_record/v1", "smart_ads/finding/v1", "smart_ads/formula_bundle/v1", "smart_ads/base_metric_definition/v1",
    "smart_ads/gate2_authority_policy/v1", "smart_ads/protected_merge_evidence/v1", "smart_ads/analysis_execution/v1",
    "smart_ads/analysis_policy/v1", "smart_ads/analysis_replay_input_bundle/v1", "smart_ads/analysis_result/v1",
    "smart_ads/analysis_result_schema/v1",
})
# ADR-0001 12.7 signer role -> schemas; names follow the ratified registries and the post-cutover worker maps.
_TRUST_ROLE_SCHEMAS = {
    # `legacy_step2_implementation_evidence` is the one schema with two roles: the ratified registries (epochs 3-5)
    # grant it to the trust anchor, while the ADR profile names the legacy-evidence verifier.
    "trust_anchor": "gate2_authority_policy protected_merge_evidence migration_run_context legacy_step2_implementation_evidence",
    "legacy_evidence_verifier": "legacy_step2_implementation_evidence",
    "gate2_approver": "gate2_approval_receipt delivery_mode_decision_receipt",
    "live_read_activator": "smart_ads_live_read_activation_receipt", "decomposition_owner": "decomposition_manifest",
    "decomposition_head_service": "decomposition_manifest_head", "decomposition_adjudicator": "decomposition_fork_adjudication",
    "protected_release_verifier": "legacy_seam_release", "legacy_seam_contract_verifier": "legacy_seam_contract",
    "security_owner": "sealed_sandbox_profile", "build_provenance_verifier": "wheel_build_provenance",
    "build_boundary_verifier": "wheel_boundary_report", "7a_verifier": "negative_security_test_report",
    "security_verifier": "mcp_rejection_matrix_report", "independent_7a_verifier": "certification_7a_record",
    "gov1_convergence_verifier": "gov1_convergence_record", "clock": "clock_attestation", "registry_publisher": "private_registry_snapshot",
    "capability_registry_authority": "capability_revalidation_transition capability_invalidation_transition",
    "host_conductor": "ibvi_ads_delegation_context", "admission_runtime": "admitted_collection",
    "consumer_routing_verifier": "ibvi_ads_delegation_contract shadow_mode_activation_result rollback_toggle_result consumer_feature_flag_contract",
    "provider_port_policy_owner": "pipeboard_phase1_contract", "gate3_verifier": "gate3_evidence_packet",
    "gate3_policy_owner": "gate3_freshness_profile", "gate3_selector": "gate3_selection_receipt", "gate3_tolerance_authority": "tolerance_profile",
    "reservation_service": "authorization_reservation_record", "consumption_ledger": "authorization_consumption_record",
    "workload_identity_verifier": "workload_identity_execution_result", "deployment_verifier": "deployment_config_execution_result",
    "collection_executor": "collection_result native_request_projection", "cutover_executor": "cutover_execution_result",
    "retirement_executor": "retirement_execution_result", "legacy_deployment_control_plane": "legacy_deployment_state_snapshot",
    "legacy_surface_policy_owner": "legacy_surface_enumeration_contract", "legacy_deployment_surface_verifier": "legacy_deployment_readback",
    "legacy_surface_verifier": "legacy_read_endpoint_inventory", "reconciliation_authority": "reservation_reconciliation_record",
    "readiness_builder": "effect_proof migration_manifest", "git_provenance_verifier": "git_artifact_provenance",
    "certification_7b_record": "certification_7b_record", "certification_head_service": "live_certification_head",
    "certification_transition_authority": "live_certification_transition live_certification_certificate",
    "semantic_registry_owner": "base_metric_definition formula_bundle", "private_registry_publisher": "expected_resource_inventory",
    "curation_admission_verifier": "sanitized_candidate_fact_set", "curation_executor": "curation_execution",
    "generation_publisher": "generation_manifest", "external_catalog_bootstrap_authority": "dataset_catalog_genesis_record",
    "global_catalog_service": "dataset_catalog_genesis_consumption_record dataset_catalog dataset_catalog_cut_receipt",
    "snapshot_publisher": "dataset_snapshot", "analysis_build_verifier": "analysis_replay_input_bundle",
    "analysis_policy_authority": "analysis_policy", "analysis_schema_authority": "analysis_result_schema",
    "analysis_executor": "analysis_result analysis_execution finding", "certification_verifier": "certification_record",
    "report_executor": "report_execution", "retention_authority": "retention_root retention_release_proof retention_root_admission_proof",
    "retention_root_set_service": "retention_root_set_head retention_root_set_cas_receipt",
    "retention_executor": "retention_release_result retention_root_admission_result", "seam_verifier": "seam_parity_record",
    "acceptance_policy_owner": "acceptance_profile", "calendar_authority": "business_calendar",
    "collection_evidence_verifier": "operational_read_evidence", "acceptance_verifier": "operational_read_proof_set shadow_acceptance_record",
    "hermes_deployment_surface_verifier": "consumer_deployment_readback", "shadow_operator": "daily_acceptance_token weekly_acceptance_token",
    "rollback_verifier": "rollback_prestate_record rollback_query_log rollback_test_receipt incident_rollback_receipt",
    "rollback_policy_owner": "rollback_test_protocol", "toggle_executor": "rollback_toggle_event",
    "hermes_runtime": "feature_flag_ack_record feature_flag_readback_record", "routing_runtime": "rollback_drain_record",
    "rollback_executor": "incident_rollback_result", "readiness_validator": "manifest_validation_record readiness_attestation_payload",
    "readiness_attestor": "readiness_attestation", "gate4_policy_owner": "gate4_freshness_profile", "gate4_verifier": "gate4_verification_record",
    "monitoring_verifier": "stabilization_hour_bucket retirement_hour_bucket", "stabilization_verifier": "stabilization_period_completion_record",
    "retirement_verifier": "retirement_verification_record", "completion_authority": "migration_completion_record",
}
_TRUST_SCHEMA_ROLES = {
    f"smart_ads/{name}/v1": frozenset(role for role, names in _TRUST_ROLE_SCHEMAS.items() if name in names.split())
    for listed in _TRUST_ROLE_SCHEMAS.values() for name in listed.split()
}
# The authorizer and the executor depend on the envelope `action`; an action without a ratified dedicated role keeps
# the generic ADR roles ("action-authorized human role" / "action executor"). An unlisted action fails closed.
_TRUST_ACTION_ROLES = {
    "smart_ads/authorization_receipt/v1": {
        **dict.fromkeys(("provider_operational_read", "shadow_mode_enable", "rollback_toggle"), "action_authorizer"),
        **dict.fromkeys(("readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision",
                         "provider_call_7b_candidate", "provider_call_7b_reference"), "readiness_authorizer"),
        **dict.fromkeys(("retention_root_admission", "retention_release"), "retention_authority"),
        "cutover_execution": "cutover_authorizer", "incident_rollback": "incident_rollback_authorizer",
        "legacy_read_retirement": "retirement_authorizer",
    },
    "smart_ads/execution_receipt/v1": {
        **dict.fromkeys(("provider_operational_read", "shadow_mode_enable", "rollback_toggle"), "action_executor"),
        **dict.fromkeys(("retention_root_admission", "retention_release"), "retention_executor"),
        "readiness_attestation_sign": "readiness_attestation_executor", "deployment_config_apply": "deployment_verifier",
        "workload_identity_provision": "workload_identity_verifier", "provider_call_7b_candidate": "candidate_execution",
        "provider_call_7b_reference": "reference_execution", "cutover_execution": "cutover_executor",
        "incident_rollback": "rollback_executor", "legacy_read_retirement": "retirement_executor",
    },
}


def _trust_required_roles(envelope: Mapping[str, Any]) -> frozenset[str]:
    """Registry roles allowed to sign this envelope; an unprofiled schema or action fails closed."""
    schema_id, action = envelope["$schema"], envelope.get("action")
    if (by_action := _TRUST_ACTION_ROLES.get(schema_id)) is None:
        roles = _TRUST_SCHEMA_ROLES.get(schema_id, frozenset())
    else:
        roles = frozenset({by_action[action]}) if type(action) is str and action in by_action else frozenset()
    if not roles:
        raise ClosedValidationError(f"verifier: no ratified signer role for {schema_id!r} (action {action!r})")
    return roles


def _trust_envelope_ts_us(envelope: Mapping[str, Any]) -> list[int]:
    """Every issuance/action instant of a signed envelope; the worker core only checks the first one it knows."""
    names = [k for k in envelope if type(k) is str and (k.endswith("_at_utc") or k in _TRUST_TS_FIELDS)]
    found = [(f"envelope.{n}", envelope[n]) for n in names if n not in _TRUST_TS_EXCLUDED and envelope[n] is not None]
    for parent, child in _TRUST_NESTED_TS.get(envelope["$schema"], ()):
        sub = envelope.get(parent)
        if isinstance(sub, Mapping) and sub.get(child) is not None:
            found.append((f"envelope.{parent}.{child}", sub[child]))
    stamps = sorted({parse_timestamp_utc_micros(raw, field_name=label, allow_whole_seconds=True) for label, raw in found})
    if not stamps and envelope["$schema"] not in _TRUST_TIMELESS_SCHEMAS:
        raise ClosedValidationError(f"verifier: signed envelope {envelope['$schema']} carries no recognized timestamp")
    return stamps


def _registry_epoch(reg_doc: Mapping[str, Any], *, label: str) -> int:
    epoch = reg_doc.get("epoch")
    if type(epoch) is not int or epoch < 1:
        raise ClosedValidationError(f"verifier: {label} key registry epoch must be an integer >= 1")
    return epoch


def _lineage_entries(reg_doc: Mapping[str, Any], *, label: str) -> dict[str, Mapping[str, Any]]:
    """Index registry entries by key_id, rejecting malformed and duplicate ones."""
    entries = reg_doc.get("entries")
    if not isinstance(entries, list):
        raise ClosedValidationError("verifier: key_authorization_registry missing entries list")
    by_id: dict[str, Mapping[str, Any]] = {}
    for entry in entries:
        try:
            kid = validate_ed25519_key_id(entry.get("key_id") if isinstance(entry, Mapping) else None, field_name="entry.key_id")
        except ClosedValidationError as exc:
            raise ClosedValidationError(f"verifier: {label} key registry has duplicate or malformed key_id") from exc
        if kid in by_id:
            raise ClosedValidationError(f"verifier: {label} key registry has duplicate or malformed key_id")
        by_id[kid] = entry
    return by_id


def _check_lineage_entry(entry: Mapping[str, Any], newer: Mapping[str, Any]) -> None:
    """Only `allowed_actions` may differ, and only by growing; every other member must match on both sides."""
    fields = set(entry) - {"allowed_actions"}
    if fields != set(newer) - {"allowed_actions"}:
        raise ClosedValidationError("verifier: historical key registry entry fields differ from pinned tip")
    if altered := sorted(f for f in fields if entry[f] != newer[f]):
        raise ClosedValidationError(f"verifier: historical key registry alters entry field {altered[0]!r}")
    actions, tip_actions = entry.get("allowed_actions"), newer.get("allowed_actions")
    if not isinstance(actions, list) or not isinstance(tip_actions, list) or any(a not in tip_actions for a in actions):
        raise ClosedValidationError("verifier: historical key registry action withdrawn in pinned tip")


def _check_registry_lineage(hist_doc: Mapping[str, Any], tip_doc: Mapping[str, Any]) -> None:
    """Allow an older anchor-signed snapshot only when the pinned tip extends every observed key without forks."""
    if _registry_epoch(hist_doc, label="historical") >= _registry_epoch(tip_doc, label="pinned"):
        raise ClosedValidationError("verifier: historical key registry epoch is not strictly before pinned tip")
    if hist_doc.get("trust_anchor_id") != tip_doc.get("trust_anchor_id"):
        raise ClosedValidationError("verifier: historical key registry changes trust_anchor_id")
    h_issued = parse_timestamp_utc_micros(hist_doc.get("issued_at_utc"), field_name="hist.issued_at_utc", allow_whole_seconds=True)
    t_issued = parse_timestamp_utc_micros(tip_doc.get("issued_at_utc"), field_name="tip.issued_at_utc", allow_whole_seconds=True)
    if h_issued > t_issued:
        raise ClosedValidationError("verifier: historical key registry issued_at_utc is after pinned tip")
    tip_by_id = _lineage_entries(tip_doc, label="pinned")
    for kid, entry in _lineage_entries(hist_doc, label="historical").items():
        if (newer := tip_by_id.get(kid)) is None:
            raise ClosedValidationError("verifier: historical key registry drops a key absent from pinned tip")
        _check_lineage_entry(entry, newer)


def _registry_issued_us(reg_doc: Mapping[str, Any]) -> int:
    return parse_timestamp_utc_micros(reg_doc.get("issued_at_utc"), field_name="registry.issued_at_utc", allow_whole_seconds=True)


class _RegistryRoleVerifier(OpenSslP1SignatureVerifier):
    """Resolves each schema signer from a pinned registry (or continuous anchor-signed predecessor)."""

    def __init__(self, anchor_b64: str, pinned_digest: str) -> None:
        super().__init__(registry_anchor_b64=anchor_b64, pinned_registry_digest=pinned_digest)
        self._pinned_digest = validate_sha256_prefixed(pinned_digest, field_name="key_registry_snapshot_digest")
        self._hist_cache: dict[tuple[ArtifactLocator, bytes], Mapping[str, Any]] = {}
        self._signers: set[tuple[str, str, str]] = set()

    def load_registry(self, store: CellObjectStorePort, reg_loc: ArtifactLocator) -> Mapping[str, Any]:
        if reg_loc.artifact_type != _KEY_REGISTRY_SCHEMA:
            raise ClosedValidationError("key_authorization_registry: invalid $schema")
        if reg_loc.content_digest == self._pinned_digest:
            pinned_doc = super().load_registry(store, reg_loc)
            _registry_epoch(pinned_doc, label="pinned")
            _lineage_entries(pinned_doc, label="pinned")
            return pinned_doc
        tip_loc = ArtifactLocator.from_digest(_KEY_REGISTRY_SCHEMA, self._pinned_digest)
        if not store.has_object(tip_loc.object_ref):
            raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
        tip_doc = super().load_registry(store, tip_loc)
        rk = (reg_loc, store.get_bytes(reg_loc.object_ref))
        if (hist_doc := self._hist_cache.get(rk)) is None:
            anchor = (self._anchor[0], reg_loc.content_digest) if self._anchor is not None else None
            hist_doc = _load_verified_registry(store, reg_loc, anchor=anchor, timeout=self._timeout)
            _check_registry_lineage(hist_doc, tip_doc)
            self._hist_cache[rk] = hist_doc
        return hist_doc

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        super().verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
        schema_id, integ = envelope["$schema"], P1Integrity.from_dict(envelope["integrity"], require_signed=True)
        reg_doc = self.load_registry(store, integ.key_registry_snapshot_locator)
        entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
        # A timeless schema has no instant of its own: the signer must have been valid when its registry was issued.
        for ts_us in _trust_envelope_ts_us(envelope) or [_registry_issued_us(reg_doc)]:
            _check_registry_issued_before_envelope(reg_doc, ts_us)
            _validate_registry_entry(entry, key_id=integ.key_id, schema_id=schema_id, env_ts_us=ts_us, envelope=envelope)
        role = entry.get("role")
        if type(role) is not str or not role.strip():
            raise ClosedValidationError(f"registry signer for {schema_id!r} has no role")
        if role not in (required := _trust_required_roles(envelope)):
            raise ClosedValidationError(f"registry signer role {role!r} cannot sign {schema_id!r}: requires {sorted(required)}")
        self._signers.add((schema_id, role, integ.key_id))

    def signer_report(self) -> list[dict[str, str]]:
        return [{"schema": s, "role": r, "key_id": k} for s, r, k in sorted(self._signers)]


def _resolve_worker_trust(ctx: Mapping[str, Any]) -> dict[str, Any]:
    """Split the CLI-attached registry pin from the params and select the effective verifier for this run."""
    params = dict(ctx["params"])
    digest = params.pop(_TRUST_PIN_PARAM, None)
    owned = sorted(k for k in params if k.startswith("_cli_"))
    if owned:
        raise ClosedValidationError(f"params: CLI-owned names forbidden: {owned}")
    if digest is None:
        return {**ctx, "params": params, "registry_digest": None}
    if not ctx["require_signed"]:
        raise ClosedValidationError("key_registry_snapshot_digest: contradicts unsigned mode")
    if "allow_unpinned" in params:
        raise ClosedValidationError("params: allow_unpinned is forbidden with a pinned registry snapshot")
    verifier = _RegistryRoleVerifier(ctx["req"].get("pubkey_raw_base64"), digest)
    return {**ctx, "params": params, "verifier": verifier, "registry_digest": digest}


def _trust_report(ctx: Mapping[str, Any]) -> dict[str, Any]:
    """Result fields naming the trust root: `pinned_key_id` is the anchor when `registry_pinned`, else the sole signer."""
    pubkey = ctx["req"].get("pubkey_raw_base64")
    pinned, digest = bool(ctx["require_signed"] and pubkey is not None), ctx["registry_digest"]
    key_id = None
    if pinned:
        raw32 = decode_strict_base64(pubkey, field_name="pubkey_raw_base64", expected_len=32)
        key_id = "key:ed25519:" + hashlib.sha256(raw32).hexdigest()
    return {
        "require_signed": ctx["require_signed"], "pubkey_pinned": pinned, "pinned_key_id": key_id,
        "registry_pinned": digest is not None, "pinned_registry_digest": digest,
        "registry_signers": ctx["verifier"].signer_report() if digest is not None else None,
    }


'''

__all__ = [
    "PINNED_REGISTRY_PARAM", "WORKER_REGISTRY_TRUST_SOURCE", "add_registry_trust_args", "attach_registry_pin",
    "resolve_registry_trust",
]
