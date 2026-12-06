"""Embedded Subprojeto 17 legacy-retirement & migration-completion worker handlers for `--wheel`.

Binds all 8 strict S17 verifiers inside the isolated wheel subprocess using the shared registry-pinned
trust infrastructure from `WORKER_POST_CUTOVER_LIB_SOURCE`, with zero unsigned or unpinned opt-outs.
"""
from __future__ import annotations

from typing import Final

from tools.governance.pr45_worker_post_cutover_ops import WORKER_POST_CUTOVER_LIB_SOURCE

_RETIREMENT_OPS_SUFFIX: Final[str] = r'''from smart_ads.application.legacy_surface_verification import (
    LegacySurfaceEnumeratorPort,
    S17StrictProfile,
    verify_legacy_deployment_readback,
    verify_legacy_deployment_state_snapshot,
    verify_legacy_read_endpoint_inventory,
    verify_legacy_surface_enumeration_contract,
)
from smart_ads.application.migration_completion_verification import verify_migration_completion_record
from smart_ads.application.retirement_verification import (
    verify_retirement_effect,
    verify_retirement_hour_bucket,
    verify_retirement_verification_record,
)
from smart_ads.contracts.legacy_deployment import EffectiveOperation

_POST_CUTOVER_TS_FIELDS.extend(("effective_retirement_at_utc", "heartbeat_at_utc"))
_POST_CUTOVER_SCHEMA_TS_FIELDS.update({
    f"{_SA}legacy_surface_enumeration_contract/v1": ("issued_at_utc",),
    f"{_SA}legacy_deployment_state_snapshot/v1": ("captured_at_utc",),
    f"{_SA}legacy_deployment_readback/v1": ("captured_at_utc",),
    f"{_SA}legacy_read_endpoint_inventory/v1": ("finalized_at_utc",),
    f"{_SA}retirement_execution_result/v1": ("effective_retirement_at_utc", "completed_at_utc"),
    f"{_SA}retirement_hour_bucket/v1": ("evaluated_at_utc",),
    f"{_SA}retirement_verification_record/v1": ("completed_at_utc",),
    f"{_SA}migration_completion_record/v1": ("completed_at_utc",),
})
_POST_CUTOVER_LIST_NESTED_TS[f"{_SA}retirement_hour_bucket/v1"] = (("monitor_heartbeats", "heartbeat_at_utc"),)
_POST_CUTOVER_SIGN_ROLES.update({
    f"{_SA}legacy_surface_enumeration_contract/v1": "legacy_surface_policy_owner",
    f"{_SA}legacy_deployment_state_snapshot/v1": "legacy_deployment_control_plane",
    f"{_SA}legacy_deployment_readback/v1": "legacy_deployment_surface_verifier",
    f"{_SA}legacy_read_endpoint_inventory/v1": "legacy_surface_verifier",
    f"{_SA}retirement_execution_result/v1": "retirement_executor",
    f"{_SA}retirement_hour_bucket/v1": "monitoring_verifier",
    f"{_SA}retirement_verification_record/v1": "retirement_verifier",
    f"{_SA}migration_completion_record/v1": "completion_authority",
})
_POST_CUTOVER_EFFECT_ROLES.update({
    (f"{_SA}authorization_receipt/v1", "legacy_read_retirement"): "retirement_authorizer",
    (f"{_SA}execution_receipt/v1", "legacy_read_retirement"): "retirement_executor",
    (f"{_SA}authorization_reservation_record/v1", "legacy_read_retirement"): "reservation_service",
    (f"{_SA}authorization_consumption_record/v1", "legacy_read_retirement"): "consumption_ledger",
    (f"{_SA}effect_proof/v1", "legacy_read_retirement"): "readiness_builder",
})
_RETIREMENT_PIN_GRANTS: dict[str, tuple[tuple[str, str], ...]] = {
    **_COMP_PIN_GRANTS,
    "monitoring_verifier": (*_COMP_PIN_GRANTS["monitoring_verifier"], (f"{_SA}retirement_hour_bucket/v1", "sign")),
    "reservation_service": (
        *_COMP_PIN_GRANTS["reservation_service"],
        (f"{_SA}authorization_reservation_record/v1", "legacy_read_retirement"),
    ),
    "consumption_ledger": (
        *_COMP_PIN_GRANTS["consumption_ledger"],
        (f"{_SA}authorization_consumption_record/v1", "legacy_read_retirement"),
    ),
    "readiness_builder": (
        *_COMP_PIN_GRANTS["readiness_builder"],
        (f"{_SA}effect_proof/v1", "legacy_read_retirement"),
    ),
    "legacy_surface_policy_owner": ((f"{_SA}legacy_surface_enumeration_contract/v1", "sign"),),
    "legacy_deployment_control_plane": ((f"{_SA}legacy_deployment_state_snapshot/v1", "sign"),),
    "legacy_deployment_surface_verifier": ((f"{_SA}legacy_deployment_readback/v1", "sign"),),
    "legacy_surface_verifier": ((f"{_SA}legacy_read_endpoint_inventory/v1", "sign"),),
    "retirement_authorizer": ((f"{_SA}authorization_receipt/v1", "legacy_read_retirement"),),
    "retirement_executor": (
        (f"{_SA}execution_receipt/v1", "legacy_read_retirement"),
        (f"{_SA}retirement_execution_result/v1", "sign"),
    ),
    "retirement_verifier": ((f"{_SA}retirement_verification_record/v1", "sign"),),
    "completion_authority": ((f"{_SA}migration_completion_record/v1", "sign"),),
}
_CURRENT_AUTH_ROLES.update({
    "legacy_surface_enumeration_contract": frozenset({"legacy_surface_policy_owner"}),
    "legacy_deployment_state_snapshot": frozenset({"legacy_deployment_control_plane", "clock"}),
    "legacy_deployment_readback": frozenset({"legacy_deployment_surface_verifier", "clock"}),
    "legacy_read_endpoint_inventory": frozenset({"legacy_surface_verifier", "clock"}),
    "retirement_effect": frozenset({
        "retirement_authorizer", "reservation_service", "retirement_executor",
        "consumption_ledger", "readiness_builder", "clock",
    }),
    "retirement_hour_bucket": frozenset({"monitoring_verifier", "clock"}),
    "retirement_verification_record": frozenset({"retirement_verifier", "clock"}),
    "migration_completion_record": frozenset({"completion_authority", "clock"}),
})
_CUR_PIN_GRANTS.update({
    ("retirement_effect", "reservation_service"): ((f"{_SA}authorization_reservation_record/v1", "legacy_read_retirement"),),
    ("retirement_effect", "consumption_ledger"): ((f"{_SA}authorization_consumption_record/v1", "legacy_read_retirement"),),
    ("retirement_effect", "readiness_builder"): ((f"{_SA}effect_proof/v1", "legacy_read_retirement"),),
    ("retirement_hour_bucket", "monitoring_verifier"): ((f"{_SA}retirement_hour_bucket/v1", "sign"),),
})
_S17_PINNED_SCHEMAS = {
    "legacy_surface_enumeration_contract": f"{_SA}legacy_surface_enumeration_contract/v1",
    "legacy_deployment_state_snapshot": f"{_SA}legacy_deployment_state_snapshot/v1",
    "legacy_deployment_readback": f"{_SA}legacy_deployment_readback/v1",
    "legacy_read_endpoint_inventory": f"{_SA}legacy_read_endpoint_inventory/v1",
    "retirement_hour_bucket": f"{_SA}retirement_hour_bucket/v1",
    "retirement_verification_record": f"{_SA}retirement_verification_record/v1",
    "migration_completion_record": f"{_SA}migration_completion_record/v1",
}
_RETIREMENT_FORBIDDEN_NAMES = frozenset({
    "store", "signature_verifier", "routing_analyzer", "surface_enumerator",
    "parquet_codec", "require_signed", "allow_unpinned",
})
_RETIREMENT_CLI_ALLOWED = frozenset({
    _POST_CUTOVER_CLI_DIGEST, _POST_CUTOVER_CLI_HEAD, _POST_CUTOVER_CLI_PRE_HEADS,
})
_RETIREMENT_PROFILE_KEYS = frozenset({
    "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids",
    "cert_7b_role_key_ids", "cert_7b_algorithm_digests", "incident_role_key_ids", "retention_role_key_ids",
    "retirement_role_key_ids", "expected_clock_key_id", "expected_gate4_verifier_identity",
    "expected_validator_identity", "stabilization_retention_root_set_head_locator",
})
_RETIREMENT_SPECS = {
    "verify_legacy_surface_enumeration_contract": (
        verify_legacy_surface_enumeration_contract,
        "legacy_surface_enumeration_contract",
        ("contract_locator", "reference_time_utc"),
    ),
    "verify_legacy_deployment_state_snapshot": (
        verify_legacy_deployment_state_snapshot,
        "legacy_deployment_state_snapshot",
        ("snapshot_locator", "stabilization_completion_locator"),
    ),
    "verify_legacy_deployment_readback": (
        verify_legacy_deployment_readback,
        "legacy_deployment_readback",
        ("readback_locator", "stabilization_completion_locator"),
    ),
    "verify_legacy_read_endpoint_inventory": (
        verify_legacy_read_endpoint_inventory,
        "legacy_read_endpoint_inventory",
        ("inventory_locator", "stabilization_completion_locator"),
    ),
    "verify_retirement_effect": (verify_retirement_effect, "retirement_effect", ("effect_proof_locator",)),
    "verify_retirement_hour_bucket": (
        verify_retirement_hour_bucket,
        "retirement_hour_bucket",
        ("bucket_locator", "retirement_effect_proof_locator"),
    ),
    "verify_retirement_verification_record": (
        verify_retirement_verification_record,
        "retirement_verification_record",
        ("record_locator",),
    ),
    "verify_migration_completion_record": (
        verify_migration_completion_record,
        "migration_completion_record",
        ("record_locator",),
    ),
}
_base_requires_pinned_epoch = _requires_pinned_epoch


def _requires_pinned_epoch(
    schema_id: str, envelope: Mapping[str, Any], verified_name: str | None, tip_ret_head_digest: str | None = None
) -> bool:
    if verified_name in _S17_PINNED_SCHEMAS:
        return schema_id == _S17_PINNED_SCHEMAS[verified_name]
    if verified_name == "retirement_effect":
        return schema_id == f"{_SA}retirement_execution_result/v1" or envelope.get("action") == "legacy_read_retirement"
    return _base_requires_pinned_epoch(schema_id, envelope, verified_name, tip_ret_head_digest)


class _JsonReplaySurfaceEnumerator(LegacySurfaceEnumeratorPort):
    """Fail-closed surface enumerator backed by JSON `surface_enumerator_replays`."""

    def __init__(self, raw_replays: object) -> None:
        self._replays: dict[str, tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]] = {}
        if raw_replays is None:
            return
        if not isinstance(raw_replays, Mapping):
            raise ClosedValidationError("surface_enumerator_replays: expected JSON object")
        for key, entry in raw_replays.items():
            self._replays[self._validate_key(key)] = self._parse_entry(key, entry)

    @staticmethod
    def _validate_key(key: object) -> str:
        if type(key) is not str or key.count("|") != 1:
            raise ClosedValidationError(f"surface_enumerator_replays: invalid replay key {key!r}")
        snap_d, cont_d = key.split("|", 1)
        validate_sha256_prefixed(snap_d, field_name="surface_enumerator_replays.snapshot_digest")
        validate_sha256_prefixed(cont_d, field_name="surface_enumerator_replays.contract_digest")
        return key

    @staticmethod
    def _parse_entry(key: str, entry: object) -> tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]:
        if not isinstance(entry, Mapping) or set(entry) != {"deployment_source_locators", "effective_operations"}:
            raise ClosedValidationError(
                f"surface_enumerator_replays[{key!r}]: expected deployment_source_locators and effective_operations"
            )
        raw_locs, raw_ops = entry["deployment_source_locators"], entry["effective_operations"]
        if type(raw_locs) is not list or type(raw_ops) is not list:
            raise ClosedValidationError(f"surface_enumerator_replays[{key!r}]: expected JSON arrays")
        locs = tuple(_parse_locator(item, expected_type=None) for item in raw_locs)
        ops = tuple(
            EffectiveOperation.from_dict(item, label=f"surface_enumerator_replays[{key!r}].effective_operations[{i}]")
            for i, item in enumerate(raw_ops)
        )
        return locs, ops

    def enumerate_legacy_surface(
        self,
        *,
        snapshot_locator: ArtifactLocator,
        enumeration_contract_locator: ArtifactLocator,
        deployment_source_locators: tuple[ArtifactLocator, ...],
    ) -> tuple[tuple[ArtifactLocator, ...], tuple[EffectiveOperation, ...]]:
        if type(snapshot_locator) is not ArtifactLocator or type(enumeration_contract_locator) is not ArtifactLocator:
            raise ClosedValidationError("surface_enumerator: expected ArtifactLocator inputs")
        key = f"{snapshot_locator.content_digest}|{enumeration_contract_locator.content_digest}"
        if key not in self._replays:
            raise ClosedValidationError(f"surface_enumerator_replays: missing replay for {key!r}")
        return self._replays[key]


def _reject_retirement_forbidden_keys(mapping: Mapping[str, Any], *, label: str, allow_cli: bool) -> None:
    if clash := sorted(k for k in mapping if k in _RETIREMENT_FORBIDDEN_NAMES):
        raise ClosedValidationError(f"{label}: worker-injected/strict names forbidden: {clash}")
    allowed = _RETIREMENT_CLI_ALLOWED if allow_cli else frozenset()
    if bad_cli := sorted(k for k in mapping if type(k) is str and k.startswith("_cli_") and k not in allowed):
        raise ClosedValidationError(f"{label}: CLI-owned names forbidden (use CLI flags): {bad_cli}")


def _retirement_split_params(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str, str | None, tuple[str, ...]]:
    _reject_retirement_forbidden_keys(raw, label="params", allow_cli=True)
    params = dict(raw)
    digest = params.pop(_POST_CUTOVER_CLI_DIGEST, None)
    head_digest = params.pop(_POST_CUTOVER_CLI_HEAD, None)
    raw_pre = params.pop(_POST_CUTOVER_CLI_PRE_HEADS, None)
    if raw_pre is not None and not isinstance(raw_pre, list):
        raise ClosedValidationError(f"{_POST_CUTOVER_CLI_PRE_HEADS}: expected list")
    pre_heads = tuple(raw_pre or ())
    if digest is None:
        raise ClosedValidationError("key_registry_snapshot_digest: required")
    if pre_heads and head_digest is None:
        raise ClosedValidationError("pre_head_registry_digests: requires current_key_state_head_digest")
    for val, lbl in (
        (digest, _POST_CUTOVER_CLI_DIGEST),
        (head_digest, _POST_CUTOVER_CLI_HEAD),
        *((p, _POST_CUTOVER_CLI_PRE_HEADS) for p in pre_heads),
    ):
        if val is not None:
            validate_sha256_prefixed(val, field_name=lbl)
    return params, digest, head_digest, pre_heads


def _retirement_extract_pins(raw_profile: Mapping[str, Any]) -> dict[str, str]:
    pins: dict[str, str] = {}
    groups = (
        "role_key_ids", "incident_role_key_ids", "retention_role_key_ids",
        "cert_7b_role_key_ids", "retirement_role_key_ids",
    )
    for mk in groups:
        if isinstance((m := raw_profile.get(mk)), Mapping):
            pins.update({rk: kv for rk, kv in m.items() if type(rk) is str and type(kv) is str})
    if type(clk := raw_profile.get("expected_clock_key_id")) is str and "clock" not in pins:
        pins["clock"] = clk
    return pins


def _build_s17_profile(
    raw_profile: object,
    *,
    ro_store: _EnumerableReadOnlyStore,
    verifier: _RegistryPinnedVerifier,
    replays: object,
) -> S17StrictProfile:
    if not isinstance(raw_profile, Mapping):
        raise ClosedValidationError("profile: expected JSON object")
    _reject_retirement_forbidden_keys(raw_profile, label="profile", allow_cli=False)
    if set(raw_profile) != _RETIREMENT_PROFILE_KEYS:
        raise ClosedValidationError(f"profile: expected exact keys {sorted(_RETIREMENT_PROFILE_KEYS)!r}")
    g4_id = _coerce_id_pin(raw_profile["expected_gate4_verifier_identity"], name="expected_gate4_verifier_identity")
    val_id = _coerce_id_pin(raw_profile["expected_validator_identity"], name="expected_validator_identity")
    ret_head = _parse_locator(raw_profile["stabilization_retention_root_set_head_locator"])
    return S17StrictProfile(
        store=ro_store,
        signature_verifier=verifier,
        role_key_ids=raw_profile["role_key_ids"],
        rollback_role_key_ids=raw_profile["rollback_role_key_ids"],
        shadow_operator_key_ids=raw_profile["shadow_operator_key_ids"],
        shadow_effect_key_ids=raw_profile["shadow_effect_key_ids"],
        cert_7b_role_key_ids=raw_profile["cert_7b_role_key_ids"],
        cert_7b_algorithm_digests=raw_profile["cert_7b_algorithm_digests"],
        incident_role_key_ids=raw_profile["incident_role_key_ids"],
        retention_role_key_ids=raw_profile["retention_role_key_ids"],
        retirement_role_key_ids=raw_profile["retirement_role_key_ids"],
        expected_clock_key_id=raw_profile["expected_clock_key_id"],
        expected_gate4_verifier_identity=g4_id,
        expected_validator_identity=val_id,
        routing_analyzer=Cpython312AstConsumerRoutingAnalyzer(),
        surface_enumerator=_JsonReplaySurfaceEnumerator(replays),
        stabilization_retention_root_set_head_locator=ret_head,
    )


def _require_reference_time(raw: object) -> str:
    if type(raw) is not str or not raw:
        raise ClosedValidationError("reference_time_utc: expected non-empty UTC timestamp string")
    return raw


def _retirement_bind_kwargs(
    action: str, params: Mapping[str, Any], profile: S17StrictProfile
) -> tuple[Callable[..., Any], str, dict[str, Any]]:
    fn, verified_name, req_keys = _RETIREMENT_SPECS[action]
    allowed = {"profile", "surface_enumerator_replays", *req_keys}
    if unknown := sorted(k for k in params if k not in allowed):
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    if missing := sorted(k for k in req_keys if k not in params):
        raise ClosedValidationError(f"params: missing required argument {missing[0]!r}")
    kwargs: dict[str, Any] = {"profile": profile}
    for k in req_keys:
        kwargs[k] = _require_reference_time(params[k]) if k == "reference_time_utc" else _parse_locator(params[k])
    return fn, verified_name, kwargs


def _retirement_run_verifier(action: str, ctx: Mapping[str, Any]) -> dict[str, Any]:
    if ctx.get("require_signed") is not True:
        raise ClosedValidationError("retirement worker: require_signed=True required")
    params, digest, head_digest, pre_heads = _retirement_split_params(ctx["params"])
    _, verified_name, _ = _RETIREMENT_SPECS[action]
    raw_profile = params.get("profile")
    if not isinstance(raw_profile, Mapping):
        raise ClosedValidationError("profile: expected JSON object")
    pins = _retirement_extract_pins(raw_profile)
    verifier = _RegistryPinnedVerifier(
        ctx["verifier"],
        digest,
        expected_pins=pins,
        required_grants=_RETIREMENT_PIN_GRANTS,
        head_digest=head_digest,
        verified_name=verified_name,
        pre_head_digests=pre_heads,
    )
    ro_store = _EnumerableReadOnlyStore(ctx["store"], verifier=verifier, require_signed=True)
    profile = _build_s17_profile(
        raw_profile, ro_store=ro_store, verifier=verifier, replays=params.get("surface_enumerator_replays")
    )
    fn, _, kwargs = _retirement_bind_kwargs(action, params, profile)
    res = fn(**kwargs)
    return {
        "status": "PASS",
        "verified": verified_name,
        "require_signed": True,
        "registry_pinned": True,
        "pinned_registry_digest": digest,
        "result": _post_cutover_jsonable(res),
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


RETIREMENT_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {action: (lambda c, _a=action: _retirement_run_verifier(_a, c)) for action in _RETIREMENT_SPECS}
)
if __name__ == "__main__":
    raise SystemExit(_run_post_cutover_worker_main(RETIREMENT_ACTION_HANDLERS))
'''

WORKER_RETIREMENT_OPS_SOURCE: Final[str] = WORKER_POST_CUTOVER_LIB_SOURCE + _RETIREMENT_OPS_SUFFIX

__all__ = ["WORKER_RETIREMENT_OPS_SOURCE"]
