"""Embedded Subprojeto 15 Gate-4 / cutover governance worker handlers for `--wheel`.

The worker binds the 4 S15 verifiers (manifest validation record, readiness attestation, Gate-4 verification record and
cutover execution result). Every non-JSON input (`ManifestReplayInputs`, the routing analyzer, the Parquet codec, the
signature verifier and the read-only store) is constructed inside the isolated wheel subprocess, never by the caller.
"""
from __future__ import annotations

from typing import Final

WORKER_GATE4_OPS_SOURCE: Final[str] = r'''import base64
import dataclasses
import inspect

from smart_ads.adapters.consumer.routing_analyzer import Cpython312AstConsumerRoutingAnalyzer
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.application.gate4_cutover_verification import (
    ExpectedGate4VerifierIdentity,
    verify_cutover_execution_result,
    verify_gate4_verification_record,
)
from smart_ads.application.readiness_attestation_verification import verify_readiness_attestation
from smart_ads.application.readiness_manifest_verification import (
    ExpectedValidatorIdentity,
    ManifestReplayInputs,
    verify_manifest_validation_record,
)
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState

_GATE4_INJECTED_NAMES = frozenset(
    {"store", "signature_verifier", "step2_signature_verifier", "require_signed", "parquet_codec"}
)
_GATE4_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_GATE4_CLI_DIGEST = "_cli_pinned_registry_digest"
_GATE4_CLI_UNPINNED = "_cli_allow_unpinned"
_GATE4_HEAD_SCHEMA = "smart_ads/decomposition_manifest_head/v1"
# Every S15 record timestamp; `_ENVELOPE_TS_FIELDS` of the worker core only checks the first one it finds.
_GATE4_TS_FIELDS = (
    "verified_at_utc", "generated_at_utc", "validated_at_utc", "finalized_at_utc", "attested_at_utc",
    "issued_at_utc", "effective_cutover_at_utc", "decided_at_utc", "evaluated_at_utc", "published_at_utc",
    "accepted_at_utc", "completed_at_utc", "reserved_at_utc", "executed_at_utc", "consumed_at_utc",
)
_GATE4_VALIDATOR_FIELDS = ("binary_digest", "build_digest", "source_digest", "profile_inventory_digest")
_GATE4_VERIFIER_FIELDS = ("verifier_build_digest", "verifier_profile_digest")
_GATE4_REPLAY_LOCATORS = (
    ("expected_active_decomposition_head_locator", _GATE4_HEAD_SCHEMA),
    ("wheel_boundary_report_locator", None),
)
_GATE4_REPLAY_BYTES = (
    ("seam_raw_bytes", True), ("conductor_raw_bytes", True),
    ("adapter_raw_bytes", False), ("feature_flag_raw_bytes", False),
)
# Callable / object-valued replay overrides that a JSON caller can never supply safely.
_GATE4_REPLAY_FORBIDDEN = ("seam_cases_by_surface", "canonical_handler", "legacy_projector")


class _RegistryPinnedVerifier(P1SignatureVerifierPort):
    """Multi-key trust anchor: pins the registry snapshot digest and bounds every S15 timestamp by the registry."""

    def __init__(self, inner: P1SignatureVerifierPort, pinned_digest: str | None) -> None:
        if inner is None:
            raise ClosedValidationError("registry-pinned verifier: inner verifier required")
        if pinned_digest is not None:
            validate_sha256_prefixed(pinned_digest, field_name="key_registry_snapshot_digest")
        self._inner = inner
        self._pinned = pinned_digest

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        if not isinstance(envelope, Mapping) or type(envelope.get("$schema")) is not str:
            raise ClosedValidationError("verifier: expected envelope Mapping with $schema")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        reg_loc = integ.key_registry_snapshot_locator
        if self._pinned is not None and reg_loc.content_digest != self._pinned:
            raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
        reg_doc = _load_verified_registry(store, reg_loc)
        for ts_us in _gate4_envelope_ts_us(envelope):
            _check_registry_issued_before_envelope(reg_doc, ts_us)
            entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
            _validate_registry_entry(entry, key_id=integ.key_id, schema_id=envelope["$schema"], env_ts_us=ts_us)
        self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)


def _gate4_envelope_ts_us(envelope: Mapping[str, Any]) -> list[int]:
    stamps = []
    for field in _GATE4_TS_FIELDS:
        raw = envelope.get(field)
        if raw is not None:
            stamps.append(
                parse_timestamp_utc_micros(raw, field_name=f"envelope.{field}", allow_whole_seconds=True)
            )
    return stamps


def _decode_bytes_input(
    mapping: Mapping[str, Any], base_key: str, *, required: bool, label: str
) -> bytes | None:
    b64_val = mapping.get(f"{base_key}_b64")
    utf8_val = mapping.get(f"{base_key}_utf8")
    if b64_val is not None and utf8_val is not None:
        raise ClosedValidationError(f"{label}: provide only one of {base_key}_b64 or {base_key}_utf8")
    if b64_val is not None:
        return _decode_b64_bytes(b64_val, label=f"{label}.{base_key}_b64")
    if utf8_val is not None:
        if type(utf8_val) is not str:
            raise ClosedValidationError(f"{label}.{base_key}_utf8: expected str")
        return utf8_val.encode("utf-8")
    if required:
        raise ClosedValidationError(f"{label}: missing {base_key}_b64 or {base_key}_utf8")
    return None


def _gate4_exact_mapping(raw: object, fields: tuple[str, ...], *, label: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ClosedValidationError(f"{label}: expected JSON object")
    missing = sorted(set(fields) - set(raw))
    unknown = sorted(str(k) for k in raw if k not in fields)
    if missing or unknown:
        raise ClosedValidationError(f"{label}: closed field set violated (missing={missing}, unknown={unknown})")
    return {name: raw[name] for name in fields}


def _gate4_validator_identity(raw: object) -> ExpectedValidatorIdentity | None:
    if raw is None:
        return None
    fields = _gate4_exact_mapping(raw, _GATE4_VALIDATOR_FIELDS, label="expected_validator_identity")
    return ExpectedValidatorIdentity(**fields)


def _gate4_verifier_identity(raw: object) -> ExpectedGate4VerifierIdentity | None:
    if raw is None:
        return None
    fields = _gate4_exact_mapping(raw, _GATE4_VERIFIER_FIELDS, label="expected_gate4_verifier_identity")
    return ExpectedGate4VerifierIdentity(**fields)


def _gate4_resolved_live_certification(raw: object) -> ResolvedLiveCertificationState | None:
    if raw is None:
        return None
    names = tuple(f.name for f in dataclasses.fields(ResolvedLiveCertificationState))
    fields = _gate4_exact_mapping(raw, names, label="resolved_live_certification")
    for name in ("head_locator", "transition_locator", "certificate_locator"):
        fields[name] = _parse_locator(fields[name])
    return ResolvedLiveCertificationState(**fields)


def _gate4_replay_allowed_keys() -> frozenset[str]:
    keys = {name for name, _ in _GATE4_REPLAY_LOCATORS} | {"routing_analyzer"}
    for base_key, _ in _GATE4_REPLAY_BYTES:
        keys |= {f"{base_key}_b64", f"{base_key}_utf8"}
    return frozenset(keys)


def _gate4_replay(raw: object) -> ManifestReplayInputs:
    """Closed JSON -> `ManifestReplayInputs`; the AST routing analyzer is always the worker's own instance."""
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("replay: expected JSON object")
    forbidden = sorted(k for k in raw if k in _GATE4_REPLAY_FORBIDDEN)
    if forbidden:
        raise ClosedValidationError(f"replay: non-JSON callable overrides forbidden: {forbidden}")
    unknown = sorted(str(k) for k in raw if k not in _gate4_replay_allowed_keys())
    if unknown:
        raise ClosedValidationError(f"replay: unknown fields {unknown}")
    if raw.get("routing_analyzer") is not None:
        raise ClosedValidationError("replay.routing_analyzer: caller override forbidden (worker-owned AST analyzer)")
    kwargs: dict[str, Any] = {}
    for name, expected_type in _GATE4_REPLAY_LOCATORS:
        if name not in raw:
            raise ClosedValidationError(f"replay: missing {name}")
        kwargs[name] = _parse_locator(raw[name], expected_type=expected_type)
    for base_key, required in _GATE4_REPLAY_BYTES:
        kwargs[base_key] = _decode_bytes_input(raw, base_key, required=required, label="replay")
    return ManifestReplayInputs(routing_analyzer=Cpython312AstConsumerRoutingAnalyzer(), **kwargs)


_GATE4_SPECIAL_PARSERS = {
    "replay": _gate4_replay,
    "expected_validator_identity": _gate4_validator_identity,
    "expected_gate4_verifier_identity": _gate4_verifier_identity,
    "resolved_live_certification": _gate4_resolved_live_certification,
}


def _gate4_coerce_value(value: object, *, require_signed: bool) -> object:
    if isinstance(value, Mapping):
        schema_id = value.get("$schema")
        if schema_id == _GATE4_LOCATOR_SCHEMA:
            return _parse_locator(value)
        if schema_id == ClockAttestation.SCHEMA:
            return ClockAttestation.from_dict(value, require_signed=require_signed)
        return {k: _gate4_coerce_value(v, require_signed=require_signed) for k, v in value.items()}
    if isinstance(value, list):
        return tuple(_gate4_coerce_value(v, require_signed=require_signed) for v in value)
    return value


def _gate4_split_params(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str | None, bool]:
    """Separate the CLI-attached trust settings from the caller params and reject every reserved name."""
    params = dict(raw)
    digest = params.pop(_GATE4_CLI_DIGEST, None)
    cli_unpinned = params.pop(_GATE4_CLI_UNPINNED, False)
    if type(cli_unpinned) is not bool:
        raise ClosedValidationError(f"{_GATE4_CLI_UNPINNED}: expected bool")
    if digest is not None:
        validate_sha256_prefixed(digest, field_name=_GATE4_CLI_DIGEST)
    clash = sorted(k for k in params if k in _GATE4_INJECTED_NAMES)
    if clash:
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")
    owned = sorted(k for k in params if k.startswith("_cli_") or k == "allow_unpinned")
    if owned:
        raise ClosedValidationError(f"params: CLI-owned names forbidden: {owned}")
    return params, digest, cli_unpinned


def _gate4_trust(ctx: Mapping[str, Any], digest: str | None, allow_unpinned: bool) -> dict[str, Any]:
    """Build the (possibly registry-pinned) verifier; signed mode needs the digest unless explicitly unpinned."""
    if not ctx["require_signed"]:
        if digest is not None:
            raise ClosedValidationError("key_registry_snapshot_digest: contradicts unsigned mode (digest would be ignored)")
        return {"verifier": ctx["verifier"], "pinned": False}
    if digest is None and not allow_unpinned:
        raise ClosedValidationError("key_registry_snapshot_digest: required when signed (or pass allow_unpinned)")
    return {"verifier": _RegistryPinnedVerifier(ctx["verifier"], digest), "pinned": digest is not None}


def _gate4_bind_parameter(
    name: str, param: inspect.Parameter, params: Mapping[str, Any], bound: Mapping[str, Any]
) -> tuple[bool, object]:
    if name in ("allow_unpinned", "require_signed", "parquet_codec"):
        return True, bound[name]
    if name == "store":
        return True, bound["ro_store"]
    if name in ("signature_verifier", "step2_signature_verifier"):
        return True, bound["verifier"]
    if name in _GATE4_SPECIAL_PARSERS and name in params:
        return True, _GATE4_SPECIAL_PARSERS[name](params[name])
    if name in params:
        return True, _gate4_coerce_value(params[name], require_signed=bound["require_signed"])
    if param.default is inspect.Parameter.empty:
        raise ClosedValidationError(f"params: missing required argument {name!r}")
    return False, None


def _gate4_bind_kwargs(fn: Callable[..., Any], params: Mapping[str, Any], bound: Mapping[str, Any]) -> dict[str, Any]:
    bindable = [
        (name, param)
        for name, param in inspect.signature(fn).parameters.items()
        if param.kind not in (param.VAR_POSITIONAL, param.VAR_KEYWORD)
    ]
    known = {name for name, _ in bindable if name not in _GATE4_INJECTED_NAMES and name != "allow_unpinned"}
    unknown = sorted(k for k in params if k not in known)
    if unknown:
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        is_bound, value = _gate4_bind_parameter(name, param, params, bound)
        if is_bound:
            kwargs[name] = value
    return kwargs


def _gate4_jsonable(obj: object) -> object:
    if obj is None or type(obj) in (bool, int, str):
        return obj
    if type(obj) is bytes:
        return base64.b64encode(obj).decode("ascii")
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return _gate4_jsonable(to_dict())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _gate4_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Mapping):
        return {str(k): _gate4_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_gate4_jsonable(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(_gate4_jsonable(v) for v in obj)
    raise ClosedValidationError(f"verifier result not JSON-serializable: {type(obj).__name__}")


def _gate4_run_verifier(fn: Callable[..., Any], name: str, ctx: Mapping[str, Any]) -> dict[str, Any]:
    params, digest, allow_unpinned = _gate4_split_params(ctx["params"])
    trust = _gate4_trust(ctx, digest, allow_unpinned)
    require_signed = ctx["require_signed"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=trust["verifier"], require_signed=require_signed)
    bound = {
        "ro_store": ro_store, "verifier": trust["verifier"], "require_signed": require_signed,
        "allow_unpinned": allow_unpinned, "parquet_codec": StdlibParquetLandingCodec(),
    }
    result = fn(**_gate4_bind_kwargs(fn, params, bound))
    return {
        "status": "PASS",
        "verified": name,
        "require_signed": require_signed,
        "registry_pinned": trust["pinned"],
        "pinned_registry_digest": digest if trust["pinned"] else None,
        "allow_unpinned": allow_unpinned,
        "result": _gate4_jsonable(result),
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


def _op_verify_manifest_validation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_manifest_validation_record, "manifest_validation_record", ctx)


def _op_verify_readiness_attestation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_readiness_attestation, "readiness_attestation", ctx)


def _op_verify_gate4_verification(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_gate4_verification_record, "gate4_verification_record", ctx)


def _op_verify_cutover_execution(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_cutover_execution_result, "cutover_execution_result", ctx)


GATE4_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "verify_manifest_validation": _op_verify_manifest_validation,
        "verify_readiness_attestation": _op_verify_readiness_attestation,
        "verify_gate4_verification": _op_verify_gate4_verification,
        "verify_cutover_execution": _op_verify_cutover_execution,
    }
)

if __name__ == "__main__":
    raise SystemExit(_run_worker_main(GATE4_ACTION_HANDLERS))
'''
