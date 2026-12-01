"""Embedded Subprojeto 14 rollback-drill (toggle result / query log / test receipt) worker handlers for `--wheel`."""
from __future__ import annotations

from typing import Final

WORKER_ROLLBACK_OPS_SOURCE: Final[str] = r'''import dataclasses
import inspect

from smart_ads.application.rollback_verification import (
    verify_rollback_query_log,
    verify_rollback_test_receipt,
    verify_rollback_toggle_result,
)
from smart_ads.ports.cell_runtime import ClockAttestation

_ROLLBACK_INJECTED_NAMES = frozenset(
    {"store", "signature_verifier", "step2_signature_verifier", "require_signed"}
)
_ROLLBACK_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_ROLLBACK_CLI_DIGEST = "_cli_pinned_registry_digest"
_ROLLBACK_CLI_UNPINNED = "_cli_allow_unpinned"
# Timestamp fields of the S14 records that `_ENVELOPE_TS_FIELDS` of the worker core does not know.
_ROLLBACK_TS_FIELDS = (
    "recorded_at_utc", "toggled_at_utc", "acked_at_utc", "drained_at_utc", "readback_at_utc", "log_captured_at_utc",
)


class _RegistryPinnedVerifier(P1SignatureVerifierPort):
    """Multi-key trust anchor: pins the registry snapshot digest and bounds S14 record timestamps by the registry."""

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
        for ts_us in _rollback_envelope_ts_us(envelope):
            _check_registry_issued_before_envelope(reg_doc, ts_us)
            entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
            _validate_registry_entry(entry, key_id=integ.key_id, schema_id=envelope["$schema"], env_ts_us=ts_us)
        self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)


def _rollback_envelope_ts_us(envelope: Mapping[str, Any]) -> list[int]:
    stamps = []
    for field in _ROLLBACK_TS_FIELDS:
        raw = envelope.get(field)
        if raw is not None:
            stamps.append(
                parse_timestamp_utc_micros(raw, field_name=f"envelope.{field}", allow_whole_seconds=True)
            )
    return stamps


def _rollback_coerce_value(value: object, *, require_signed: bool) -> object:
    if isinstance(value, Mapping):
        schema_id = value.get("$schema")
        if schema_id == _ROLLBACK_LOCATOR_SCHEMA:
            return _parse_locator(value)
        if schema_id == ClockAttestation.SCHEMA:
            return ClockAttestation.from_dict(value, require_signed=require_signed)
        return {k: _rollback_coerce_value(v, require_signed=require_signed) for k, v in value.items()}
    if isinstance(value, list):
        return tuple(_rollback_coerce_value(v, require_signed=require_signed) for v in value)
    return value


def _rollback_split_params(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str | None, bool]:
    """Separate the CLI-attached trust settings from the caller params and reject every reserved name."""
    params = dict(raw)
    digest = params.pop(_ROLLBACK_CLI_DIGEST, None)
    cli_unpinned = params.pop(_ROLLBACK_CLI_UNPINNED, False)
    if type(cli_unpinned) is not bool:
        raise ClosedValidationError(f"{_ROLLBACK_CLI_UNPINNED}: expected bool")
    if digest is not None:
        validate_sha256_prefixed(digest, field_name=_ROLLBACK_CLI_DIGEST)
    clash = sorted(k for k in params if k in _ROLLBACK_INJECTED_NAMES)
    if clash:
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")
    owned = sorted(k for k in params if k.startswith("_cli_") or k == "allow_unpinned")
    if owned:
        raise ClosedValidationError(f"params: CLI-owned names forbidden: {owned}")
    return params, digest, cli_unpinned


def _rollback_trust(ctx: Mapping[str, Any], digest: str | None, allow_unpinned: bool) -> dict[str, Any]:
    """Build the (possibly registry-pinned) verifier; signed mode needs the digest unless explicitly unpinned."""
    require_signed = ctx["require_signed"]
    if not require_signed:
        if digest is not None:
            raise ClosedValidationError("key_registry_snapshot_digest: contradicts unsigned mode (digest would be ignored)")
        return {"verifier": ctx["verifier"], "pinned": False}
    if digest is None and not allow_unpinned:
        raise ClosedValidationError("key_registry_snapshot_digest: required when signed (or pass allow_unpinned)")
    verifier = _RegistryPinnedVerifier(ctx["verifier"], digest)
    return {"verifier": verifier, "pinned": digest is not None}


def _rollback_bind_parameter(
    name: str, param: inspect.Parameter, params: Mapping[str, Any], bound: Mapping[str, Any]
) -> tuple[bool, object]:
    if name == "allow_unpinned":
        return True, bound["allow_unpinned"]
    if name == "store":
        return True, bound["ro_store"]
    if name in ("signature_verifier", "step2_signature_verifier"):
        return True, bound["verifier"]
    if name == "require_signed":
        return True, bound["require_signed"]
    if name in params:
        return True, _rollback_coerce_value(params[name], require_signed=bound["require_signed"])
    if param.default is inspect.Parameter.empty:
        raise ClosedValidationError(f"params: missing required argument {name!r}")
    return False, None


def _rollback_bind_kwargs(
    fn: Callable[..., Any], params: Mapping[str, Any], bound: Mapping[str, Any]
) -> dict[str, Any]:
    sig = inspect.signature(fn)
    bindable = [
        (name, param)
        for name, param in sig.parameters.items()
        if param.kind not in (param.VAR_POSITIONAL, param.VAR_KEYWORD)
    ]
    known = {name for name, _ in bindable if name not in _ROLLBACK_INJECTED_NAMES and name != "allow_unpinned"}
    unknown = sorted(k for k in params if k not in known)
    if unknown:
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        is_bound, value = _rollback_bind_parameter(name, param, params, bound)
        if is_bound:
            kwargs[name] = value
    return kwargs


def _rollback_jsonable(obj: object) -> object:
    if obj is None or type(obj) in (bool, int, str):
        return obj
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return _rollback_jsonable(to_dict())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _rollback_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Mapping):
        return {str(k): _rollback_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_rollback_jsonable(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(_rollback_jsonable(v) for v in obj)
    raise ClosedValidationError(f"verifier result not JSON-serializable: {type(obj).__name__}")


def _rollback_run_verifier(
    fn: Callable[..., Any], name: str, ctx: Mapping[str, Any]
) -> dict[str, Any]:
    params, digest, allow_unpinned = _rollback_split_params(ctx["params"])
    trust = _rollback_trust(ctx, digest, allow_unpinned)
    require_signed = ctx["require_signed"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=trust["verifier"], require_signed=require_signed)
    bound = {
        "ro_store": ro_store, "verifier": trust["verifier"], "require_signed": require_signed,
        "allow_unpinned": allow_unpinned,
    }
    result = fn(**_rollback_bind_kwargs(fn, params, bound))
    return {
        "status": "PASS",
        "verified": name,
        "require_signed": require_signed,
        "registry_pinned": trust["pinned"],
        "pinned_registry_digest": digest if trust["pinned"] else None,
        "allow_unpinned": allow_unpinned,
        "result": _rollback_jsonable(result),
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


def _op_verify_rollback_toggle_result(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _rollback_run_verifier(verify_rollback_toggle_result, "rollback_toggle_result", ctx)


def _op_verify_rollback_query_log(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _rollback_run_verifier(verify_rollback_query_log, "rollback_query_log", ctx)


def _op_verify_rollback_test_receipt(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _rollback_run_verifier(verify_rollback_test_receipt, "rollback_test_receipt", ctx)


ROLLBACK_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "verify_rollback_toggle_result": _op_verify_rollback_toggle_result,
        "verify_rollback_query_log": _op_verify_rollback_query_log,
        "verify_rollback_test_receipt": _op_verify_rollback_test_receipt,
    }
)

if __name__ == "__main__":
    raise SystemExit(_run_worker_main(ROLLBACK_ACTION_HANDLERS))
'''
