"""Embedded shadow-mode activation / acceptance chain / proof set / acceptance record worker handlers for `--wheel`."""
from __future__ import annotations

from typing import Final

from tools.governance.pr45_registry_trust import WORKER_REGISTRY_TRUST_SOURCE

_SHADOW_OPS_SOURCE: Final[str] = r'''import dataclasses
import inspect

from smart_ads.application.shadow_acceptance_verification import (
    verify_daily_acceptance_chain,
    verify_shadow_mode_activation_result,
    verify_weekly_acceptance_chain,
)
from smart_ads.application.shadow_proof_verification import (
    verify_operational_read_proof_set,
    verify_shadow_acceptance_record,
)
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState

_SHADOW_INJECTED_NAMES = frozenset(
    {"store", "signature_verifier", "step2_signature_verifier", "require_signed"}
)
_SHADOW_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_SHADOW_RESOLVED_LOCATORS = ("head_locator", "transition_locator", "certificate_locator")
_SHADOW_BYTES_PARAMS = frozenset({"current_live_certification_head_bytes"})


def _shadow_coerce_resolved(value: object) -> object:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ClosedValidationError("params.resolved_live_certification: expected JSON object")
    names = {f.name for f in dataclasses.fields(ResolvedLiveCertificationState)}
    if set(value) != names:
        raise ClosedValidationError(
            "params.resolved_live_certification: closed field set mismatch: "
            f"missing={sorted(names - set(value))} extra={sorted(set(value) - names)}"
        )
    fields = {
        k: (_parse_locator(v) if k in _SHADOW_RESOLVED_LOCATORS else v) for k, v in value.items()
    }
    return ResolvedLiveCertificationState(**fields)


def _shadow_coerce_value(value: object, *, require_signed: bool) -> object:
    if isinstance(value, Mapping):
        schema_id = value.get("$schema")
        if schema_id == _SHADOW_LOCATOR_SCHEMA:
            return _parse_locator(value)
        if schema_id == ClockAttestation.SCHEMA:
            return ClockAttestation.from_dict(value, require_signed=require_signed)
        return {k: _shadow_coerce_value(v, require_signed=require_signed) for k, v in value.items()}
    if isinstance(value, list):
        return tuple(_shadow_coerce_value(v, require_signed=require_signed) for v in value)
    return value


def _shadow_coerce_param(name: str, value: object, *, require_signed: bool) -> object:
    if name == "resolved_live_certification":
        return _shadow_coerce_resolved(value)
    if name in _SHADOW_BYTES_PARAMS:
        return None if value is None else _decode_b64_bytes(value, label=f"params.{name}")
    return _shadow_coerce_value(value, require_signed=require_signed)


def _shadow_reject_injected(params: Mapping[str, Any]) -> None:
    clash = sorted(k for k in params if k in _SHADOW_INJECTED_NAMES)
    if clash:
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")


def _shadow_pinned(ctx: Mapping[str, Any]) -> bool:
    return bool(ctx["require_signed"] and ctx["req"].get("pubkey_raw_base64") is not None)


def _shadow_bind_parameter(
    name: str, param: inspect.Parameter, params: Mapping[str, Any], ctx: Mapping[str, Any]
) -> tuple[bool, object]:
    if name == "allow_unpinned" and name not in params and not _shadow_pinned(ctx):
        return True, True
    if name == "store":
        return True, ctx["ro_store"]
    if name in ("signature_verifier", "step2_signature_verifier"):
        return True, ctx["verifier"]
    if name == "require_signed":
        return True, ctx["require_signed"]
    if name in params:
        return True, _shadow_coerce_param(name, params[name], require_signed=ctx["require_signed"])
    if param.default is inspect.Parameter.empty:
        raise ClosedValidationError(f"params: missing required argument {name!r}")
    return False, None


def _shadow_bind_kwargs(
    fn: Callable[..., Any], params: Mapping[str, Any], ctx: Mapping[str, Any]
) -> dict[str, Any]:
    sig = inspect.signature(fn)
    bindable = [
        (name, param)
        for name, param in sig.parameters.items()
        if param.kind not in (param.VAR_POSITIONAL, param.VAR_KEYWORD)
    ]
    known = {name for name, _ in bindable if name not in _SHADOW_INJECTED_NAMES}
    unknown = sorted(k for k in params if k not in known)
    if unknown:
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        bound, value = _shadow_bind_parameter(name, param, params, ctx)
        if bound:
            kwargs[name] = value
    return kwargs


def _shadow_jsonable(obj: object) -> object:
    if obj is None or type(obj) in (bool, int, str):
        return obj
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return _shadow_jsonable(to_dict())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {
            f.name: _shadow_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)
        }
    if isinstance(obj, Mapping):
        return {str(k): _shadow_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_shadow_jsonable(v) for v in obj]
    raise ClosedValidationError(f"verifier result not JSON-serializable: {type(obj).__name__}")


def _shadow_run_verifier(
    fn: Callable[..., Any], name: str, ctx: Mapping[str, Any]
) -> dict[str, Any]:
    ctx = _resolve_worker_trust(ctx)
    params = ctx["params"]
    _shadow_reject_injected(params)
    if _shadow_pinned(ctx) and params.get("allow_unpinned") not in (None, False):
        raise ClosedValidationError("params: allow_unpinned contradicts the pinned --pubkey-raw-base64")
    ro_store = ReadOnlyGuardStore(
        ctx["store"], verifier=ctx["verifier"], require_signed=ctx["require_signed"]
    )
    bound_ctx = {**ctx, "ro_store": ro_store}
    result = fn(**_shadow_bind_kwargs(fn, params, bound_ctx))
    return {
        "status": "PASS",
        "verified": name,
        **_trust_report(ctx),
        "live_certification_required": params.get("require_live_certification_state", True),
        "result": _shadow_jsonable(result),
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


def _op_verify_shadow_activation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _shadow_run_verifier(verify_shadow_mode_activation_result, "shadow_mode_activation", ctx)


def _op_verify_daily_acceptance_chain(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _shadow_run_verifier(verify_daily_acceptance_chain, "daily_acceptance_chain", ctx)


def _op_verify_weekly_acceptance_chain(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _shadow_run_verifier(verify_weekly_acceptance_chain, "weekly_acceptance_chain", ctx)


def _op_verify_operational_read_proof_set(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _shadow_run_verifier(verify_operational_read_proof_set, "operational_read_proof_set", ctx)


def _op_verify_shadow_acceptance(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _shadow_run_verifier(verify_shadow_acceptance_record, "shadow_acceptance_record", ctx)


SHADOW_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "verify_shadow_activation": _op_verify_shadow_activation,
        "verify_daily_acceptance_chain": _op_verify_daily_acceptance_chain,
        "verify_weekly_acceptance_chain": _op_verify_weekly_acceptance_chain,
        "verify_operational_read_proof_set": _op_verify_operational_read_proof_set,
        "verify_shadow_acceptance": _op_verify_shadow_acceptance,
    }
)

if __name__ == "__main__":
    raise SystemExit(_run_worker_main(SHADOW_ACTION_HANDLERS))
'''

WORKER_SHADOW_OPS_SOURCE: Final[str] = WORKER_REGISTRY_TRUST_SOURCE + _SHADOW_OPS_SOURCE
