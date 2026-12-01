"""Embedded Gate 3 / activation / reconciliation / fork worker handlers for the isolated `--wheel` subprocess."""
from __future__ import annotations

from typing import Final

WORKER_GATE3_OPS_SOURCE: Final[str] = r'''import dataclasses
import inspect

from smart_ads.application.gate3_verification import verify_gate3_selection_chain
from smart_ads.application.reconciliation_and_fork_verification import (
    verify_decomposition_fork_adjudication,
    verify_live_read_activation_receipt,
    verify_reservation_reconciliation,
)
from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.ports.cell_runtime import ClockAttestation

_GATE3_INJECTED_NAMES = frozenset(
    {"store", "signature_verifier", "step2_signature_verifier", "verifier", "require_signed"}
)
_GATE3_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA


def _gate3_coerce_value(value: object, *, label: str, require_signed: bool) -> object:
    if isinstance(value, Mapping):
        schema_id = value.get("$schema")
        if schema_id == _GATE3_LOCATOR_SCHEMA:
            return _parse_locator(value)
        if schema_id == ClockAttestation.SCHEMA:
            return ClockAttestation.from_dict(value, require_signed=require_signed)
        if schema_id == AuthorizationReceipt.SCHEMA:
            return AuthorizationReceipt.from_dict(value, require_signed=require_signed)
        return {
            k: _gate3_coerce_value(v, label=f"{label}.{k}", require_signed=require_signed)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return tuple(
            _gate3_coerce_value(v, label=f"{label}[{i}]", require_signed=require_signed)
            for i, v in enumerate(value)
        )
    return value


def _gate3_reject_injected(params: Mapping[str, Any]) -> None:
    clash = sorted(k for k in params if k in _GATE3_INJECTED_NAMES)
    if clash:
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")


def _gate3_bytes_param(params: Mapping[str, Any], name: str) -> bytes | None:
    b64_val = params.get(f"{name}_b64")
    utf8_val = params.get(f"{name}_utf8")
    if b64_val is not None and utf8_val is not None:
        raise ClosedValidationError(f"params: provide only one of {name}_b64 or {name}_utf8")
    if b64_val is not None:
        return _decode_b64_bytes(b64_val, label=f"params.{name}_b64")
    if utf8_val is not None:
        if type(utf8_val) is not str:
            raise ClosedValidationError(f"params.{name}_utf8: expected str")
        return utf8_val.encode("utf-8")
    return None


def _gate3_bind_parameter(
    name: str, param: inspect.Parameter, params: Mapping[str, Any], ctx: Mapping[str, Any]
) -> tuple[bool, object]:
    if name == "store":
        return True, ctx["ro_store"]
    if name in ("signature_verifier", "step2_signature_verifier", "verifier"):
        return True, ctx["verifier"]
    if name == "require_signed":
        return True, ctx["require_signed"]
    raw_bytes = _gate3_bytes_param(params, name)
    if raw_bytes is not None:
        return True, raw_bytes
    if name in params:
        return True, _gate3_coerce_value(
            params[name], label=f"params.{name}", require_signed=ctx["require_signed"]
        )
    if param.default is inspect.Parameter.empty:
        raise ClosedValidationError(f"params: missing required argument {name!r}")
    return False, None


def _gate3_bind_kwargs(
    fn: Callable[..., Any], params: Mapping[str, Any], ctx: Mapping[str, Any]
) -> dict[str, Any]:
    sig = inspect.signature(fn)
    bindable = [
        (name, param)
        for name, param in sig.parameters.items()
        if param.kind not in (param.VAR_POSITIONAL, param.VAR_KEYWORD)
    ]
    known = {
        key
        for name, _ in bindable
        if name not in _GATE3_INJECTED_NAMES
        for key in (name, f"{name}_b64", f"{name}_utf8")
    }
    unknown = sorted(k for k in params if k not in known)
    if unknown:
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        bound, value = _gate3_bind_parameter(name, param, params, ctx)
        if bound:
            kwargs[name] = value
    return kwargs


def _gate3_jsonable(obj: object) -> object:
    if obj is None or type(obj) in (bool, int, str):
        return obj
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return _gate3_jsonable(to_dict())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {
            f.name: _gate3_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)
        }
    if isinstance(obj, Mapping):
        return {str(k): _gate3_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_gate3_jsonable(v) for v in obj]
    raise ClosedValidationError(f"verifier result not JSON-serializable: {type(obj).__name__}")


def _gate3_run_verifier(
    fn: Callable[..., Any], name: str, ctx: Mapping[str, Any]
) -> dict[str, Any]:
    params = ctx["params"]
    _gate3_reject_injected(params)
    ro_store = ReadOnlyGuardStore(
        ctx["store"], verifier=ctx["verifier"], require_signed=ctx["require_signed"]
    )
    bound_ctx = {**ctx, "ro_store": ro_store}
    result = fn(**_gate3_bind_kwargs(fn, params, bound_ctx))
    return {
        "status": "PASS",
        "verified": name,
        "result": _gate3_jsonable(result),
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


def _op_verify_gate3_selection(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate3_run_verifier(verify_gate3_selection_chain, "gate3_selection_chain", ctx)


def _op_verify_live_read_activation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate3_run_verifier(
        verify_live_read_activation_receipt, "live_read_activation_receipt", ctx
    )


def _op_verify_reservation_reconciliation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate3_run_verifier(
        verify_reservation_reconciliation, "reservation_reconciliation", ctx
    )


def _op_verify_fork_adjudication(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate3_run_verifier(
        verify_decomposition_fork_adjudication, "decomposition_fork_adjudication", ctx
    )


GATE3_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "verify_gate3_selection": _op_verify_gate3_selection,
        "verify_live_read_activation": _op_verify_live_read_activation,
        "verify_reservation_reconciliation": _op_verify_reservation_reconciliation,
        "verify_fork_adjudication": _op_verify_fork_adjudication,
    }
)

if __name__ == "__main__":
    raise SystemExit(_run_worker_main(GATE3_ACTION_HANDLERS))
'''
