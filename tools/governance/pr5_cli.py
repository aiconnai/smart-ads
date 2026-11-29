"""CLI subparsers and handlers for PR 5 (Etapa 14) offline governance workflows."""
from __future__ import annotations

import argparse
from collections.abc import Callable
import sys
from typing import Any, Final

from tools.governance.pr45_wheel_runner import (
    emit_cli_json_result,
    invoke_pr45_worker,
    normalize_worker_timeout,
    validate_regular_non_symlink_path,
)
from tools.governance.pr45_worker_ops import WORKER_OPS_SOURCE
from tools.governance.pr4_cli import (
    _add_common_pr4_args,
    _preflight_output_path,
    _read_strict_json_object,
    _reject_private_key_fields,
)

PR5_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "build-seam-parity-record",
        "verify-seam-parity-record",
        "verify-consumer-delegation",
        "run-offline-conductor",
        "verify-mcp-read-handler",
    }
)
_EMITTER_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "build-seam-parity-record",
        "run-offline-conductor",
    }
)


def register_pr5_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 5 PR 5 operational subcommands onto `sub`."""
    fn = _handle_pr5_command if handler is None else handler

    p_bsp = sub.add_parser("build-seam-parity-record")
    _add_common_pr4_args(p_bsp, with_verifier=True, out_required=True)
    p_bsp.add_argument("--params", required=True)
    p_bsp.set_defaults(func=fn)

    p_vsp = sub.add_parser("verify-seam-parity-record")
    _add_common_pr4_args(p_vsp, with_verifier=True, out_required=False)
    p_vsp.add_argument("--in", dest="input", required=True)
    p_vsp.add_argument("--params", required=True)
    p_vsp.set_defaults(func=fn)

    p_vcd = sub.add_parser("verify-consumer-delegation")
    _add_common_pr4_args(p_vcd, with_verifier=True, out_required=False)
    p_vcd.add_argument("--params", required=True)
    p_vcd.set_defaults(func=fn)

    p_roc = sub.add_parser("run-offline-conductor")
    _add_common_pr4_args(p_roc, with_verifier=True, out_required=True)
    p_roc.add_argument("--params", required=True)
    p_roc.set_defaults(func=fn)

    p_mcp = sub.add_parser("verify-mcp-read-handler")
    _add_common_pr4_args(p_mcp, with_verifier=True, out_required=False)
    p_mcp.add_argument("--params", required=True)
    p_mcp.set_defaults(func=fn)


def _build_pr5_dispatch(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    cmd = str(args.command)
    params = _read_strict_json_object(args.params, label="params")
    if cmd == "verify-seam-parity-record":
        if "input" in params:
            raise ValueError("params: 'input' must be supplied via --in")
        params["input"] = _read_strict_json_object(args.input, label="in")
    elif cmd in _EMITTER_COMMANDS:
        _reject_private_key_fields(params, label="params")
    return cmd.replace("-", "_"), params


def run_pr5_command(args: argparse.Namespace) -> int:
    """Validate inputs, run isolated PR 5 worker action, and emit canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in PR5_CLI_COMMANDS:
        raise ValueError(f"pr5_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", 60))
    action, params = _build_pr5_dispatch(args)
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=bool(getattr(args, "require_signed", False)),
        pubkey_raw_base64=getattr(args, "pubkey_raw_base64", None),
        ops_source=WORKER_OPS_SOURCE,
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def _handle_pr5_command(args: argparse.Namespace) -> int:
    try:
        return run_pr5_command(args)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["PR5_CLI_COMMANDS", "register_pr5_subparsers", "run_pr5_command"]
