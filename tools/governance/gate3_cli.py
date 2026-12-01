"""CLI subparsers and handlers for Gate 3, activation, reconciliation and fork adjudication verifiers."""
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
from tools.governance.pr45_worker_gate3_ops import WORKER_GATE3_OPS_SOURCE
from tools.governance.pr4_cli import (
    _add_common_pr4_args,
    _preflight_output_path,
    _read_strict_json_object,
    _reject_private_key_fields,
)

GATE3_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "verify-gate3-selection",
        "verify-live-read-activation",
        "verify-reservation-reconciliation",
        "verify-fork-adjudication",
    }
)


def register_gate3_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 4 Gate 3 verification subcommands onto `sub`."""
    fn = _handle_gate3_command if handler is None else handler
    for name in sorted(GATE3_CLI_COMMANDS):
        parser = sub.add_parser(name)
        _add_common_pr4_args(parser, with_verifier=False, out_required=False)
        parser.add_argument("--pubkey-raw-base64", default=None)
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
        parser.add_argument("--params", required=True)
        parser.set_defaults(func=fn, require_signed=True)


def _build_gate3_dispatch(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    cmd = str(args.command)
    params = _read_strict_json_object(args.params, label="params")
    _reject_private_key_fields(params, label="params")
    return cmd.replace("-", "_"), params


def run_gate3_command(args: argparse.Namespace) -> int:
    """Validate inputs, run the isolated Gate 3 worker action, and emit canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in GATE3_CLI_COMMANDS:
        raise ValueError(f"gate3_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", 60))
    require_signed = bool(getattr(args, "require_signed", True))
    pubkey = getattr(args, "pubkey_raw_base64", None)
    if require_signed and not pubkey and not bool(getattr(args, "allow_unpinned", False)):
        raise ValueError("gate3_cli: --pubkey-raw-base64 required when signed (pass --allow-unpinned to opt out)")
    action, params = _build_gate3_dispatch(args)
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=require_signed,
        pubkey_raw_base64=pubkey,
        ops_source=WORKER_GATE3_OPS_SOURCE,
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def _handle_gate3_command(args: argparse.Namespace) -> int:
    try:
        return run_gate3_command(args)
    except KeyError as exc:
        print(f"error: missing key {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["GATE3_CLI_COMMANDS", "register_gate3_subparsers", "run_gate3_command"]
