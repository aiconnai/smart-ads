"""CLI subparsers and handlers for shadow-mode activation, acceptance chain, proof set and acceptance record verifiers."""
from __future__ import annotations

import argparse
from collections.abc import Callable
import sys
from typing import Any, Final

from tools.governance.pr45_registry_trust import (
    add_registry_trust_args,
    attach_registry_pin,
    resolve_registry_trust,
)
from tools.governance.pr45_wheel_runner import (
    emit_cli_json_result,
    invoke_pr45_worker,
    normalize_worker_timeout,
    validate_regular_non_symlink_path,
)
from tools.governance.pr45_worker_shadow_ops import WORKER_SHADOW_OPS_SOURCE
from tools.governance.pr4_cli import (
    _add_common_pr4_args,
    _preflight_output_path,
    _read_strict_json_object,
    _reject_private_key_fields,
)

SHADOW_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "verify-shadow-activation",
        "verify-daily-acceptance-chain",
        "verify-weekly-acceptance-chain",
        "verify-operational-read-proof-set",
        "verify-shadow-acceptance",
    }
)


def register_shadow_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 5 shadow-mode verification subcommands onto `sub`."""
    fn = _handle_shadow_command if handler is None else handler
    for name in sorted(SHADOW_CLI_COMMANDS):
        parser = sub.add_parser(name)
        _add_common_pr4_args(parser, with_verifier=False, out_required=False)
        add_registry_trust_args(parser)
        parser.add_argument("--params", required=True)
        parser.set_defaults(func=fn)


def _build_shadow_dispatch(args: argparse.Namespace, *, registry_digest: str | None) -> tuple[str, dict[str, Any]]:
    cmd = str(args.command)
    params = _read_strict_json_object(args.params, label="params")
    _reject_private_key_fields(params, label="params")
    return cmd.replace("-", "_"), attach_registry_pin(params, registry_digest)


def run_shadow_command(args: argparse.Namespace) -> int:
    """Validate inputs, run the isolated shadow-mode worker action, and emit canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in SHADOW_CLI_COMMANDS:
        raise ValueError(f"shadow_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", 60))
    require_signed, pubkey, registry_digest = resolve_registry_trust(args, label="shadow_cli")
    action, params = _build_shadow_dispatch(args, registry_digest=registry_digest)
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=require_signed,
        pubkey_raw_base64=pubkey,
        ops_source=WORKER_SHADOW_OPS_SOURCE,
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def _handle_shadow_command(args: argparse.Namespace) -> int:
    try:
        return run_shadow_command(args)
    except KeyError as exc:
        print(f"error: missing key {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["SHADOW_CLI_COMMANDS", "register_shadow_subparsers", "run_shadow_command"]
