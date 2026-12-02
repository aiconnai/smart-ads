"""CLI subparsers and handlers for the Subprojeto 15 readiness / Gate-4 / cutover verifiers.

The S15 chain is signed by 16 pairwise-distinct ADR §12.7 roles (plus the nested S14 rollback and S13 shadow maps), so
the CLI trust anchor is the content digest of the pinned `key_authorization_registry/v1` snapshot
(`--key-registry-snapshot-digest`), never a single public key. Every verification runs inside the isolated wheel worker.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
import re
import sys
from typing import Any, Final

from tools.governance.pr45_wheel_runner import (
    emit_cli_json_result,
    invoke_pr45_worker,
    normalize_worker_timeout,
    validate_regular_non_symlink_path,
)
from tools.governance.pr45_worker_gate4_ops import WORKER_GATE4_OPS_SOURCE
from tools.governance.pr4_cli import (
    _add_common_pr4_args,
    _preflight_output_path,
    _read_strict_json_object,
    _reject_private_key_fields,
)

GATE4_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "verify-manifest-validation",
        "verify-readiness-attestation",
        "verify-gate4-verification",
        "verify-cutover-execution",
    }
)

# Names the worker injects itself; `allow_unpinned` is owned by the `--allow-unpinned` flag and never by `--params`.
_GATE4_INJECTED_NAMES: Final[frozenset[str]] = frozenset(
    {"store", "signature_verifier", "step2_signature_verifier", "require_signed", "parquet_codec"}
)
_CLI_PARAM_PREFIX: Final[str] = "_cli_"
_SHA256_PREFIXED_RE: Final[re.Pattern[str]] = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def register_gate4_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 4 readiness / Gate-4 / cutover verification subcommands onto `sub`."""
    fn = _handle_gate4_command if handler is None else handler
    for name in sorted(GATE4_CLI_COMMANDS):
        parser = sub.add_parser(name)
        _add_common_pr4_args(parser, with_verifier=False, out_required=False)
        parser.add_argument(
            "--key-registry-snapshot-digest", default=None,
            help="sha256:<hex> content digest of the trusted key_authorization_registry/v1 snapshot (trust anchor)",
        )
        parser.add_argument(
            "--allow-unpinned", action="store_true",
            help="explicitly allow signed mode without the registry digest and the S15 role / identity pins",
        )
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--require-signed", action="store_true")
        mode.add_argument(
            "--allow-unsigned", action="store_false", dest="require_signed",
            help="explicitly skip signature verification (default: signed-by-default)",
        )
        parser.add_argument("--params", required=True)
        parser.set_defaults(func=fn, require_signed=True)


def _validate_registry_digest(raw: object) -> str | None:
    if raw is None:
        return None
    if type(raw) is not str or not _SHA256_PREFIXED_RE.fullmatch(raw):
        raise ValueError("gate4_cli: --key-registry-snapshot-digest expected 'sha256:<64_lowercase_hex>'")
    return raw


def _reject_reserved_params(params: dict[str, Any]) -> None:
    clash = sorted(k for k in params if k in _GATE4_INJECTED_NAMES)
    if clash:
        raise ValueError(f"params: worker-injected names forbidden: {clash}")
    cli_owned = sorted(k for k in params if k.startswith(_CLI_PARAM_PREFIX) or k == "allow_unpinned")
    if cli_owned:
        raise ValueError(f"params: CLI-owned names forbidden (use CLI flags): {cli_owned}")


def _build_gate4_dispatch(
    args: argparse.Namespace, *, registry_digest: str | None, allow_unpinned: bool
) -> tuple[str, dict[str, Any]]:
    cmd = str(args.command)
    params = _read_strict_json_object(args.params, label="params")
    _reject_private_key_fields(params, label="params")
    _reject_reserved_params(params)
    attached = {
        **params,
        "_cli_pinned_registry_digest": registry_digest,
        "_cli_allow_unpinned": allow_unpinned,
    }
    return cmd.replace("-", "_"), attached


def _resolve_trust_flags(args: argparse.Namespace) -> tuple[bool, bool, str | None]:
    """Signed-by-default; the digest is mandatory when signed unless `--allow-unpinned`, and contradicts unsigned mode."""
    require_signed = bool(getattr(args, "require_signed", True))
    allow_unpinned = bool(getattr(args, "allow_unpinned", False))
    digest = _validate_registry_digest(getattr(args, "key_registry_snapshot_digest", None))
    if not require_signed and digest is not None:
        raise ValueError("gate4_cli: --allow-unsigned contradicts --key-registry-snapshot-digest (digest would be ignored)")
    if require_signed and digest is None and not allow_unpinned:
        raise ValueError(
            "gate4_cli: --key-registry-snapshot-digest required when signed (pass --allow-unpinned to opt out)"
        )
    return require_signed, allow_unpinned, digest


def run_gate4_command(args: argparse.Namespace) -> int:
    """Validate inputs, run the isolated S15 worker action, and emit the canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in GATE4_CLI_COMMANDS:
        raise ValueError(f"gate4_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", 60))
    require_signed, allow_unpinned, digest = _resolve_trust_flags(args)
    action, params = _build_gate4_dispatch(args, registry_digest=digest, allow_unpinned=allow_unpinned)
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=require_signed,
        pubkey_raw_base64=None,
        ops_source=WORKER_GATE4_OPS_SOURCE,
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def _handle_gate4_command(args: argparse.Namespace) -> int:
    try:
        return run_gate4_command(args)
    except KeyError as exc:
        print(f"error: missing key {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["GATE4_CLI_COMMANDS", "register_gate4_subparsers", "run_gate4_command"]
