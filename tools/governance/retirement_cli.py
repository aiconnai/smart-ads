"""CLI subparsers and handlers for the Subprojeto 17 legacy-retirement & migration-completion verifiers.

Every S17 subcommand is read-only and strict-only (`require_signed=True`, pinned `--key-registry-snapshot-digest`
required, zero `--allow-unsigned` or `--allow-unpinned` opt-outs) and runs inside the isolated `--wheel` worker.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
import re
import sys
from typing import Any, Final

from tools.governance.post_cutover_cli import _reject_out_inside_store
from tools.governance.pr45_wheel_runner import (
    emit_cli_json_result,
    invoke_pr45_worker,
    normalize_worker_timeout,
    validate_regular_non_symlink_path,
)
from tools.governance.pr45_worker_retirement_ops import WORKER_RETIREMENT_OPS_SOURCE
from tools.governance.pr4_cli import (
    _add_common_pr4_args,
    _preflight_output_path,
    _read_strict_json_object,
    _reject_private_key_fields,
)

RETIREMENT_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "verify-legacy-surface-enumeration-contract",
        "verify-legacy-deployment-state-snapshot",
        "verify-legacy-deployment-readback",
        "verify-legacy-read-endpoint-inventory",
        "verify-retirement-effect",
        "verify-retirement-hour-bucket",
        "verify-retirement-verification-record",
        "verify-migration-completion-record",
    }
)
_LONG_TIMEOUT_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "verify-retirement-verification-record",
        "verify-migration-completion-record",
    }
)
_RETIREMENT_FORBIDDEN_NAMES: Final[frozenset[str]] = frozenset(
    {
        "store",
        "signature_verifier",
        "routing_analyzer",
        "surface_enumerator",
        "parquet_codec",
        "require_signed",
        "allow_unpinned",
    }
)
_CLI_PARAM_PREFIX: Final[str] = "_cli_"
_SHA256_PREFIXED_RE: Final[re.Pattern[str]] = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def register_retirement_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 8 strict S17 legacy-retirement & migration-completion verification subcommands onto `sub`."""
    fn = _handle_retirement_command if handler is None else handler
    for name in sorted(RETIREMENT_CLI_COMMANDS):
        parser = sub.add_parser(name)
        _add_common_pr4_args(parser, with_verifier=False, out_required=False)
        parser.add_argument(
            "--key-registry-snapshot-digest",
            required=True,
            help="sha256:<hex> content digest of the trusted key_authorization_registry/v1 snapshot (trust anchor)",
        )
        parser.add_argument(
            "--current-key-state-head-digest",
            default=None,
            help="sha256:<hex> content digest of the authenticated current_key_state_head/v1 lineage anchor",
        )
        parser.add_argument(
            "--pre-head-registry-digest",
            action="append",
            default=None,
            help="sha256:<hex> trusted pre-head registry snapshot digest in epoch order 1..head_1-1",
        )
        parser.add_argument("--params", required=True)
        parser.set_defaults(
            func=fn,
            worker_timeout=300 if name in _LONG_TIMEOUT_COMMANDS else 60,
        )


def _validate_digest(raw: object, *, flag: str) -> str | None:
    if raw is None:
        return None
    if type(raw) is not str or not _SHA256_PREFIXED_RE.fullmatch(raw):
        raise ValueError(f"retirement_cli: {flag} expected 'sha256:<64_lowercase_hex>'")
    return raw


def _require_digest(raw: object, *, flag: str) -> str:
    checked = _validate_digest(raw, flag=flag)
    if checked is None:
        raise ValueError(f"retirement_cli: {flag} is required")
    return checked


def _check_forbidden_mapping(mapping: Mapping[str, Any], *, label: str) -> None:
    clash = sorted(k for k in mapping if k in _RETIREMENT_FORBIDDEN_NAMES)
    if clash:
        raise ValueError(f"{label}: worker-injected or strict-only names forbidden: {clash}")
    cli_owned = sorted(k for k in mapping if type(k) is str and k.startswith(_CLI_PARAM_PREFIX))
    if cli_owned:
        raise ValueError(f"{label}: CLI-owned names forbidden (use CLI flags): {cli_owned}")


def _reject_reserved_params(params: dict[str, Any]) -> None:
    _check_forbidden_mapping(params, label="params")
    profile = params.get("profile")
    if isinstance(profile, Mapping):
        _check_forbidden_mapping(profile, label="params.profile")


def _resolve_retirement_trust_flags(args: argparse.Namespace) -> tuple[str, str | None, list[str] | None]:
    if getattr(args, "require_signed", True) is not True or getattr(args, "allow_unpinned", False) is not False:
        raise ValueError("retirement_cli: unsigned or unpinned mode is forbidden")
    digest = _require_digest(getattr(args, "key_registry_snapshot_digest", None), flag="--key-registry-snapshot-digest")
    head_digest = _validate_digest(
        getattr(args, "current_key_state_head_digest", None), flag="--current-key-state-head-digest"
    )
    raw_pre = getattr(args, "pre_head_registry_digest", None)
    if raw_pre is not None and not isinstance(raw_pre, list):
        raise ValueError("retirement_cli: --pre-head-registry-digest expected list")
    pre_digests = (
        None
        if raw_pre is None
        else [_require_digest(x, flag="--pre-head-registry-digest") for x in raw_pre]
    )
    if pre_digests and head_digest is None:
        raise ValueError("retirement_cli: --pre-head-registry-digest requires --current-key-state-head-digest")
    return digest, head_digest, pre_digests


def _build_retirement_dispatch(
    args: argparse.Namespace,
    *,
    registry_digest: str,
    head_digest: str | None = None,
    pre_head_digests: list[str] | None = None,
) -> tuple[str, dict[str, Any]]:
    cmd = str(args.command)
    params = _read_strict_json_object(args.params, label="params")
    _reject_private_key_fields(params, label="params")
    _reject_reserved_params(params)
    attached = {
        **params,
        "_cli_pinned_registry_digest": registry_digest,
        "_cli_current_key_state_head_digest": head_digest,
        "_cli_pre_head_registry_digests": pre_head_digests,
    }
    return cmd.replace("-", "_"), attached


def run_retirement_command(args: argparse.Namespace) -> int:
    """Validate inputs, run the isolated S17 worker action, and emit the canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in RETIREMENT_CLI_COMMANDS:
        raise ValueError(f"retirement_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    validate_regular_non_symlink_path(store_root / "sha256", expect_dir=True, label="store_root.sha256")
    _reject_out_inside_store(out_raw, store_root)
    default_timeout = 300 if cmd in _LONG_TIMEOUT_COMMANDS else 60
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", default_timeout))
    digest, head_digest, pre_head_digests = _resolve_retirement_trust_flags(args)
    action, params = _build_retirement_dispatch(
        args,
        registry_digest=digest,
        head_digest=head_digest,
        pre_head_digests=pre_head_digests,
    )
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=True,
        pubkey_raw_base64=None,
        ops_source=WORKER_RETIREMENT_OPS_SOURCE,
        allowed_statuses=("PASS",),
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def _handle_retirement_command(args: argparse.Namespace) -> int:
    try:
        return run_retirement_command(args)
    except KeyError as exc:
        print(f"error: missing key {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["RETIREMENT_CLI_COMMANDS", "register_retirement_subparsers", "run_retirement_command"]
