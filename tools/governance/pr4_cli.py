"""CLI subparsers and handlers for PR 4 (Etapa 12) offline governance workflows."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
from pathlib import Path
import sys
from typing import Any, Final

from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import (
    emit_cli_json_result,
    invoke_pr45_worker,
    normalize_duckdb_timeout,
    normalize_worker_timeout,
    validate_regular_non_symlink_path,
)
from tools.governance.pr45_worker_ops import WORKER_OPS_SOURCE

PR4_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "publish-dataset-snapshot",
        "verify-dataset-snapshot",
        "execute-analysis-replay",
        "execute-certified-report",
        "verify-retention-closure",
    }
)
_FORBIDDEN_PRIVATE_KEY_FIELDS: Final[frozenset[str]] = frozenset(
    {"private_key", "private_key_pem", "priv_pem", "signing_key", "signer_key_pem"}
)


def _add_common_pr4_args(
    parser: argparse.ArgumentParser, *, with_verifier: bool, out_required: bool
) -> None:
    parser.add_argument("--wheel", required=True)
    parser.add_argument("--store-root", required=True)
    parser.add_argument("--worker-timeout", type=int, default=60)
    parser.add_argument("--allow-overwrite", action="store_true")
    parser.add_argument("--out", required=out_required, default=None)
    if with_verifier:
        parser.add_argument("--require-signed", action="store_true")
        parser.add_argument("--pubkey-raw-base64", default=None)


def register_pr4_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 5 PR 4 operational subcommands onto `sub`."""
    fn = _handle_pr4_command if handler is None else handler

    p_pub = sub.add_parser("publish-dataset-snapshot")
    _add_common_pr4_args(p_pub, with_verifier=False, out_required=True)
    p_pub.add_argument("--params", required=True)
    p_pub.set_defaults(func=fn)

    p_ver = sub.add_parser("verify-dataset-snapshot")
    _add_common_pr4_args(p_ver, with_verifier=True, out_required=False)
    p_ver.add_argument("--in", dest="input", required=True)
    p_ver.set_defaults(func=fn)

    p_rep = sub.add_parser("execute-analysis-replay")
    _add_common_pr4_args(p_rep, with_verifier=True, out_required=True)
    p_rep.add_argument("--params", required=True)
    p_rep.add_argument("--duckdb-timeout", type=int, default=30)
    p_rep.set_defaults(func=fn)

    p_rpt = sub.add_parser("execute-certified-report")
    _add_common_pr4_args(p_rpt, with_verifier=True, out_required=True)
    p_rpt.add_argument("--params", required=True)
    p_rpt.set_defaults(func=fn)

    p_ret = sub.add_parser("verify-retention-closure")
    _add_common_pr4_args(p_ret, with_verifier=True, out_required=False)
    p_ret.add_argument("--params", required=True)
    p_ret.add_argument("--key-registry-snapshot-digest", default=None)
    p_ret.add_argument("--current-key-state-head-digest", default=None)
    p_ret.add_argument("--pre-head-registry-digest", action="append", default=None)
    p_ret.set_defaults(func=fn)


def _read_strict_json_object(raw_path: str, *, label: str) -> dict[str, Any]:
    checked = validate_regular_non_symlink_path(raw_path, expect_dir=False, label=label)
    parsed = loads_strict(checked.read_text(encoding="utf-8"))
    if type(parsed) is not dict:
        raise ValueError(f"{label}: expected JSON object at {checked}")
    return parsed


def _preflight_output_path(out_raw: str | None, *, allow_overwrite: bool) -> None:
    if out_raw is None:
        return
    if type(out_raw) is not str or not out_raw.strip() or out_raw != out_raw.strip() or "\x00" in out_raw:
        raise ValueError("out: expected non-empty stripped path without NUL")
    out_path = Path(out_raw)
    if out_path.is_symlink():
        raise ValueError(f"out: symlink output path forbidden: {out_path}")
    if not allow_overwrite and out_path.exists():
        raise ValueError(f"out: output already exists without --allow-overwrite: {out_path}")


def _reject_private_key_fields(obj: object, *, label: str) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if k in _FORBIDDEN_PRIVATE_KEY_FIELDS:
                raise ValueError(f"{label}: private key field {k!r} is forbidden")
            _reject_private_key_fields(v, label=f"{label}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_private_key_fields(item, label=f"{label}[{idx}]")


def _build_worker_dispatch(args: argparse.Namespace) -> tuple[str, dict[str, Any], int]:
    cmd = str(args.command)
    duckdb_timeout = 30
    if cmd == "verify-dataset-snapshot":
        in_payload = _read_strict_json_object(args.input, label="in")
        _reject_private_key_fields(in_payload, label="in")
        params: dict[str, Any] = {"input": in_payload}
        action = "verify_dataset_snapshot"
    else:
        params = _read_strict_json_object(args.params, label="params")
        _reject_private_key_fields(params, label="params")
        if any(isinstance(k, str) and k.startswith("_cli_") for k in params):
            raise ValueError("params must not contain reserved _cli_* keys")
        if cmd == "execute-analysis-replay":
            duckdb_timeout = normalize_duckdb_timeout(getattr(args, "duckdb_timeout", 30))
        elif cmd == "verify-retention-closure":
            reg_d = getattr(args, "key_registry_snapshot_digest", None)
            head_d = getattr(args, "current_key_state_head_digest", None)
            pre_ds = getattr(args, "pre_head_registry_digest", None)
            if reg_d is not None or head_d is not None or pre_ds:
                if not bool(getattr(args, "require_signed", False)):
                    raise ValueError("--key-registry-snapshot-digest / lineage flags require --require-signed")
                if reg_d is None:
                    raise ValueError("--current-key-state-head-digest / --pre-head-registry-digest require --key-registry-snapshot-digest")
                if pre_ds and head_d is None:
                    raise ValueError("--pre-head-registry-digest requires --current-key-state-head-digest")
                params["_cli_trusted_registry_digest"] = str(reg_d)
                if head_d is not None:
                    params["_cli_current_key_state_head_digest"] = str(head_d)
                if pre_ds:
                    params["_cli_pre_head_registry_digests"] = [str(d) for d in pre_ds]
        action = cmd.replace("-", "_")
    return action, params, duckdb_timeout


def run_pr4_command(args: argparse.Namespace) -> int:
    """Validate inputs, run isolated PR 4 worker action, and emit canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in PR4_CLI_COMMANDS:
        raise ValueError(f"pr4_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", 60))
    action, params, duckdb_timeout = _build_worker_dispatch(args)
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=bool(getattr(args, "require_signed", False)),
        pubkey_raw_base64=getattr(args, "pubkey_raw_base64", None),
        duckdb_timeout=duckdb_timeout,
        ops_source=WORKER_OPS_SOURCE,
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def _handle_pr4_command(args: argparse.Namespace) -> int:
    try:
        return run_pr4_command(args)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["PR4_CLI_COMMANDS", "register_pr4_subparsers", "run_pr4_command"]
