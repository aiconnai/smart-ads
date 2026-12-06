"""CLI subparsers and handlers for the Subprojeto 16 stabilization & incident-rollback verifiers.

The S16 chain is signed by pairwise-distinct ADR §12.7 roles (22 roles for stabilization; 27 roles for incident
rollback), so the CLI trust anchor is the content digest of the pinned `key_authorization_registry/v1` snapshot
(`--key-registry-snapshot-digest`), never a single public key. Every verification runs inside the isolated wheel
worker.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable
import os
from pathlib import Path
import re
import sys
from typing import Any, Final

from tools.governance.pr45_wheel_runner import (
    emit_cli_json_result,
    invoke_pr45_worker,
    normalize_worker_timeout,
    validate_regular_non_symlink_path,
)
from tools.governance.pr45_worker_post_cutover_ops import WORKER_POST_CUTOVER_OPS_SOURCE
from tools.governance.pr4_cli import (
    _add_common_pr4_args,
    _preflight_output_path,
    _read_strict_json_object,
    _reject_private_key_fields,
)

POST_CUTOVER_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "verify-stabilization-hour-bucket",
        "verify-stabilization-period-completion",
        "verify-incident-rollback-result",
        "verify-incident-rollback-receipt",
    }
)

# Names the worker injects itself; `allow_unpinned` is owned by the `--allow-unpinned` flag and never by `--params`.
_POST_CUTOVER_INJECTED_NAMES: Final[frozenset[str]] = frozenset({"store", "signature_verifier", "require_signed", "routing_analyzer"})
_CLI_PARAM_PREFIX: Final[str] = "_cli_"
_SHA256_PREFIXED_RE: Final[re.Pattern[str]] = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def register_post_cutover_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
) -> None:
    """Register the 4 stabilization & incident-rollback verification subcommands onto `sub`."""
    fn = _handle_post_cutover_command if handler is None else handler
    for name in sorted(POST_CUTOVER_CLI_COMMANDS):
        parser = sub.add_parser(name)
        _add_common_pr4_args(parser, with_verifier=False, out_required=False)
        parser.add_argument("--key-registry-snapshot-digest", default=None, help="sha256:<hex> content digest of the trusted key_authorization_registry/v1 snapshot (trust anchor)")
        parser.add_argument("--current-key-state-head-digest", default=None, help="sha256:<hex> content digest of the authenticated current_key_state_head/v1 lineage anchor")
        parser.add_argument("--pre-head-registry-digest", action="append", default=None, help="sha256:<hex> trusted pre-head registry snapshot digest in epoch order 1..head_1-1")
        parser.add_argument(
            "--allow-unpinned", action="store_true",
            help="explicitly allow signed mode without the registry digest and the S16 role pins",
        )
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--require-signed", action="store_true")
        mode.add_argument(
            "--allow-unsigned", action="store_false", dest="require_signed",
            help="explicitly skip signature verification (default: signed-by-default)",
        )
        parser.add_argument("--params", required=True)
        parser.set_defaults(func=fn, require_signed=True, worker_timeout=300 if name == "verify-stabilization-period-completion" else 60)


def _validate_registry_digest(raw: object) -> str | None:
    if raw is None:
        return None
    if type(raw) is not str or not _SHA256_PREFIXED_RE.fullmatch(raw):
        raise ValueError("post_cutover_cli: --key-registry-snapshot-digest expected 'sha256:<64_lowercase_hex>'")
    return raw


def _reject_reserved_params(params: dict[str, Any]) -> None:
    clash = sorted(k for k in params if k in _POST_CUTOVER_INJECTED_NAMES)
    if clash:
        raise ValueError(f"params: worker-injected names forbidden: {clash}")
    cli_owned = sorted(k for k in params if k.startswith(_CLI_PARAM_PREFIX) or k == "allow_unpinned")
    if cli_owned:
        raise ValueError(f"params: CLI-owned names forbidden (use CLI flags): {cli_owned}")


def _build_post_cutover_dispatch(
    args: argparse.Namespace, *, registry_digest: str | None, allow_unpinned: bool, head_digest: str | None = None,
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
        "_cli_allow_unpinned": allow_unpinned,
    }
    return cmd.replace("-", "_"), attached


def _resolve_trust_flags(args: argparse.Namespace) -> tuple[bool, bool, str | None, str | None, list[str] | None]:
    """Signed-by-default; the digest is mandatory when signed unless `--allow-unpinned`, and contradicts unsigned or unpinned mode."""
    require_signed = bool(getattr(args, "require_signed", True))
    allow_unpinned = bool(getattr(args, "allow_unpinned", False))
    digest = _validate_registry_digest(getattr(args, "key_registry_snapshot_digest", None))
    head_digest = _validate_registry_digest(getattr(args, "current_key_state_head_digest", None))
    raw_pre = getattr(args, "pre_head_registry_digest", None)
    pre_digests = None if raw_pre is None else [d for d in (_validate_registry_digest(x) for x in raw_pre) if d is not None]
    if not require_signed and (digest is not None or head_digest is not None or pre_digests):
        raise ValueError("post_cutover_cli: --allow-unsigned contradicts pinned registry/head digest (digest would be ignored)")
    if allow_unpinned and (digest is not None or head_digest is not None or pre_digests):
        raise ValueError("post_cutover_cli: --allow-unpinned contradicts pinned registry/head digest")
    if pre_digests and head_digest is None:
        raise ValueError("post_cutover_cli: --pre-head-registry-digest requires --current-key-state-head-digest")
    if require_signed and digest is None and not allow_unpinned:
        raise ValueError(
            "post_cutover_cli: --key-registry-snapshot-digest required when signed (pass --allow-unpinned to opt out)"
        )
    return require_signed, allow_unpinned, digest, head_digest, pre_digests


def _reject_out_inside_store(out_raw: object, store_root: Path) -> None:
    if out_raw is None:
        return
    store_real = store_root.resolve()
    store_stat = os.stat(store_real)
    raw = Path(str(out_raw))
    cands = (
        raw,
        raw.resolve(),
        raw.parent.resolve() / raw.name,
        Path(os.path.abspath(str(out_raw))),
        Path(os.path.abspath(str(out_raw))).resolve(),
    )
    for cand in cands:
        if cand == store_real or cand.is_relative_to(store_real):
            raise ValueError("post_cutover_cli: --out must not point inside --store-root")
        for cur in (cand, *cand.parents):
            for stat_fn in (os.lstat, os.stat):
                try:
                    st = stat_fn(cur)
                except OSError:
                    continue
                if os.path.samestat(st, store_stat):
                    raise ValueError("post_cutover_cli: --out must not point inside --store-root")


def run_post_cutover_command(args: argparse.Namespace) -> int:
    """Validate inputs, run the isolated S16 worker action, and emit the canonical JCS result."""
    cmd = getattr(args, "command", None)
    if cmd not in POST_CUTOVER_CLI_COMMANDS:
        raise ValueError(f"post_cutover_cli: unsupported command {cmd!r}")
    allow_overwrite = bool(getattr(args, "allow_overwrite", False))
    out_raw = getattr(args, "out", None)
    _preflight_output_path(out_raw, allow_overwrite=allow_overwrite)
    wheel_path = validate_regular_non_symlink_path(args.wheel, expect_dir=False, label="wheel")
    store_root = validate_regular_non_symlink_path(args.store_root, expect_dir=True, label="store_root")
    validate_regular_non_symlink_path(store_root / "sha256", expect_dir=True, label="store_root.sha256")
    _reject_out_inside_store(out_raw, store_root)
    worker_timeout = normalize_worker_timeout(getattr(args, "worker_timeout", 300 if cmd == "verify-stabilization-period-completion" else 60))
    require_signed, allow_unpinned, digest, head_digest, pre_head_digests = _resolve_trust_flags(args)
    allowed_statuses = ("PASS",) if (require_signed and digest is not None and not allow_unpinned) else ("UNANCHORED_DIAGNOSTIC",)
    action, params = _build_post_cutover_dispatch(args, registry_digest=digest, allow_unpinned=allow_unpinned, head_digest=head_digest, pre_head_digests=pre_head_digests)
    result = invoke_pr45_worker(
        wheel_path=wheel_path,
        store_root=store_root,
        action=action,
        params=params,
        worker_timeout=worker_timeout,
        require_signed=require_signed,
        pubkey_raw_base64=None,
        ops_source=WORKER_POST_CUTOVER_OPS_SOURCE,
        allowed_statuses=allowed_statuses,
    )
    return emit_cli_json_result(result, out_path=out_raw, allow_overwrite=allow_overwrite)


def resolve_expected_schema_bundle_digest(
    args: argparse.Namespace,
    params: dict[str, Any],
    label: str,
    *,
    snapshot: Any = None,
    prov_doc: dict[str, Any] | None = None,
) -> str | None:
    """Resolve optional historical schema bundle digest from CLI flags, params, snapshot, or provenance doc."""
    from tools.governance import gov1_wheel

    default: str | None = None
    if snapshot is not None:
        mods = frozenset(k.removeprefix("src/").removesuffix(".py").replace("/", ".").removesuffix(".__init__") for k in snapshot.files if k.startswith("src/smart_ads/") and k.endswith(".py"))
        default = gov1_wheel.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST if mods == gov1_wheel.HISTORICAL_S15_PACKAGED_MODULES else None
    elif prov_doc is not None:
        raw = prov_doc["payload"].get("schema_bundle_digest") if isinstance(prov_doc.get("payload"), dict) else prov_doc.get("schema_bundle_digest")
        default = raw if isinstance(raw, str) else None
    cli_val, param_val = getattr(args, "expected_schema_bundle_digest", None), params.get("expected_schema_bundle_digest")
    if cli_val is not None and param_val is not None and cli_val != param_val:
        raise ValueError(f"{label}: conflicting --expected-schema-bundle-digest and params.expected_schema_bundle_digest")
    resolved = cli_val if cli_val is not None else param_val
    if resolved is not None:
        resolved = gov1_wheel._require_sha256_digest(resolved, f"{label}.expected_schema_bundle_digest")
        if default is not None and resolved != default:
            raise ValueError(f"{label}: expected_schema_bundle_digest conflicts with derived profile")
        return resolved
    return default


def _handle_post_cutover_command(args: argparse.Namespace) -> int:
    try:
        return run_post_cutover_command(args)
    except KeyError as exc:
        print(f"error: missing key {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["POST_CUTOVER_CLI_COMMANDS", "register_post_cutover_subparsers", "run_post_cutover_command"]
