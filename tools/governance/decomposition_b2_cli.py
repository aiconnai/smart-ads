"""CLI subparsers and handlers for Subprojeto 11 (Frente B2: D4 & Stage 4/5)."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from functools import partial
import os
import sys
from typing import Any, Final

from tools.governance.decomposition_d4_builders import (
    build_artifact_contract_inventory,
    build_current_key_state,
    build_current_key_state_head,
    build_d4_trust_anchor_config,
    build_key_state_checkpoint,
    reject_private_key_fields,
)
from tools.governance.decomposition_envelope import (
    build_decomposition_manifest_envelope,
    verify_decomposition_manifest_admission,
)
from tools.governance.decomposition_fs import (
    NoFollowStore,
    check_jcs_safe_ints,
    emit_b2_cli_json_result,
    make_clock_provider,
    preflight_b2_out,
    read_regular_file_nofollow_bytes,
    retained_protected_dir_fds,
    validate_dir_nofollow,
)
from tools.governance.decomposition_head import (
    build_decomposition_head_envelope,
    verify_decomposition_head,
)
from tools.governance.decomposition_local_runtime import (
    B2InstallationPins,
    LocalFileProtectedRuntime,
    advance_d4_key_state,
    init_local_d4_runtime,
)
from tools.governance.decomposition_runtime import ProtectedRuntime
from tools.governance.decomposition_scope import resolve_scope
from tools.governance.jcs import loads_strict

B2_CLI_COMMANDS: Final[frozenset[str]] = frozenset(
    {
        "build-d4-trust-anchor-config",
        "build-d4-bootstrap-envelope",
        "init-local-d4-runtime",
        "advance-d4-key-state",
        "build-decomposition-manifest-envelope",
        "verify-decomposition-admission",
        "build-decomposition-head",
        "verify-decomposition-head",
    }
)


_CLOCK_ATTRS: Final[tuple[str, ...]] = ("clock_provider", "clock_lower_utc", "clock_upper_utc", "max_clock_skew_seconds")


def _read_json_obj(raw_path: str, *, label: str) -> dict[str, Any]:
    raw = read_regular_file_nofollow_bytes(raw_path, label=label)
    parsed = loads_strict(raw.decode("utf-8"))
    if type(parsed) is not dict:
        raise ValueError(f"{label}: expected JSON object at {raw_path}")
    check_jcs_safe_ints(parsed, label=label)
    reject_private_key_fields(parsed, label=label)
    return parsed


def _read_non_symlink_bytes(raw_path: str, *, label: str) -> bytes:
    return read_regular_file_nofollow_bytes(raw_path, label=label)


def _resolve_cli_clock(
    args: argparse.Namespace, *, required: bool
) -> tuple[Callable[[], Any], str]:
    provider = getattr(args, "clock_provider", None)
    lower = getattr(args, "clock_lower_utc", None)
    upper = getattr(args, "clock_upper_utc", None)
    raw_skew = getattr(args, "max_clock_skew_seconds", None)
    if provider == "system-utc":
        if lower is not None or upper is not None:
            raise ValueError("clock: system-utc mode forbids --clock-lower-utc/--clock-upper-utc")
        skew = 0 if raw_skew is None else raw_skew
        return make_clock_provider(clock_mode="system-utc", max_clock_skew_seconds=skew)
    if provider == "fixture" or lower is not None or upper is not None:
        if raw_skew is not None:
            raise ValueError("clock: --max-clock-skew-seconds is forbidden in fixture clock mode")
        return make_clock_provider(clock_mode="fixture", lower_utc=lower, upper_utc=upper)
    if required:
        raise ValueError(
            "clock: --clock-lower-utc and --clock-upper-utc (or --clock-provider system-utc) are required"
        )
    skew = 0 if raw_skew is None else raw_skew
    return make_clock_provider(clock_mode="system-utc", max_clock_skew_seconds=skew)


def _add_clock_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--clock-provider", choices=("fixture", "system-utc"), default=None)
    parser.add_argument("--clock-lower-utc", default=None)
    parser.add_argument("--clock-upper-utc", default=None)
    parser.add_argument("--max-clock-skew-seconds", type=int, default=None)


def _cmd_build_d4_trust_anchor_config(args: argparse.Namespace) -> int:
    allow_overwrite = bool(args.allow_overwrite)
    preflight_b2_out(args.out, allow_overwrite=allow_overwrite)
    params = _read_json_obj(args.params, label="params")
    adr_bytes = _read_non_symlink_bytes(args.adr, label="adr")
    cfg = build_d4_trust_anchor_config(params, adr_bytes=adr_bytes)
    return emit_b2_cli_json_result(cfg, out_path=args.out, allow_overwrite=allow_overwrite)


def _cmd_build_d4_bootstrap_envelope(args: argparse.Namespace) -> int:
    allow_overwrite = bool(args.allow_overwrite)
    with retained_protected_dir_fds(store_root=args.store_root) as pfds:
        preflight_b2_out(args.out, allow_overwrite=allow_overwrite, store_root=args.store_root, protected_dir_fds=pfds)
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root"))
        try:
            params = _read_json_obj(args.params, label="params")
            adr_bytes = _read_non_symlink_bytes(args.adr, label="adr") if args.adr is not None else None
            if args.kind == "inventory": env = build_artifact_contract_inventory(params, store=store, adr_bytes=adr_bytes)
            elif args.kind == "checkpoint": env = build_key_state_checkpoint(params)
            elif args.kind == "key-state": env = build_current_key_state(params, store=store)
            else: env = build_current_key_state_head(params, store=store)
        finally:
            store.close()
        return emit_b2_cli_json_result(
            env, out_path=args.out, allow_overwrite=allow_overwrite,
            store_root=args.store_root, protected_dir_fds=pfds,
        )


def _cmd_init_local_d4_runtime(args: argparse.Namespace) -> int:
    with retained_protected_dir_fds(store_root=args.store_root, runtime_state_dir=args.runtime_state_dir) as pfds:
        preflight_b2_out(
            args.out, allow_overwrite=False, store_root=args.store_root,
            runtime_state_dir=args.runtime_state_dir, protected_dir_fds=pfds,
        )
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root"))
        try:
            pins = B2InstallationPins.from_json_file(args.pins)
            cfg = _read_json_obj(args.config, label="config")
            adr_bytes = _read_non_symlink_bytes(args.adr, label="adr")
            ckpt_loc = _read_json_obj(args.checkpoint_locator, label="checkpoint_locator")
            head_loc = _read_json_obj(args.head_locator, label="head_locator")
            clock_fn, clock_mode = _resolve_cli_clock(args, required=False)
            res = init_local_d4_runtime(
                runtime_state_dir=args.runtime_state_dir, store=store, pins=pins, config=cfg,
                adr_bytes=adr_bytes, checkpoint_locator=ckpt_loc, head_locator=head_loc,
                clock_provider=clock_fn, clock_mode=clock_mode,
                pre_bootstrap_floor=bool(args.pre_bootstrap_floor),
                upgrade_v1=bool(getattr(args, "upgrade_v1_state", False)),
            )
        finally:
            store.close()
        return emit_b2_cli_json_result(
            res, out_path=args.out, allow_overwrite=False,
            store_root=args.store_root, runtime_state_dir=args.runtime_state_dir, protected_dir_fds=pfds,
        )


def _cmd_advance_d4_key_state(args: argparse.Namespace) -> int:
    allow_overwrite = bool(args.allow_overwrite)
    with retained_protected_dir_fds(store_root=args.store_root, runtime_state_dir=args.runtime_state_dir) as pfds:
        preflight_b2_out(
            args.out, allow_overwrite=allow_overwrite,
            store_root=args.store_root, runtime_state_dir=args.runtime_state_dir, protected_dir_fds=pfds,
        )
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root"))
        try:
            pins = B2InstallationPins.from_json_file(args.pins)
            adr_bytes = _read_non_symlink_bytes(args.adr, label="adr")
            ckpt_loc = _read_json_obj(args.checkpoint_locator, label="checkpoint_locator")
            head_loc = _read_json_obj(args.head_locator, label="head_locator")
            clock_fn, clock_mode = _resolve_cli_clock(args, required=True)
            res = advance_d4_key_state(
                runtime_state_dir=args.runtime_state_dir, store=store, pins=pins, adr_bytes=adr_bytes,
                checkpoint_locator=ckpt_loc, head_locator=head_loc,
                clock_provider=clock_fn, clock_mode=clock_mode,
            )
        finally:
            store.close()
        return emit_b2_cli_json_result(
            res, out_path=args.out, allow_overwrite=allow_overwrite,
            store_root=args.store_root, runtime_state_dir=args.runtime_state_dir, protected_dir_fds=pfds,
        )


def _cmd_build_decomposition_manifest_envelope(args: argparse.Namespace) -> int:
    allow_overwrite, allow_synthetic = bool(args.allow_overwrite), bool(args.allow_synthetic_dispositions)
    with retained_protected_dir_fds(store_root=args.store_root) as pfds:
        preflight_b2_out(args.out, allow_overwrite=allow_overwrite, store_root=args.store_root, protected_dir_fds=pfds)
        source = resolve_scope(validate_dir_nofollow(args.legacy_repo, label="legacy_repo"))
        params = _read_json_obj(args.params, label="params")
        reg_loc = _read_json_obj(args.registry_locator, label="registry_locator")
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root")) if args.store_root is not None else None
        try:
            sup_loc = (
                _read_json_obj(args.supersedes_manifest_locator, label="supersedes_manifest_locator")
                if args.supersedes_manifest_locator is not None else None
            )
            env = build_decomposition_manifest_envelope(
                source, params, generated_at=args.generated_at, signer_key_id=args.signer_key_id,
                registry_locator=reg_loc, store=store, supersedes_manifest_locator=sup_loc,
                correction_reason=args.correction_reason, allow_synthetic_dispositions=allow_synthetic,
            )
        finally:
            if store is not None: store.close()
        mode_label = "synthetic_non_authoritative" if allow_synthetic else "ratified"
        return emit_b2_cli_json_result(
            env, out_path=args.out, allow_overwrite=allow_overwrite, store_root=args.store_root,
            protected_dir_fds=pfds, extra_meta={"dispositions_mode": mode_label},
        )


def _select_protected_runtime(
    args: argparse.Namespace, pins: B2InstallationPins, injected: ProtectedRuntime | None
) -> tuple[ProtectedRuntime, LocalFileProtectedRuntime | None]:
    """Return `(runtime, owned)`: an injected runtime brings its own state and clock and is never closed here."""
    if injected is not None:
        _reject_local_runtime_flags(args)
        return injected, None
    clock_fn, clock_mode = _resolve_cli_clock(args, required=True)
    owned = LocalFileProtectedRuntime(args.runtime_state_dir, pins, clock_provider=clock_fn, clock_mode=clock_mode)
    return owned, owned


def _reject_local_runtime_flags(args: argparse.Namespace) -> None:
    given = [attr for attr in ("runtime_state_dir", *_CLOCK_ATTRS) if getattr(args, attr, None) is not None]
    if given:
        raise ValueError(f"injected runtime: local state/clock flags are forbidden: {given}")


@contextmanager
def _guarded_verification_out(
    args: argparse.Namespace, runtime: ProtectedRuntime | None
) -> Iterator[Callable[[Mapping[str, Any]], int]]:
    """Keep `--out` outside the store and the runtime state, local or injected; yield the emitter under that guard.

    An injected runtime backed by files declares its directory as `runtime_state_dir`. The path must still name the
    directory the runtime holds open (`state_dir_id`), otherwise the guard could protect the wrong one.
    """
    state_dir = args.runtime_state_dir if runtime is None else getattr(runtime, "runtime_state_dir", None)
    with retained_protected_dir_fds(store_root=args.store_root, runtime_state_dir=state_dir) as pfds:
        if runtime is not None and state_dir is not None and args.out is not None:
            if (state_fd := pfds.get("runtime_state_dir")) is None:
                raise ValueError("out: injected runtime state directory is missing; refusing to write")
            st = os.fstat(state_fd)
            if getattr(runtime, "state_dir_id", (st.st_dev, st.st_ino)) != (st.st_dev, st.st_ino):
                raise ValueError("out: injected runtime state directory was replaced; refusing to write")
        allow_overwrite = bool(args.allow_overwrite)
        preflight_b2_out(
            args.out, allow_overwrite=allow_overwrite,
            store_root=args.store_root, runtime_state_dir=state_dir, protected_dir_fds=pfds,
        )
        yield lambda res: emit_b2_cli_json_result(
            res, out_path=args.out, allow_overwrite=allow_overwrite,
            store_root=args.store_root, runtime_state_dir=state_dir, protected_dir_fds=pfds,
        )


def _cmd_verify_decomposition_admission(args: argparse.Namespace, *, runtime: ProtectedRuntime | None = None) -> int:
    if runtime is not None: _reject_local_runtime_flags(args)
    with _guarded_verification_out(args, runtime) as emit:
        source = resolve_scope(validate_dir_nofollow(args.legacy_repo, label="legacy_repo"))
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root"))
        owned: LocalFileProtectedRuntime | None = None
        try:
            pins = B2InstallationPins.from_json_file(args.pins)
            adr_bytes = _read_non_symlink_bytes(args.adr, label="adr")
            inv_loc = _read_json_obj(args.inventory_locator, label="inventory_locator")
            man_loc = _read_json_obj(args.manifest_locator, label="manifest_locator")
            active, owned = _select_protected_runtime(args, pins, runtime)
            res = verify_decomposition_manifest_admission(
                runtime=active, pins=pins, store=store, source=source, adr_bytes=adr_bytes,
                inventory_locator=inv_loc, manifest_locator=man_loc,
                allow_synthetic_dispositions=bool(args.allow_synthetic_dispositions),
            )
        finally:
            if owned is not None: owned.close()
            store.close()
        return emit(res)


def _cmd_build_decomposition_head(args: argparse.Namespace) -> int:
    allow_overwrite = bool(args.allow_overwrite)
    with retained_protected_dir_fds(store_root=args.store_root) as pfds:
        preflight_b2_out(args.out, allow_overwrite=allow_overwrite, store_root=args.store_root, protected_dir_fds=pfds)
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root"))
        try:
            act_loc = _read_json_obj(args.active_manifest_locator, label="active_manifest_locator")
            reg_loc = _read_json_obj(args.registry_locator, label="registry_locator")
            prev_loc = (
                _read_json_obj(args.previous_head_locator, label="previous_head_locator")
                if args.previous_head_locator is not None else None
            )
            env = build_decomposition_head_envelope(
                store, active_manifest_locator=act_loc, updated_at_utc=args.updated_at_utc,
                update_kind=args.update_kind, signer_key_id=args.signer_key_id,
                registry_locator=reg_loc, previous_head_locator=prev_loc,
            )
        finally:
            store.close()
        return emit_b2_cli_json_result(
            env, out_path=args.out, allow_overwrite=allow_overwrite, store_root=args.store_root, protected_dir_fds=pfds
        )


def _resolve_d4_tip_runtime_args(
    args: argparse.Namespace, *, runtime: ProtectedRuntime | None = None
) -> tuple[ProtectedRuntime, LocalFileProtectedRuntime | None, B2InstallationPins, bytes, dict[str, Any]]:
    """Resolve the d4-tip inputs; the caller closes only the second item (the locally opened runtime, if any)."""
    for flag, val in (
        *((("--runtime-state-dir", args.runtime_state_dir),) if runtime is None else ()),
        ("--pins", args.pins),
        ("--adr", args.adr),
        ("--inventory-locator", args.inventory_locator),
        ("--legacy-repo", args.legacy_repo),
    ):
        if val is None:
            raise ValueError(f"verify-decomposition-head: --mode d4-tip requires {flag}")
    pins = B2InstallationPins.from_json_file(args.pins)
    adr_bytes = _read_non_symlink_bytes(args.adr, label="adr")
    inv_loc = _read_json_obj(args.inventory_locator, label="inventory_locator")
    active, owned = _select_protected_runtime(args, pins, runtime)
    return active, owned, pins, adr_bytes, inv_loc


def _cmd_verify_decomposition_head(args: argparse.Namespace, *, runtime: ProtectedRuntime | None = None) -> int:
    if runtime is not None:
        _reject_local_runtime_flags(args)
        if args.mode != "d4-tip": raise ValueError("verify-decomposition-head: injected runtime requires --mode d4-tip")
    with _guarded_verification_out(args, runtime) as emit:
        store = NoFollowStore(validate_dir_nofollow(args.store_root, label="store_root"))
        active: ProtectedRuntime | None = None
        owned: LocalFileProtectedRuntime | None = None
        try:
            head_loc = _read_json_obj(args.head_locator, label="head_locator")
            exp_loc = (
                _read_json_obj(args.expected_active_head_locator, label="expected_active_head_locator")
                if args.expected_active_head_locator is not None else None
            )
            source = resolve_scope(validate_dir_nofollow(args.legacy_repo, label="legacy_repo")) if args.legacy_repo is not None else None
            pins, adr_bytes, inv_loc = None, None, None
            if args.mode == "d4-tip":
                active, owned, pins, adr_bytes, inv_loc = _resolve_d4_tip_runtime_args(args, runtime=runtime)
            elif any(
                getattr(args, attr, None) is not None
                for attr in ("runtime_state_dir", "pins", "inventory_locator", *_CLOCK_ATTRS)
            ):
                raise ValueError("verify-decomposition-head: runtime/clock flags require --mode d4-tip")
            res = verify_decomposition_head(
                mode=args.mode, store=store, head_locator=head_loc,
                expected_active_head_locator=exp_loc, pubkey_raw_base64=args.pubkey_raw_base64,
                source=source, runtime=active, pins=pins, adr_bytes=adr_bytes,
                inventory_locator=inv_loc, advance_cas=bool(args.advance_cas),
                allow_synthetic_dispositions=bool(args.allow_synthetic_dispositions),
            )
        finally:
            if owned is not None: owned.close()
            store.close()
        return emit(res)


_HANDLERS: Final[Mapping[str, Callable[[argparse.Namespace], int]]] = {
    "build-d4-trust-anchor-config": _cmd_build_d4_trust_anchor_config,
    "build-d4-bootstrap-envelope": _cmd_build_d4_bootstrap_envelope,
    "init-local-d4-runtime": _cmd_init_local_d4_runtime,
    "advance-d4-key-state": _cmd_advance_d4_key_state,
    "build-decomposition-manifest-envelope": _cmd_build_decomposition_manifest_envelope,
    "verify-decomposition-admission": _cmd_verify_decomposition_admission,
    "build-decomposition-head": _cmd_build_decomposition_head,
    "verify-decomposition-head": _cmd_verify_decomposition_head,
}


# Commands that only verify against the protected runtime; init/advance own local state and never take an injected one.
_RUNTIME_HANDLERS: Final[Mapping[str, Callable[..., int]]] = {
    "verify-decomposition-admission": _cmd_verify_decomposition_admission,
    "verify-decomposition-head": _cmd_verify_decomposition_head,
}


def run_b2_command(args: argparse.Namespace, *, runtime: ProtectedRuntime | None = None) -> int:
    """Dispatch a validated B2 governance CLI command.

    `runtime` injects the caller's verified `ProtectedRuntime` (for example the PostgreSQL adapter) into the two
    verification commands: no local runtime state is opened and the caller keeps ownership. A file-backed runtime must
    expose its directory as `runtime_state_dir`, which `--out` may never reach. Without injection the commands use
    `LocalFileProtectedRuntime` over `--runtime-state-dir`, as before.
    """
    cmd = getattr(args, "command", None)
    handler = _HANDLERS.get(str(cmd))
    if handler is None:
        raise ValueError(f"decomposition_b2_cli: unsupported command {cmd!r}")
    if runtime is None:
        return handler(args)
    if cmd not in _RUNTIME_HANDLERS:
        raise ValueError(f"decomposition_b2_cli: {cmd} does not accept an injected runtime")
    return _RUNTIME_HANDLERS[str(cmd)](args, runtime=runtime)


def _handle_b2_command(args: argparse.Namespace, *, runtime: ProtectedRuntime | None = None) -> int:
    try:
        return run_b2_command(args, runtime=runtime)
    except (KeyError, OSError, TypeError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _register_d4_subparsers(
    sub: argparse._SubParsersAction[Any], fn: Callable[[argparse.Namespace], int]
) -> None:
    p_cfg = sub.add_parser("build-d4-trust-anchor-config")
    p_cfg.add_argument("--params", required=True)
    p_cfg.add_argument("--adr", required=True)
    p_cfg.add_argument("--out", required=True)
    p_cfg.add_argument("--allow-overwrite", action="store_true")
    p_cfg.set_defaults(func=fn)

    p_boot = sub.add_parser("build-d4-bootstrap-envelope")
    p_boot.add_argument("--kind", required=True, choices=("inventory", "checkpoint", "key-state", "key-state-head"))
    p_boot.add_argument("--params", required=True)
    p_boot.add_argument("--store-root", required=True)
    p_boot.add_argument("--adr", default=None)
    p_boot.add_argument("--out", required=True)
    p_boot.add_argument("--allow-overwrite", action="store_true")
    p_boot.set_defaults(func=fn)

    p_init = sub.add_parser("init-local-d4-runtime")
    for flag in ("--runtime-state-dir", "--store-root", "--pins", "--config", "--adr", "--checkpoint-locator", "--head-locator"):
        p_init.add_argument(flag, required=True)
    _add_clock_args(p_init)
    p_init.add_argument("--pre-bootstrap-floor", action="store_true")
    p_init.add_argument("--upgrade-v1-state", action="store_true")
    p_init.add_argument("--out", default=None)
    p_init.set_defaults(func=fn)

    p_adv = sub.add_parser("advance-d4-key-state")
    for flag in ("--runtime-state-dir", "--store-root", "--pins", "--adr", "--checkpoint-locator", "--head-locator"):
        p_adv.add_argument(flag, required=True)
    _add_clock_args(p_adv)
    p_adv.add_argument("--out", default=None)
    p_adv.add_argument("--allow-overwrite", action="store_true")
    p_adv.set_defaults(func=fn)


def _register_stage4_5_subparsers(
    sub: argparse._SubParsersAction[Any], fn: Callable[[argparse.Namespace], int], *, local_runtime: bool = True
) -> None:
    p_man = sub.add_parser("build-decomposition-manifest-envelope")
    for flag in ("--legacy-repo", "--params", "--generated-at", "--signer-key-id", "--registry-locator", "--out"):
        p_man.add_argument(flag, required=True)
    p_man.add_argument("--store-root", default=None)
    p_man.add_argument("--supersedes-manifest-locator", default=None)
    p_man.add_argument("--correction-reason", default=None)
    p_man.add_argument("--allow-synthetic-dispositions", action="store_true")
    p_man.add_argument("--allow-overwrite", action="store_true")
    p_man.set_defaults(func=fn)

    p_adm = sub.add_parser("verify-decomposition-admission")
    for flag in ("--legacy-repo", "--store-root", "--pins", "--adr", "--inventory-locator", "--manifest-locator"):
        p_adm.add_argument(flag, required=True)
    p_adm.add_argument("--runtime-state-dir", required=local_runtime, default=None)
    _add_clock_args(p_adm)
    p_adm.add_argument("--allow-synthetic-dispositions", action="store_true")
    p_adm.add_argument("--out", default=None)
    p_adm.add_argument("--allow-overwrite", action="store_true")
    p_adm.set_defaults(func=fn)

    p_bh = sub.add_parser("build-decomposition-head")
    for flag in ("--store-root", "--active-manifest-locator", "--updated-at-utc", "--update-kind", "--signer-key-id", "--registry-locator", "--out"):
        p_bh.add_argument(flag, required=True)
    p_bh.add_argument("--previous-head-locator", default=None)
    p_bh.add_argument("--allow-overwrite", action="store_true")
    p_bh.set_defaults(func=fn)


def _register_verify_head_subparser(
    sub: argparse._SubParsersAction[Any], fn: Callable[[argparse.Namespace], int]
) -> None:
    p_vh = sub.add_parser("verify-decomposition-head")
    p_vh.add_argument("--mode", required=True, choices=("signature", "chain", "d4-tip"))
    p_vh.add_argument("--store-root", required=True)
    p_vh.add_argument("--head-locator", required=True)
    for flag in ("--expected-active-head-locator", "--pubkey-raw-base64", "--legacy-repo", "--pins", "--runtime-state-dir", "--adr", "--inventory-locator"):
        p_vh.add_argument(flag, default=None)
    _add_clock_args(p_vh)
    p_vh.add_argument("--advance-cas", action="store_true")
    p_vh.add_argument("--allow-synthetic-dispositions", action="store_true")
    p_vh.add_argument("--out", default=None)
    p_vh.add_argument("--allow-overwrite", action="store_true")
    p_vh.set_defaults(func=fn)


def register_b2_subparsers(
    sub: argparse._SubParsersAction[Any],
    handler: Callable[[argparse.Namespace], int] | None = None,
    *,
    runtime: ProtectedRuntime | None = None,
) -> None:
    """Register the 8 Subprojeto 11 (B2) operational subcommands onto `sub`, optionally over an injected runtime."""
    if handler is not None and runtime is not None:
        raise ValueError("register_b2_subparsers: pass either handler or runtime, not both")
    default = _handle_b2_command if runtime is None else partial(_handle_b2_command, runtime=runtime)
    fn = default if handler is None else handler
    _register_d4_subparsers(sub, fn)
    _register_stage4_5_subparsers(sub, fn, local_runtime=runtime is None)
    _register_verify_head_subparser(sub, fn)


__all__ = ["B2_CLI_COMMANDS", "register_b2_subparsers", "run_b2_command"]
