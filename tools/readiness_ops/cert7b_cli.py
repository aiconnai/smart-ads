"""Offline builder, verifier, and CLI for Gate 3 selection drafts and 7B records (NON-PRODUCTION)."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
import sys
from typing import Any, Final

from smart_ads.contracts.gate3 import MAXIMUM_AGE_SECONDS, SELECTION_RECEIPT_SCHEMA, Gate3SelectionReceipt
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ResolvedGate3SelectionState
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA
from smart_ads.reconciliation.bundle_record import Certification7BRecord
from smart_ads.reconciliation.bundle_verify import verify_certification_7b_record
from tools.governance.decomposition_fs import (
    atomic_write_b2_json_out,
    read_regular_file_nofollow_bytes,
    validate_dir_nofollow,
)

_MAX_PARAMS_BYTES: Final[int] = 4 * 1024 * 1024
_FORBIDDEN_KEY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "private_key",
        "private_key_pem",
        "private_key_base64",
        "private_key_path",
        "priv_pem",
        "signing_key",
        "signer_key_pem",
        "secret_key",
    }
)


def _reject_private_keys(obj: Any) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            low = str(k).lower()
            if low in _FORBIDDEN_KEY_NAMES or "private_key" in low or "secret_key" in low:
                raise ClosedValidationError(f"cert7b_cli: forbidden key field {k!r}")
            _reject_private_keys(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _reject_private_keys(item)
    elif isinstance(obj, str) and "PRIVATE KEY" in obj and "BEGIN " in obj:
        raise ClosedValidationError("cert7b_cli: forbidden private key material")


def build_gate3_selection_draft(params: Mapping[str, Any]) -> dict[str, Any]:
    """Build an unsigned ``smart_ads/gate3_selection_receipt/v1`` 19-member envelope."""
    if not isinstance(params, Mapping):
        raise ClosedValidationError("cert7b_cli: params must be Mapping")
    _reject_private_keys(params)
    if "$schema" in params and params["$schema"] != SELECTION_RECEIPT_SCHEMA:
        raise ClosedValidationError("cert7b_cli: unexpected $schema")
    if "integrity" in params:
        raise ClosedValidationError("cert7b_cli: unsigned draft cannot include integrity")
    body = dict(params)
    body["$schema"] = SELECTION_RECEIPT_SCHEMA
    body.setdefault("selection_status", "selected")
    body.setdefault("maximum_age_seconds", MAXIMUM_AGE_SECONDS)
    receipt = Gate3SelectionReceipt.from_dict(body, require_signed=False)
    return receipt.to_dict()


def build_and_verify_7b_record(
    *,
    record_payload: Mapping[str, Any],
    verify_args: Mapping[str, Any],
    gate3_selection: ResolvedGate3SelectionState,
    signer: Callable[[str, Mapping[str, Any]], P1Integrity] | None = None,
    require_signed: bool = False,
) -> tuple[Certification7BRecord, ArtifactLocator]:
    """Parse (optionally sign via injected port) and run full ``verify_certification_7b_record``."""
    if not isinstance(record_payload, Mapping) or not isinstance(verify_args, Mapping):
        raise ClosedValidationError("cert7b_cli: record_payload and verify_args must be Mapping")
    _reject_private_keys(record_payload)
    body = dict(record_payload)
    if signer is not None:
        if not callable(signer):
            raise ClosedValidationError("cert7b_cli: signer must be callable or None")
        if "integrity" in body:
            raise ClosedValidationError("cert7b_cli: integrity already present when signer provided")
        integ = signer(CERTIFICATION_7B_RECORD_SCHEMA, body)
        if type(integ) is not P1Integrity or integ.content_digest is None or integ.signature_base64 is None:
            raise ClosedValidationError("cert7b_cli: signer must return signed P1Integrity")
        body["integrity"] = integ.to_dict()
    record = Certification7BRecord.from_dict(body, require_signed=require_signed)
    args = dict(verify_args)
    args["gate3_selection"] = gate3_selection
    try:
        verify_certification_7b_record(record, **args, require_signed=require_signed)
    except ClosedValidationError:
        raise
    except (TypeError, KeyError, ValueError) as exc:
        raise ClosedValidationError(f"cert7b_cli: invalid verification args ({exc})") from None
    return record, ArtifactLocator.for_canonical_bytes(CERTIFICATION_7B_RECORD_SCHEMA, canonicalize_jcs(record.to_dict()))


def _read_regular_json_object(path_str: str) -> dict[str, Any]:
    try:
        path = Path(path_str)
        validate_dir_nofollow(path.parent, label="params.parent")
        if path.is_symlink() or path.lstat().st_size > _MAX_PARAMS_BYTES:
            raise ClosedValidationError("cert7b_cli: params must be regular file <= 4 MiB")
        raw = read_regular_file_nofollow_bytes(path_str, label="params")
    except ClosedValidationError:
        raise
    except (ValueError, OSError) as exc:
        raise ClosedValidationError(
            f"cert7b_cli: --params must be a readable regular file with no symlink in its path ({type(exc).__name__})") from None
    if len(raw) > _MAX_PARAMS_BYTES:
        raise ClosedValidationError("cert7b_cli: params file exceeds 4 MiB limit")
    parsed = loads_strict_json(raw)
    if type(parsed) is not dict:
        raise ClosedValidationError("cert7b_cli: params must decode to JSON object")
    _reject_private_keys(parsed)
    return parsed


def _write_result_doc(doc: Mapping[str, Any], *, out_path: str | None, allow_overwrite: bool) -> int:
    if out_path is None:
        sys.stdout.write(canonicalize_jcs(doc).decode("utf-8") + "\n")
        return 0
    try:
        atomic_write_b2_json_out(out_path, doc, allow_overwrite=allow_overwrite)
    except (ValueError, OSError, UnicodeError) as exc:
        raise ClosedValidationError(
            "cert7b_cli: cannot write --out; it must be a file path with no symlink, and an existing file needs"
            f" --allow-overwrite ({type(exc).__name__})") from None
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="smart-ads-cert7b")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("build-gate3-selection", "validate-7b-shape", "verify-7b-full"):
        p = sub.add_parser(name)
        p.add_argument("--params", required=True)
        p.add_argument("--out", default=None)
        p.add_argument("--allow-overwrite", action="store_true")
        if name == "verify-7b-full":
            p.add_argument("--store", required=True, help="read-only content-addressed cell object store directory")
    return parser


def _run_command(args: argparse.Namespace, params: dict[str, Any]) -> dict[str, Any]:
    if args.command == "build-gate3-selection":
        return build_gate3_selection_draft(params)
    if args.command == "verify-7b-full":
        # Lazy: cert7b_external_verify imports build_and_verify_7b_record from this module.
        from tools.readiness_ops.cert7b_external_verify import run_full_verification_cli

        return run_full_verification_cli(params, store_dir=args.store)
    rec = Certification7BRecord.from_dict(params, require_signed=False)
    loc = ArtifactLocator.for_canonical_bytes(CERTIFICATION_7B_RECORD_SCHEMA, canonicalize_jcs(rec.to_dict()))
    return {
        "status": "shape_only_not_full_7b_verification",
        "effect_authorized": False,
        "record_locator": loc.to_dict(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint: Gate 3 drafts, 7B shape validation, and full external 7B verification (``verify-7b-full``)."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        params = _read_regular_json_object(args.params)
        doc = _run_command(args, params)
        return _write_result_doc(doc, out_path=args.out, allow_overwrite=bool(args.allow_overwrite))
    except ClosedValidationError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except (ValueError, OSError) as exc:  # filesystem and codec errors can quote absolute paths
        sys.stderr.write(f"error: cert7b_cli: {args.command} failed ({type(exc).__name__})\n")
        return 2
