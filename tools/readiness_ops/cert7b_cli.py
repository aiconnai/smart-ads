"""Offline builder, verifier, and CLI for Gate 3 selection drafts and 7B records (NON-PRODUCTION)."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
import sys
from typing import Any, Final

from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ResolvedGate3SelectionState
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA, GATE3_SELECTION_SCHEMA
from smart_ads.reconciliation.bundle_executions import Gate3CertificationFingerprint
from smart_ads.reconciliation.bundle_record import Certification7BRecord
from smart_ads.reconciliation.bundle_verify import verify_certification_7b_record

_FORBIDDEN_KEY_FIELDS: Final[frozenset[str]] = frozenset(
    {"private_key", "private_key_pem", "private_key_base64", "private_key_path", "signing_key", "secret_key"}
)


def _reject_private_keys(obj: Any) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k) in _FORBIDDEN_KEY_FIELDS:
                raise ClosedValidationError(f"cert7b_cli: forbidden key field {k!r}")
            _reject_private_keys(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _reject_private_keys(item)


def build_gate3_selection_draft(params: Mapping[str, Any]) -> dict[str, Any]:
    """Build an unsigned ``smart_ads/gate3_selection_receipt/v1`` draft (requires offline human signature)."""
    if not isinstance(params, Mapping):
        raise ClosedValidationError("cert7b_cli: params must be Mapping")
    _reject_private_keys(params)
    fp = Gate3CertificationFingerprint.from_dict(params.get("certification_fingerprint"))
    run_loc = ArtifactLocator.from_dict(
        params.get("migration_run_context_locator"),
        expected_type="smart_ads/migration_run_context/v1",
    )
    reg_loc = ArtifactLocator.from_dict(
        params.get("registry_snapshot_locator"),
        expected_type="smart_ads/private_registry_snapshot/v1",
    )
    role = params.get("selection_role")
    if role not in {"certification", "operational_renewal"}:
        raise ClosedValidationError("cert7b_cli: invalid selection_role")
    payload: dict[str, Any] = {
        "$schema": GATE3_SELECTION_SCHEMA,
        "selection_role": role,
        "authorized_certification_scope": fp.authorized_certification_scope,
        "migration_run_context_locator": run_loc.to_dict(),
        "registry_snapshot_locator": reg_loc.to_dict(),
        "certification_fingerprint": fp.to_dict(),
        "effect_authorized": False,
        "status": "draft_requires_offline_human_signature",
    }
    return payload


def build_and_verify_7b_record(
    *,
    record_payload: Mapping[str, Any],
    verify_args: Mapping[str, Any],
    gate3_selection: ResolvedGate3SelectionState,
    signer: Callable[[str, Mapping[str, Any]], P1Integrity] | None = None,
    require_signed: bool = False,
) -> tuple[Certification7BRecord, ArtifactLocator]:
    """Parse (optionally sign via injected port) and run full ``verify_certification_7b_record``."""
    _reject_private_keys(record_payload)
    body = dict(record_payload)
    if signer is not None:
        if not callable(signer):
            raise ClosedValidationError("cert7b_cli: signer must be callable or None")
        body["integrity"] = signer(CERTIFICATION_7B_RECORD_SCHEMA, body).to_dict()
    record = Certification7BRecord.from_dict(body, require_signed=require_signed)
    args = dict(verify_args)
    args["gate3_selection"] = gate3_selection
    verify_certification_7b_record(record, **args, require_signed=require_signed)
    return record, ArtifactLocator.for_canonical_bytes(CERTIFICATION_7B_RECORD_SCHEMA, canonicalize_jcs(record.to_dict()))


def _read_regular_json_object(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    if path.is_symlink() or not path.is_file():
        raise ClosedValidationError("cert7b_cli: params path must be non-symlink regular file")
    parsed = loads_strict_json(path.read_bytes())
    if type(parsed) is not dict:
        raise ClosedValidationError("cert7b_cli: params must decode to JSON object")
    _reject_private_keys(parsed)
    return parsed


def _write_result_bytes(data: bytes, *, out_path: str | None, allow_overwrite: bool) -> int:
    if out_path is None:
        sys.stdout.write(data.decode("utf-8") + "\n")
        return 0
    out = Path(out_path)
    if out.is_symlink():
        raise ClosedValidationError("cert7b_cli: out path cannot be symlink")
    if out.exists() and not allow_overwrite:
        raise ClosedValidationError("cert7b_cli: out file already exists without --allow-overwrite")
    out.write_bytes(data + b"\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for offline Gate 3 draft and 7B record validation."""
    parser = argparse.ArgumentParser(prog="smart-ads-cert7b")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("build-gate3-draft", "verify-7b-draft"):
        p = sub.add_parser(name)
        p.add_argument("--params", required=True)
        p.add_argument("--out", default=None)
        p.add_argument("--allow-overwrite", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        params = _read_regular_json_object(args.params)
        if args.command == "build-gate3-draft":
            doc = build_gate3_selection_draft(params)
        else:
            rec = Certification7BRecord.from_dict(params, require_signed=False)
            loc = ArtifactLocator.for_canonical_bytes(CERTIFICATION_7B_RECORD_SCHEMA, canonicalize_jcs(rec.to_dict()))
            doc = {"status": "draft_schema_verified", "effect_authorized": False, "record_locator": loc.to_dict()}
        return _write_result_bytes(canonicalize_jcs(doc), out_path=args.out, allow_overwrite=bool(args.allow_overwrite))
    except ClosedValidationError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
