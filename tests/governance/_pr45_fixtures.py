"""Hermetic fixtures for isolated PR 4 / PR 5 wheel-worker governance tests."""
from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
import copy
import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any
import zipfile

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from tools.governance import gov1_wheel, p1
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

REPO_ROOT = Path(__file__).resolve().parents[2]
RECEIPT_SCHEMAS = frozenset({"smart_ads/authorization_receipt/v1", "smart_ads/execution_receipt/v1"})
# Every effect action with a ratified receipt signer; `test_registry_trust_roles` keeps it equal to the verifier map.
RECEIPT_ACTIONS: tuple[str, ...] = (
    "cutover_execution", "deployment_config_apply", "incident_rollback", "legacy_read_retirement", "provider_call_7b_candidate",
    "provider_call_7b_reference", "provider_operational_read", "readiness_attestation_sign", "retention_release",
    "retention_root_admission", "rollback_toggle", "shadow_mode_enable", "workload_identity_provision",
)
_CACHED_CLEAN_WHEEL: tuple[str, bytes] | None = None


def make_ed25519_keypair(tmp_dir: Path, name: str = "signer") -> tuple[Path, bytes, str]:
    """Generate a temporary Ed25519 private PEM, raw 32-byte pubkey, and key_id."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    priv_pem = tmp_dir / f"{name}.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv_pem)],
        check=True,
        capture_output=True,
    )
    raw32 = p1.raw_public_key_from_pem(priv_pem)
    return priv_pem, raw32, p1.key_id_for(raw32)


def all_pr45_actions() -> list[tuple[str, str]]:
    """Return `(schema, action)` pairs covering all P1 schemas; receipts are granted one exact effect action at a time."""
    return [
        (schema, action) for schema in sorted(PR45_CLI_P1_DOMAIN_PREFIXES)
        for action in (RECEIPT_ACTIONS if schema in RECEIPT_SCHEMAS else ("sign",))
    ]


def build_key_registry_entry(
    *,
    key_id: str,
    raw32: bytes,
    actions: Sequence[tuple[str, str]],
    valid_from_utc: str = "2026-01-01T00:00:00Z",
    valid_until_utc: str = "2028-01-01T00:00:00Z",
    lifecycle_state: str = "active",
    role: str = "operator",
) -> dict[str, Any]:
    """Construct a valid entry for `smart_ads/key_authorization_registry/v1`."""
    return {
        "key_id": key_id,
        "public_key_base64": base64.b64encode(raw32).decode("ascii"),
        "public_key_sha256": "sha256:" + hashlib.sha256(raw32).hexdigest(),
        "principal": "principal:test-ops",
        "tenant": "tenant:ibvi",
        "role": role,
        "validity": {"from": valid_from_utc, "until": valid_until_utc},
        "lifecycle_state": lifecycle_state,
        "allowed_actions": [{"schema": s, "action": a} for s, a in actions],
    }


def make_ed25519_signer(
    tmp_dir: Path,
    store: FilesystemCellObjectStore,
    *,
    actions: Sequence[tuple[str, str]] | None = None,
    issued_at_utc: str = "2026-11-01T00:00:00Z",
    valid_from_utc: str = "2026-01-01T00:00:00Z",
    valid_until_utc: str = "2028-01-01T00:00:00Z",
    lifecycle_state: str = "active",
    name: str = "signer",
) -> dict[str, Any]:
    """Provision trust anchor, signer key, and signed registry snapshot in `store`."""
    anchor_priv, anchor_raw32, anchor_key_id = make_ed25519_keypair(tmp_dir, f"{name}_anchor")
    priv_pem, raw32, key_id = make_ed25519_keypair(tmp_dir, name)
    entry = build_key_registry_entry(
        key_id=key_id,
        raw32=raw32,
        actions=all_pr45_actions() if actions is None else actions,
        valid_from_utc=valid_from_utc,
        valid_until_utc=valid_until_utc,
        lifecycle_state=lifecycle_state,
    )
    reg_unsigned = {
        "$schema": "smart_ads/key_authorization_registry/v1",
        "trust_anchor_id": "anchor:test-root",
        "epoch": 1,
        "issued_at_utc": issued_at_utc,
        "entries": [entry],
        "integrity": {"key_id": anchor_key_id, "key_registry_snapshot_locator": None},
    }
    signed_reg = p1.sign_envelope(
        reg_unsigned, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], anchor_priv
    )
    reg_locator = store.put_json_artifact("smart_ads/key_authorization_registry/v1", signed_reg)
    return {
        "priv_pem": priv_pem,
        "raw32": raw32,
        "pubkey_b64": base64.b64encode(raw32).decode("ascii"),
        "key_id": key_id,
        "reg_locator": reg_locator,
        "anchor_priv_pem": anchor_priv,
        "anchor_raw32": anchor_raw32,
        "registry": signed_reg,
    }


def signer_for_schema(signer: Mapping[str, Any], schema_id: str, action: object = None) -> Mapping[str, Any]:
    """Select the role key of a multi-key signer (`by_effect`, then `by_schema`); a single-key signer signs all."""
    by_schema: Mapping[str, Any] = signer.get("by_schema", {}).get(schema_id, signer)
    selected: Mapping[str, Any] = signer.get("by_effect", {}).get((schema_id, action), by_schema)
    return selected


def _resolve_p1_prefix(schema_id: str) -> str:
    prefix = PR45_CLI_P1_DOMAIN_PREFIXES.get(schema_id) or p1.DOMAIN_PREFIXES.get(schema_id)
    if prefix is None:
        raise ValueError(f"unknown P1 schema {schema_id!r}")
    return prefix


def sign_and_store_envelope(
    store: FilesystemCellObjectStore,
    envelope: Mapping[str, Any],
    priv_pem: Path,
    *,
    registry_locator: ArtifactLocator | Mapping[str, Any] | None = None,
    key_id: str | None = None,
) -> tuple[dict[str, Any], ArtifactLocator]:
    """Sign `envelope` with `priv_pem` via P1 and persist canonical JCS bytes in `store`."""
    schema_id = str(envelope["$schema"])
    copy_env = copy.deepcopy(dict(envelope))
    if registry_locator is not None or key_id is not None:
        reg_dict = (
            registry_locator.to_dict()
            if isinstance(registry_locator, ArtifactLocator)
            else copy.deepcopy(dict(registry_locator or {}))
        )
        raw32 = p1.raw_public_key_from_pem(priv_pem)
        copy_env["integrity"] = {
            "key_id": key_id or p1.key_id_for(raw32),
            "key_registry_snapshot_locator": reg_dict,
        }
    signed = p1.sign_envelope(copy_env, _resolve_p1_prefix(schema_id), priv_pem)
    loc = store.put_json_artifact(schema_id, signed)
    return signed, loc


def build_clean_wheel(tmp_dir: Path) -> Path:
    """Build (and cache within process) the reproducible `smart-ads` wheel in `tmp_dir / 'whl'`."""
    global _CACHED_CLEAN_WHEEL
    out_dir = tmp_dir / "whl"
    if _CACHED_CLEAN_WHEEL is None:
        whl_path, _ = gov1_wheel.build_reproducible_wheel(REPO_ROOT, out_dir)
        _CACHED_CLEAN_WHEEL = (whl_path.name, whl_path.read_bytes())
        return whl_path
    whl_name, whl_bytes = _CACHED_CLEAN_WHEEL
    out_dir.mkdir(parents=True, exist_ok=True)
    cached_copy = out_dir / whl_name
    cached_copy.write_bytes(whl_bytes)
    return cached_copy


def tamper_wheel_member(
    src_whl: Path, dst_whl: Path, *, member_name: str = "smart_ads/__init__.py"
) -> Path:
    """Copy `src_whl` to `dst_whl` flipping one byte of `member_name`."""
    dst_whl.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src_whl, "r") as zin, zipfile.ZipFile(dst_whl, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == member_name:
                data = data + b"\n# tampered\n"
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)
    return dst_whl


def fake_duckdb_script_bytes(responses_by_sql_fragment: Mapping[str, Any]) -> bytes:
    """Build a portable Python fake DuckDB CLI supporting `--version` and `-json -f`."""
    payload = json.dumps(dict(responses_by_sql_fragment), sort_keys=True)
    lines = [
        "#!/usr/bin/env python3",
        "import json, pathlib, sys",
        f"RESPONSES = json.loads({payload!r})",
        "args = sys.argv[1:]",
        "if args == ['--version']:",
        "    print('v1.2.1 0000000000')",
        "    raise SystemExit(0)",
        "if '-f' in args:",
        "    sql = pathlib.Path(args[args.index('-f') + 1]).read_text(encoding='utf-8')",
        "    for frag, rows in RESPONSES.items():",
        "        if frag in sql:",
        "            print(json.dumps(rows))",
        "            raise SystemExit(0)",
        "print('[]')",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def canonical_bytes(obj: Mapping[str, Any]) -> bytes:
    """Serialize `obj` via `smart_ads` JCS helper."""
    return canonicalize_jcs(obj)
