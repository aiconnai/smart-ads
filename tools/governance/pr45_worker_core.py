"""Self-contained embedded worker core source for isolated `--wheel` execution."""
from __future__ import annotations

from typing import Final

WORKER_CORE_SOURCE: Final[str] = r'''from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import hashlib
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
from types import MappingProxyType
from typing import Any

try:
    import ctypes
except ImportError:
    ctypes = None


def _bootstrap_isolated_wheel() -> Path:
    if (
        sys.flags.isolated != 1
        or sys.flags.dont_write_bytecode != 1
        or sys.flags.no_site != 1
        or "site" in sys.modules
    ):
        raise RuntimeError("worker requires -I -B -S flags without site")
    if len(sys.argv) < 2:
        raise RuntimeError("worker missing extracted wheel package dir arg")
    pkgs_dir = Path(sys.argv[1]).resolve()
    if not pkgs_dir.is_dir():
        raise RuntimeError(f"invalid extracted wheel dir: {pkgs_dir}")
    stdlib_roots = {
        Path(p).resolve()
        for p in (
            sys.base_prefix,
            sys.base_exec_prefix,
            sysconfig.get_path("stdlib"),
            sysconfig.get_path("platstdlib"),
        )
        if p
    }
    cleaned = [
        e for e in sys.path
        if e and "site-packages" not in Path(e).resolve().parts
        and "dist-packages" not in Path(e).resolve().parts
        and any(Path(e).resolve().is_relative_to(r) for r in stdlib_roots)
    ]
    sys.path[:] = [str(pkgs_dir), *cleaned]
    return pkgs_dir


_PKG_ROOT = _bootstrap_isolated_wheel()
import smart_ads
_MOD_FILE = getattr(smart_ads, "__file__", None)
if type(_MOD_FILE) is not str or not Path(_MOD_FILE).resolve().is_relative_to(_PKG_ROOT):
    raise RuntimeError(f"smart_ads imported outside extracted wheel: {_MOD_FILE!r}")

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.analytics.intelligence import AnalysisEvidence, EvaluationContext, Finding, evaluate_findings
from smart_ads.application import PREDECESSOR_P1_DOMAIN_PREFIXES
from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs,
    decode_strict_base64, loads_strict_json, p1_content_digest, p1_signing_message,
)
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.contracts.scalars import (
    ClosedValidationError, parse_timestamp_utc_micros, validate_ed25519_key_id, validate_sha256_prefixed,
)
from smart_ads.ports.consumer import (
    OfflineIntelligencePort, P1SignatureVerifierPort, SeamDualProjectionCase, SeamLegacyProjectorPort,
)
from smart_ads.ports.storage import CellObjectStorePort

_ALLOWED_P1_PREFIXES: Mapping[str, str] = MappingProxyType(
    {**ADR_P1_DOMAIN_PREFIXES, **PREDECESSOR_P1_DOMAIN_PREFIXES}
)
_DER_ED25519_SPKI_HEADER = bytes.fromhex("302a300506032b6570032100")
_KEY_REGISTRY_SCHEMA = "smart_ads/key_authorization_registry/v1"
_KEY_REGISTRY_DOMAIN = "SMART-ADS:KEY-REGISTRY:V1\n"
_EXACT_ACTION_SCHEMAS = frozenset({"smart_ads/authorization_receipt/v1", "smart_ads/execution_receipt/v1"})
_SIGNED_INTEGRITY_KEYS = frozenset({"key_id", "key_registry_snapshot_locator", "content_digest", "signature_base64"})
_ENVELOPE_TS_FIELDS = (
    "issued_at_utc", "created_at_utc", "executed_at_utc", "evaluated_at_utc",
    "verified_at_utc", "captured_at_utc", "committed_at_utc", "completed_at_utc",
    "consumed_at_utc", "built_at_utc", "converged_at_utc", "updated_at_utc",
    "certified_at_utc", "resolved_at_utc", "admitted_at_utc", "reserved_at_utc",
    "retrieved_at_utc", "revalidated_at_utc", "transitioned_at_utc", "created_at",
    "certificate_issued_at_utc", "generated_at", "now_utc", "approved_at_utc", "decided_at_utc",
)
_LIB_SENTINEL: Any = object()
_ED25519_LIB: Any = _LIB_SENTINEL


def _load_ed25519_lib() -> ctypes.CDLL | None:
    global _ED25519_LIB
    if ctypes is None:
        return None
    if _ED25519_LIB is not _LIB_SENTINEL:
        return _ED25519_LIB
    cands = ("libcrypto.so.3",) if sys.platform.startswith("linux") else (
        ("/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib", "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib")
        if sys.platform == "darwin" else ()
    )
    syms = ("EVP_PKEY_new_raw_public_key", "EVP_PKEY_free", "EVP_MD_CTX_new", "EVP_MD_CTX_free", "EVP_DigestVerifyInit", "EVP_DigestVerify")
    c_vp, c_sz, c_cp, c_int = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int
    for cand in cands:
        try:
            lib = ctypes.CDLL(cand)
        except OSError:
            continue
        if any(not hasattr(lib, s) for s in syms):
            continue
        lib.EVP_PKEY_new_raw_public_key.argtypes, lib.EVP_PKEY_new_raw_public_key.restype = [c_int, c_vp, c_cp, c_sz], c_vp
        lib.EVP_PKEY_free.argtypes, lib.EVP_PKEY_free.restype = [c_vp], None
        lib.EVP_MD_CTX_new.argtypes, lib.EVP_MD_CTX_new.restype = [], c_vp
        lib.EVP_MD_CTX_free.argtypes, lib.EVP_MD_CTX_free.restype = [c_vp], None
        lib.EVP_DigestVerifyInit.argtypes, lib.EVP_DigestVerifyInit.restype = [c_vp, c_vp, c_vp, c_vp, c_vp], c_int
        lib.EVP_DigestVerify.argtypes, lib.EVP_DigestVerify.restype = [c_vp, c_cp, c_sz, c_cp, c_sz], c_int
        _ED25519_LIB = lib
        return lib
    _ED25519_LIB = None
    return None


def _verify_ed25519_libcrypto(raw32: bytes, msg: bytes, sig64: bytes) -> bool | None:
    lib = _load_ed25519_lib()
    if lib is None:
        return None
    if len(raw32) != 32 or len(sig64) != 64:
        return False
    pkey = lib.EVP_PKEY_new_raw_public_key(1087, None, raw32, 32)
    if not pkey:
        return None
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(pkey)
        return None
    try:
        if lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
            return None
        result = lib.EVP_DigestVerify(ctx, sig64, 64, msg, len(msg))
        return result == 1 if result in (0, 1) else None
    finally:
        lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)


def _verify_openssl_ed25519(raw32: bytes, msg: bytes, sig64: bytes, *, timeout: int) -> None:
    fast = _verify_ed25519_libcrypto(raw32, msg, sig64)
    if fast is True:
        return
    if fast is False:
        raise ClosedValidationError("Ed25519 signature verification failed")
    with tempfile.TemporaryDirectory(prefix="p1-openssl-") as tmpdir:
        base = Path(tmpdir)
        der_p, msg_p, sig_p = base / "pub.der", base / "message.bin", base / "signature.bin"
        der_p.write_bytes(_DER_ED25519_SPKI_HEADER + raw32); msg_p.write_bytes(msg); sig_p.write_bytes(sig64)
        cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(der_p), "-keyform", "DER", "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ClosedValidationError(f"openssl verify failed: {exc}") from exc
    if proc.returncode != 0:
        raise ClosedValidationError("Ed25519 signature verification failed")


def _extract_envelope_ts_us(envelope: Mapping[str, Any]) -> int | None:
    for field in _ENVELOPE_TS_FIELDS:
        raw_val = envelope.get(field)
        if raw_val is not None:
            return parse_timestamp_utc_micros(raw_val, field_name=f"envelope.{field}", allow_whole_seconds=True)
    return None


def _select_registry_entry(reg_doc: Mapping[str, Any], *, key_id: str) -> Mapping[str, Any]:
    entries = reg_doc.get("entries")
    if entries is None and isinstance(reg_doc.get("keys"), list):
        entries = reg_doc["keys"]
    if not isinstance(entries, list):
        raise ClosedValidationError("key_authorization_registry: missing entries list")
    matches = [item for item in entries if isinstance(item, Mapping) and item.get("key_id") == key_id]
    if len(matches) != 1:
        raise ClosedValidationError(f"key_authorization_registry: expected unique entry for {key_id!r}")
    return matches[0]


def _validate_registry_entry(
    entry: Mapping[str, Any], *, key_id: str, schema_id: str, env_ts_us: int | None, envelope: Mapping[str, Any] | None = None
) -> bytes:
    validate_ed25519_key_id(entry.get("key_id"), field_name="entry.key_id")
    if entry.get("key_id") != key_id:
        raise ClosedValidationError("registry entry key_id mismatch")
    raw32 = decode_strict_base64(entry.get("public_key_base64"), field_name="entry.public_key_base64", expected_len=32)
    expected_sha = "sha256:" + hashlib.sha256(raw32).hexdigest()
    if entry.get("public_key_sha256") != expected_sha:
        raise ClosedValidationError("registry entry public_key_sha256 mismatch")
    if "key:ed25519:" + hashlib.sha256(raw32).hexdigest() != key_id:
        raise ClosedValidationError("registry entry public key does not match key_id")
    if entry.get("lifecycle_state") != "active":
        raise ClosedValidationError("registry signer key lifecycle_state is not active")
    allowed = entry.get("allowed_actions")
    pairs = [i for i in allowed if isinstance(i, Mapping) and i.get("schema") == schema_id] if isinstance(allowed, list) else []
    grants = [i["action"] for i in pairs if type(i.get("action")) is str and i["action"].strip()]
    if envelope is not None and schema_id in _EXACT_ACTION_SCHEMAS:  # a receipt needs its own `(schema, action)` pair
        grants = [a for a in grants if a == envelope.get("action")]
    if not grants:
        raise ClosedValidationError(f"registry signer lacks allowed_actions entry for {schema_id!r} (action {(envelope or {}).get('action')!r})")
    _validate_entry_validity(entry.get("validity"), env_ts_us=env_ts_us)
    return raw32


def _validate_entry_validity(validity: object, *, env_ts_us: int | None) -> None:
    if not isinstance(validity, Mapping) or set(validity.keys()) != {"from", "until"}:
        raise ClosedValidationError("registry entry validity must have from/until")
    v_from = parse_timestamp_utc_micros(validity["from"], field_name="validity.from", allow_whole_seconds=True)
    v_until = parse_timestamp_utc_micros(validity["until"], field_name="validity.until", allow_whole_seconds=True)
    if v_from >= v_until:
        raise ClosedValidationError("registry entry validity interval is empty")
    if env_ts_us is not None and not (v_from <= env_ts_us < v_until):
        raise ClosedValidationError("envelope timestamp outside signer validity interval")


class OpenSslP1SignatureVerifier(P1SignatureVerifierPort):
    """P1 Ed25519 and key-registry verifier using libcrypto with a CLI fallback.

    `expected_pubkey_b64` pins one sole signer; `registry_anchor_b64` + `pinned_registry_digest` instead pin the
    registry snapshot and its external trust anchor, so that each envelope signer resolves from that snapshot.
    """

    def __init__(
        self, expected_pubkey_b64: str | None = None, *, openssl_timeout: int = 10,
        registry_anchor_b64: str | None = None, pinned_registry_digest: str | None = None,
    ) -> None:
        if type(openssl_timeout) is not int or not (1 <= openssl_timeout <= 60):
            raise ClosedValidationError("openssl_timeout: expected integer in [1, 60]")
        if (registry_anchor_b64 is None) != (pinned_registry_digest is None):
            raise ClosedValidationError("verifier: a pinned registry digest and its trust anchor are required together")
        self._timeout, self._anchor = openssl_timeout, None
        if registry_anchor_b64 is not None:
            digest = validate_sha256_prefixed(pinned_registry_digest, field_name="key_registry_snapshot_digest")
            self._anchor = (decode_strict_base64(registry_anchor_b64, field_name="registry_anchor_b64", expected_len=32), digest)
        self._reg_cache: dict[tuple[ArtifactLocator, bytes], Mapping[str, Any]] = {}
        if expected_pubkey_b64 is None:
            self._expected_raw32: bytes | None = None
            self._expected_key_id: str | None = None
        else:
            raw32 = decode_strict_base64(expected_pubkey_b64, field_name="pubkey_raw_base64", expected_len=32)
            self._expected_raw32 = raw32
            self._expected_key_id = "key:ed25519:" + hashlib.sha256(raw32).hexdigest()

    def load_registry(self, store: CellObjectStorePort, reg_loc: ArtifactLocator) -> Mapping[str, Any]:
        rk = (reg_loc, store.get_bytes(reg_loc.object_ref))
        if (reg_doc := self._reg_cache.get(rk)) is None:
            reg_doc = _load_verified_registry(store, reg_loc, anchor=self._anchor, timeout=self._timeout)
            self._reg_cache[rk] = reg_doc
        return reg_doc

    def _verify_p1_envelope_signature(
        self,
        *,
        envelope: Mapping[str, Any],
        domain_prefix: str,
        store: CellObjectStorePort,
        check_exact_action: bool = True,
    ) -> None:
        if not isinstance(envelope, Mapping) or not isinstance(store, CellObjectStorePort):
            raise ClosedValidationError("verifier: expected envelope Mapping and store")
        schema_id = envelope.get("$schema")
        if type(schema_id) is not str or _ALLOWED_P1_PREFIXES.get(schema_id) != domain_prefix:
            raise ClosedValidationError("verifier: schema_id / domain_prefix mismatch")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        if integ.content_digest != p1_content_digest(envelope):
            raise ClosedValidationError("verifier: content_digest mismatch")
        if self._expected_key_id is not None and integ.key_id != self._expected_key_id:
            raise ClosedValidationError("verifier: key_id mismatch against pubkey")
        reg_doc = self.load_registry(store, integ.key_registry_snapshot_locator)
        env_ts_us = _extract_envelope_ts_us(envelope)
        _check_registry_issued_before_envelope(reg_doc, env_ts_us)
        raw32 = _validate_registry_entry(
            _select_registry_entry(reg_doc, key_id=integ.key_id),
            key_id=integ.key_id,
            schema_id=schema_id,
            env_ts_us=env_ts_us,
            envelope=envelope if check_exact_action else None,
        )
        if self._expected_raw32 is not None and raw32 != self._expected_raw32:
            raise ClosedValidationError("verifier: pubkey bytes mismatch")
        sig64 = decode_strict_base64(integ.signature_base64, field_name="integrity.signature_base64", expected_len=64)
        _verify_openssl_ed25519(raw32, p1_signing_message(envelope, domain_prefix), sig64, timeout=self._timeout)

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        self._verify_p1_envelope_signature(
            envelope=envelope, domain_prefix=domain_prefix, store=store, check_exact_action=True
        )


def _load_verified_registry(
    store: CellObjectStorePort, reg_loc: ArtifactLocator, *, anchor: tuple[bytes, str] | None = None, timeout: int = 10
) -> Mapping[str, Any]:
    """Layer-3 registry load; `anchor` = (trust-anchor raw32, pinned digest) also authenticates the snapshot."""
    if anchor is not None and reg_loc.content_digest != anchor[1]:
        raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
    reg_doc = store.get_json_artifact(reg_loc)
    if not isinstance(reg_doc, Mapping) or reg_doc.get("$schema") != _KEY_REGISTRY_SCHEMA:
        raise ClosedValidationError("key_authorization_registry: invalid $schema")
    if ArtifactLocator.for_canonical_bytes(_KEY_REGISTRY_SCHEMA, canonicalize_jcs(reg_doc)) != reg_loc:
        raise ClosedValidationError("key_authorization_registry: Layer-3 digest mismatch")
    if anchor is not None:
        _verify_registry_anchor_signature(reg_doc, anchor[0], timeout=timeout)
    return reg_doc


def _verify_registry_anchor_signature(reg_doc: Mapping[str, Any], raw32: bytes, *, timeout: int) -> None:
    """ADR-0001 12.1: only the external trust anchor signs a registry; it never resolves through a registry."""
    integ = reg_doc.get("integrity")
    if not isinstance(integ, Mapping) or set(integ) != _SIGNED_INTEGRITY_KEYS or integ["key_registry_snapshot_locator"] is not None:
        raise ClosedValidationError("key_authorization_registry: unsigned or malformed trust-anchor integrity")
    if integ["key_id"] != "key:ed25519:" + hashlib.sha256(raw32).hexdigest():
        raise ClosedValidationError("key_authorization_registry: not signed by the pinned trust anchor")
    if integ["content_digest"] != p1_content_digest(reg_doc):
        raise ClosedValidationError("key_authorization_registry: integrity.content_digest mismatch")
    sig64 = decode_strict_base64(integ["signature_base64"], field_name="registry.integrity.signature_base64", expected_len=64)
    try:
        _verify_openssl_ed25519(raw32, p1_signing_message(reg_doc, _KEY_REGISTRY_DOMAIN), sig64, timeout=timeout)
    except ClosedValidationError as exc:
        raise ClosedValidationError(f"key_authorization_registry: trust-anchor signature rejected: {exc}") from exc


def _check_registry_issued_before_envelope(reg_doc: Mapping[str, Any], env_ts_us: int | None) -> None:
    raw_issued = reg_doc.get("issued_at_utc")
    if raw_issued is None:
        raise ClosedValidationError("key_authorization_registry: missing issued_at_utc")
    reg_us = parse_timestamp_utc_micros(raw_issued, field_name="registry.issued_at_utc", allow_whole_seconds=True)
    if env_ts_us is not None and reg_us > env_ts_us:
        raise ClosedValidationError("registry issued_at_utc is after envelope timestamp")


class _VerifyingStoreBase(CellObjectStorePort):
    """Shared Layer-3 + Ed25519 P1 read verification wrapper over `CellObjectStorePort`."""

    def __init__(
        self, inner: CellObjectStorePort, *, verifier: P1SignatureVerifierPort | None = None, require_signed: bool = False
    ) -> None:
        if type(require_signed) is not bool:
            raise ClosedValidationError("verifying store: require_signed must be bool")
        if require_signed and verifier is None:
            raise ClosedValidationError("verifying store with require_signed=True requires signature_verifier")
        self._inner = inner
        self._verifier = verifier
        self._require_signed = require_signed
        self._verified_cache: set[tuple[str, str]] = set()

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        return self._inner.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)

    def has_object(self, object_ref: str) -> bool:
        return self._inner.has_object(object_ref)

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        if not isinstance(locator, ArtifactLocator):
            raise ClosedValidationError("get_json_artifact: expected ArtifactLocator")
        doc = self._inner.get_json_artifact(locator)
        if ArtifactLocator.for_canonical_bytes(locator.artifact_type, canonicalize_jcs(doc)) != locator:
            raise ClosedValidationError("get_json_artifact: Layer-3 digest mismatch")
        if doc.get("$schema") != locator.artifact_type:
            raise ClosedValidationError("get_json_artifact: $schema mismatch")
        if locator.artifact_type != _KEY_REGISTRY_SCHEMA and self._verifier is not None:
            self._verify_if_needed(locator, doc)
        return doc

    def _verify_if_needed(self, locator: ArtifactLocator, doc: Mapping[str, Any]) -> None:
        integ = doc.get("integrity")
        is_signed = isinstance(integ, Mapping) and ("signature_base64" in integ or "content_digest" in integ)
        if not (self._require_signed or is_signed):
            return
        cache_key = (locator.artifact_type, locator.content_digest)
        if cache_key in self._verified_cache:
            return
        prefix = _ALLOWED_P1_PREFIXES.get(locator.artifact_type)
        if prefix is None:
            if not is_signed and "integrity" not in doc and locator.artifact_type in {
                "smart_ads/workload_identity_execution_result/v1", "smart_ads/regression_fixture/v1"
            }:
                return
            raise ClosedValidationError(f"unprofiled P1 schema {locator.artifact_type!r}")
        if self._verifier is not None:
            self._verifier.verify_p1_envelope_signature(envelope=doc, domain_prefix=prefix, store=self)
        self._verified_cache.add(cache_key)


class ReadOnlyGuardStore(_VerifyingStoreBase):
    """Immutable read-only verifying store rejecting all writes."""

    def put_bytes(self, raw: bytes) -> str:
        raise ClosedValidationError("ReadOnlyGuardStore: put_bytes forbidden")

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        raise ClosedValidationError("ReadOnlyGuardStore: put_json_artifact forbidden")


class WriteThroughVerifyingStore(_VerifyingStoreBase):
    """Write-through verifying store authenticating all P1 reads."""

    def put_bytes(self, raw: bytes) -> str:
        return self._inner.put_bytes(raw)

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        return self._inner.put_json_artifact(schema_id, payload)


class ReplaySeamLegacyProjector(SeamLegacyProjectorPort):
    """Deterministic pre-captured legacy seam projector keyed by `(surface_id, contract, case_id)`."""

    def __init__(self, projections: Mapping[tuple[str, str, str], Mapping[str, Any]]) -> None:
        if not isinstance(projections, Mapping):
            raise ClosedValidationError("ReplaySeamLegacyProjector: expected Mapping")
        cleaned: dict[tuple[str, str, str], dict[str, Any]] = {}
        for key, payload in projections.items():
            if not isinstance(key, tuple) or len(key) != 3 or not all(type(x) is str and x for x in key):
                raise ClosedValidationError("ReplaySeamLegacyProjector: invalid projection key")
            if not isinstance(payload, Mapping):
                raise ClosedValidationError("ReplaySeamLegacyProjector: payload must be Mapping")
            normalized = loads_strict_json(canonicalize_jcs(payload).decode("utf-8"))
            if type(normalized) is not dict:
                raise ClosedValidationError("ReplaySeamLegacyProjector: payload must be JSON object")
            cleaned[key] = normalized
        self._projections = cleaned

    def project_legacy_surface(
        self, *, surface_id: str, mapping_contract_ref: str, case: SeamDualProjectionCase
    ) -> Mapping[str, Any]:
        if not isinstance(case, SeamDualProjectionCase):
            raise ClosedValidationError("project_legacy_surface: expected SeamDualProjectionCase")
        found = self._projections.get((surface_id, mapping_contract_ref, case.case_id))
        if found is None:
            raise ClosedValidationError(
                f"missing legacy projection for ({surface_id!r}, {mapping_contract_ref!r}, {case.case_id!r})"
            )
        return dict(found)


class BuiltinRuleOfflineIntelligence(OfflineIntelligencePort):
    """Builtin deterministic offline policy evaluator carrying `AlgorithmProvenanceIdentity`."""

    def __init__(self, identity: AlgorithmProvenanceIdentity) -> None:
        if type(identity) is not AlgorithmProvenanceIdentity:
            raise ClosedValidationError("expected AlgorithmProvenanceIdentity")
        self._identity = identity

    @property
    def algorithm_identity(self) -> AlgorithmProvenanceIdentity:
        return self._identity

    def evaluate_offline(
        self, *, context: EvaluationContext, evidence: Sequence[AnalysisEvidence]
    ) -> tuple[Finding, ...]:
        if len(evidence) != 1:
            raise ClosedValidationError(f"BuiltinRuleOfflineIntelligence: expected 1 AnalysisEvidence, got {len(evidence)}")
        return evaluate_findings(context, evidence[0])


def _parse_locator(raw: object, *, expected_type: str | None = None) -> ArtifactLocator:
    return ArtifactLocator.from_dict(raw, expected_type=expected_type)


def _parse_locators(
    raw: object, *, expected_type: str | None = None, label: str = "locators"
) -> tuple[ArtifactLocator, ...]:
    if not isinstance(raw, list):
        raise ClosedValidationError(f"{label}: expected JSON array")
    return tuple(ArtifactLocator.from_dict(item, expected_type=expected_type) for item in raw)


def _parse_optional_unsigned_integrity(raw: object, *, label: str = "integrity") -> P1Integrity | None:
    if raw is None:
        return None
    integ = P1Integrity.from_dict(raw, require_signed=False)
    if integ.is_signed:
        raise ClosedValidationError(f"{label}: pre-signed output integrity forbidden")
    return integ


def _decode_b64_bytes(raw: object, *, label: str = "bytes") -> bytes:
    return decode_strict_base64(raw, field_name=label)


def _assert_unsigned_params_integrities(params: Mapping[str, Any]) -> None:
    for key in ("integrity", "execution_integrity", "certification_integrity"):
        if params.get(key) is not None:
            _parse_optional_unsigned_integrity(params[key], label=f"params.{key}")
    res_ints = params.get("result_integrities")
    if res_ints is not None:
        if not isinstance(res_ints, Mapping):
            raise ClosedValidationError("params.result_integrities: expected Mapping")
        for rkey, rval in res_ints.items():
            _parse_optional_unsigned_integrity(rval, label=f"result_integrities[{rkey}]")


def _op_self_test_p1_verifier(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    store = ctx["store"]
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"] or OpenSslP1SignatureVerifier()
    ro_store = ReadOnlyGuardStore(store, verifier=verifier, require_signed=require_signed)
    mode = params.get("mode", "verify")
    if mode == "readonly_put_guard":
        if params.get("method") == "put_json_artifact":
            ro_store.put_json_artifact("smart_ads/retention_root/v1", {"$schema": "smart_ads/retention_root/v1"})
        else:
            ro_store.put_bytes(b"forbidden")
        raise ClosedValidationError("ReadOnlyGuardStore failed to block mutation")
    envelope = params["envelope"]
    schema_id = envelope.get("$schema")
    prefix = params.get("domain_prefix") or _ALLOWED_P1_PREFIXES.get(schema_id, "")
    verifier.verify_p1_envelope_signature(envelope=envelope, domain_prefix=prefix, store=ro_store)
    if params.get("locator") is not None:
        ro_store.get_json_artifact(_parse_locator(params["locator"]))
    return {
        "status": "PASS",
        "verified_schema": schema_id,
        "key_id": envelope["integrity"]["key_id"],
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


_CORE_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {"self_test_p1_verifier": _op_self_test_p1_verifier}
)


def _run_worker_main(
    action_handlers: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]]
) -> int:
    try:
        req = loads_strict_json(sys.stdin.read())
        if type(req) is not dict:
            raise ClosedValidationError("worker request must be JSON object")
        action = req.get("action")
        if type(action) is not str or action not in action_handlers:
            raise ClosedValidationError(f"unknown worker action {action!r}")
        params = req.get("params")
        if type(params) is not dict:
            raise ClosedValidationError("worker params must be JSON object")
        require_signed = bool(req.get("require_signed", False))
        pubkey_b64 = req.get("pubkey_raw_base64")
        verifier = OpenSslP1SignatureVerifier(pubkey_b64) if require_signed or pubkey_b64 is not None else None
        ctx = {
            "req": req,
            "store": FilesystemCellObjectStore(req["store_root"]),
            "verifier": verifier,
            "params": params,
            "require_signed": require_signed,
            "duckdb_timeout": req.get("duckdb_timeout", 30),
        }
        result = action_handlers[action](ctx)
        sys.stdout.write(canonicalize_jcs(result).decode("utf-8") + "\n")
        return 0
    except (ClosedValidationError, ValueError, KeyError, TypeError) as exc:
        sys.stdout.write(canonicalize_jcs({"status": "FAIL", "error": str(exc)}).decode("utf-8") + "\n")
        return 1
'''
