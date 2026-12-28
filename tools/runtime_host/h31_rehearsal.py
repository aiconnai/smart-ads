"""NON-PRODUCTION. Offline Smart Ads H3.1 synthetic supervisor rehearsal CLI.

Verification-only: reads a bounded strict JSON envelope from stdin, verifies an
independent protected trust snapshot under a preexisting supervisor-only (0700)
authority directory, enforces strict profile/identity/binding invariants,
reserves once per run before running isolated pair comparison, reverifies the
exact same snapshot and monotonic expiry before closure, and persists an
immutable .result only on success. Never enables or authorizes operational
effects, retries, publication, or release.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from tools.runtime_host import h31_identity, h31_pair, h31_profile, offline_witness

RESULT_SCHEMA = "smart_ads.h31.rehearsal_result.v1"
CLAIM_SCHEMA = "smart_ads.h31.rehearsal_claim.v1"
INTENT_SCHEMA = "smart_ads.h31.rehearsal_intent.v1"
MAX_STDIN_BYTES = 1_048_576
MAX_TRUST_BYTES = 1_048_576
TRUST_FILENAME = "trusted.json"

_ENVELOPE_KEYS = frozenset({"manifest", "signatures", "pair"})
_TRUST_KEYS = frozenset({"keys", "revoked", "at", "run", "files", "pins", "observations"})
_PAIR_KEYS = frozenset({"candidate", "reference"})
_PROFILE_OK = {
    "status": "PROFILE_MATCH",
    "effect_authorized": False,
    "dispatch_available": False,
    "release_authorized": False,
}

_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z", re.ASCII)
_UTC_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z", re.ASCII)

_IDENTITY_REASON_MAP: dict[str, str] = {
    "invalid_time": "INVALID_TIME",
    "invalid_manifest": "INVALID_MANIFEST",
    "invalid_window": "INVALID_WINDOW",
    "not_yet_valid": "NOT_YET_VALID",
    "expired": "EXPIRED",
    "operational_not_blocked": "OPERATIONAL_NOT_BLOCKED",
    "not_synthetic": "NOT_SYNTHETIC",
    "effect_not_forbidden": "EFFECT_NOT_FORBIDDEN",
    "canonicalization_failed": "CANONICALIZATION_FAILED",
    "invalid_trusted_keys": "INVALID_TRUST_KEYS",
    "reused_key": "REUSED_KEY",
    "invalid_signatures": "INVALID_SIGNATURES",
    "replayed_signature": "REPLAYED_SIGNATURE",
    "invalid_revoked": "INVALID_REVOKED",
    "revoked": "ATTESTATION_REVOKED",
    "verifier_unavailable": "VERIFIER_UNAVAILABLE",
    "invalid_signature": "INVALID_SIGNATURE",
    "invalid_role": "INVALID_ROLE",
    "invalid_key": "INVALID_KEY",
}

_SAFE_REASONS = frozenset(
    {
        "OK",
        "INVALID_CLI_ARGS",
        "MISSING_INPUT",
        "EMPTY_INPUT",
        "INPUT_TOO_LARGE",
        "INVALID_INPUT_STREAM",
        "INVALID_ENVELOPE_JSON",
        "INVALID_ENVELOPE_SCHEMA",
        "INVALID_SIGNATURES",
        "INVALID_PAIR_SCHEMA",
        "UNSUPPORTED_PLATFORM",
        "INVALID_AUTHORITY_DIR",
        "SYMLINK_NOT_ALLOWED",
        "INSECURE_AUTHORITY_DIR",
        "TRUST_UNAVAILABLE",
        "INSECURE_TRUST_FILE",
        "INVALID_TRUST_FILE",
        "TRUST_TOO_LARGE",
        "INVALID_TRUST_JSON",
        "INVALID_TRUST_SCHEMA",
        "INVALID_TRUST_KEYS",
        "INVALID_TRUST_TIME",
        "INVALID_RUN_DIGEST",
        "INVALID_EXPIRY",
        "PROFILE_BLOCKED",
        "RUN_DIGEST_MISMATCH",
        "INTENT_DIGEST_MISMATCH",
        "PAIR_DIGEST_MISMATCH",
        "IMAGE_PINS_MISMATCH",
        "EXPIRY_MISMATCH",
        "ATTESTATION_REJECTED",
        "RUN_ALREADY_RESERVED",
        "RESULT_ALREADY_EXISTS",
        "PERSIST_FAILED",
        "PAIR_BLOCKED",
        "PAIR_EXECUTION_FAILED",
        "CLOCK_REGRESSION",
        "TRUST_SNAPSHOT_DRIFT",
        "INTERNAL_INCONSISTENCY",
        "INTERNAL_ERROR",
        *_IDENTITY_REASON_MAP.values(),
    }
)


class _Blocked(Exception):
    def __init__(self, code: str) -> None:
        safe = code if code in _SAFE_REASONS else "INTERNAL_ERROR"
        self.code = safe
        super().__init__(safe)


@dataclass(slots=True)
class _Digests:
    synthetic_run_digest: str | None = None
    manifest_digest: str | None = None
    authority_intent_digest: str | None = None
    pair_digest: str | None = None
    trust_snapshot_digest: str | None = None
    pair_result_digest: str | None = None
    pair_canonical_digest: str | None = None


@dataclass(frozen=True, slots=True)
class _TrustSnapshot:
    root: Path
    dir_dev: int
    dir_ino: int
    file_dev: int
    file_ino: int
    file_size: int
    mtime_ns: int
    raw_digest: str
    keys: dict[str, bytes]
    revoked: list[str]
    at_str: str
    at_dt: datetime
    run: str
    files: Any
    pins: Any
    observations: Any


def _monotonic() -> float:
    return time.monotonic()


def _read_monotonic() -> float:
    value = _monotonic()
    if type(value) not in (int, float) or not math.isfinite(value):
        raise _Blocked("CLOCK_REGRESSION")
    return float(value)


def _parse_utc(value: Any, code: str) -> datetime:
    if type(value) is not str or _UTC_RE.fullmatch(value) is None:
        raise _Blocked(code)
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise _Blocked(code) from None


def _jcs_digest(obj: Any) -> str:
    try:
        raw = canonicalize_jcs(obj)
    except Exception:
        raise _Blocked("CANONICALIZATION_FAILED") from None
    if type(raw) is not bytes or not raw:
        raise _Blocked("CANONICALIZATION_FAILED")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _parse_strict_json(raw: bytes, code: str) -> Any:
    try:
        return loads_strict_json(raw)
    except Exception:
        raise _Blocked(code) from None


def _read_bounded_stream(stream: Any, max_bytes: int) -> bytes:
    if stream is None:
        raise _Blocked("MISSING_INPUT")
    isatty = getattr(stream, "isatty", None)
    if callable(isatty) and isatty():
        raise _Blocked("MISSING_INPUT")
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        raw = buf.read(max_bytes + 1)
        if type(raw) is not bytes:
            raise _Blocked("INVALID_INPUT_STREAM")
    else:
        chunk = stream.read(max_bytes + 1)
        if type(chunk) is bytes:
            raw = chunk
        elif type(chunk) is str:
            raw = chunk.encode("utf-8")
        else:
            raise _Blocked("INVALID_INPUT_STREAM")
    if not raw:
        raise _Blocked("EMPTY_INPUT")
    if len(raw) > max_bytes:
        raise _Blocked("INPUT_TOO_LARGE")
    return raw


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    buf = bytearray()
    limit = max_bytes + 1
    while len(buf) < limit:
        chunk = os.read(fd, min(65_536, limit - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    if not buf:
        raise _Blocked("INVALID_TRUST_FILE")
    if len(buf) > max_bytes:
        raise _Blocked("TRUST_TOO_LARGE")
    return bytes(buf)


def _decode_role_hex(mapping: Any, pattern: re.Pattern[str], code: str) -> dict[str, bytes]:
    if type(mapping) is not dict or set(mapping) != set(h31_identity.REQUIRED_ROLES):
        raise _Blocked(code)
    decoded: dict[str, bytes] = {}
    for role in h31_identity.REQUIRED_ROLES:
        value = mapping[role]
        if type(value) is not str or pattern.fullmatch(value) is None:
            raise _Blocked(code)
        decoded[role] = bytes.fromhex(value)
    return decoded


def _open_authority_dir(raw_dir: str) -> tuple[Path, int, os.stat_result]:
    if type(raw_dir) is not str or not raw_dir or "\x00" in raw_dir:
        raise _Blocked("INVALID_AUTHORITY_DIR")
    o_dir = getattr(os, "O_DIRECTORY", None)
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    if o_dir is None or o_nofollow is None:
        raise _Blocked("UNSUPPORTED_PLATFORM")
    candidate = Path(raw_dir)
    if ".." in candidate.parts:
        raise _Blocked("INVALID_AUTHORITY_DIR")
    abs_path = candidate.absolute()
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        raise _Blocked("INVALID_AUTHORITY_DIR") from None
    if resolved != abs_path:
        raise _Blocked("SYMLINK_NOT_ALLOWED")
    flags = os.O_RDONLY | o_dir | o_nofollow | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(resolved, flags)
    except OSError:
        raise _Blocked("INVALID_AUTHORITY_DIR") from None
    try:
        st = os.fstat(dir_fd)
        lst = os.lstat(resolved)
        if stat.S_ISLNK(lst.st_mode) or (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
            raise _Blocked("SYMLINK_NOT_ALLOWED")
        if not stat.S_ISDIR(st.st_mode):
            raise _Blocked("INVALID_AUTHORITY_DIR")
        if stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.geteuid():
            raise _Blocked("INSECURE_AUTHORITY_DIR")
        return resolved, dir_fd, st
    except Exception:
        os.close(dir_fd)
        raise


def _load_trust_snapshot(raw_dir: str) -> _TrustSnapshot:
    root, dir_fd, dir_st = _open_authority_dir(raw_dir)
    o_nofollow = os.O_NOFOLLOW
    flags = os.O_RDONLY | os.O_NONBLOCK | o_nofollow | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            trust_fd = os.open(TRUST_FILENAME, flags, dir_fd=dir_fd)
        except OSError:
            raise _Blocked("TRUST_UNAVAILABLE") from None
        try:
            fst = os.fstat(trust_fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1 or fst.st_uid != os.geteuid():
                raise _Blocked("INSECURE_TRUST_FILE")
            if fst.st_mode & 0o022:
                raise _Blocked("INSECURE_TRUST_FILE")
            if fst.st_size <= 0:
                raise _Blocked("INVALID_TRUST_FILE")
            if fst.st_size > MAX_TRUST_BYTES:
                raise _Blocked("TRUST_TOO_LARGE")
            raw_trust = _read_fd_bounded(trust_fd, MAX_TRUST_BYTES)
            if len(raw_trust) != fst.st_size:
                raise _Blocked("TRUST_SNAPSHOT_DRIFT")
        finally:
            os.close(trust_fd)
    finally:
        os.close(dir_fd)

    raw_digest = "sha256:" + hashlib.sha256(raw_trust).hexdigest()
    doc = _parse_strict_json(raw_trust, "INVALID_TRUST_JSON")
    if type(doc) is not dict or set(doc) != _TRUST_KEYS:
        raise _Blocked("INVALID_TRUST_SCHEMA")
    keys = _decode_role_hex(doc["keys"], _HEX64_RE, "INVALID_TRUST_KEYS")
    revoked = doc["revoked"]
    if type(revoked) is not list:
        raise _Blocked("INVALID_TRUST_SCHEMA")
    at_str = doc["at"]
    at_dt = _parse_utc(at_str, "INVALID_TRUST_TIME")
    run = doc["run"]
    if type(run) is not str or _DIGEST_RE.fullmatch(run) is None:
        raise _Blocked("INVALID_RUN_DIGEST")
    return _TrustSnapshot(
        root=root,
        dir_dev=dir_st.st_dev,
        dir_ino=dir_st.st_ino,
        file_dev=fst.st_dev,
        file_ino=fst.st_ino,
        file_size=fst.st_size,
        mtime_ns=fst.st_mtime_ns,
        raw_digest=raw_digest,
        keys=keys,
        revoked=revoked,
        at_str=at_str,
        at_dt=at_dt,
        run=run,
        files=doc["files"],
        pins=doc["pins"],
        observations=doc["observations"],
    )


def _same_snapshot(first: _TrustSnapshot, second: _TrustSnapshot) -> bool:
    return (
        first.dir_dev == second.dir_dev
        and first.dir_ino == second.dir_ino
        and first.file_dev == second.file_dev
        and first.file_ino == second.file_ino
        and first.file_size == second.file_size
        and first.mtime_ns == second.mtime_ns
        and first.raw_digest == second.raw_digest
    )


def _verify_snapshot(
    snap: _TrustSnapshot,
    manifest: Any,
    sig_bytes: dict[str, bytes],
    pair_digest: str,
    *,
    eval_at: datetime | str,
) -> tuple[str, str, datetime]:
    profile_res = h31_profile.inspect_profile(
        snap.files, snap.pins, snap.observations, at=snap.at_str, stopped=False
    )
    if profile_res != _PROFILE_OK:
        raise _Blocked("PROFILE_BLOCKED")

    expected_image_pins = {
        kind: snap.pins["images"][kind].rsplit("@", 1)[1]
        for kind in ("executor", "clock")
    }
    expected_intent = _jcs_digest(
        {
            "run": snap.run,
            "files": snap.files,
            "pins": snap.pins,
            "observations": snap.observations,
        }
    )
    expected_expiry = snap.pins["expiry"]
    expires_dt = _parse_utc(expected_expiry, "INVALID_EXPIRY")

    try:
        manifest_digest = h31_identity.verify(
            manifest, sig_bytes, snap.keys, at=eval_at, revoked=snap.revoked
        )
    except h31_identity.H31IdentityError as exc:
        raise _Blocked(_IDENTITY_REASON_MAP.get(exc.reason, "ATTESTATION_REJECTED")) from None
    if type(manifest_digest) is not str or _DIGEST_RE.fullmatch(manifest_digest) is None:
        raise _Blocked("ATTESTATION_REJECTED")

    if manifest["synthetic_run_digest"] != snap.run:
        raise _Blocked("RUN_DIGEST_MISMATCH")
    if manifest["authority_intent_digest"] != expected_intent:
        raise _Blocked("INTENT_DIGEST_MISMATCH")
    if manifest["pair_digest"] != pair_digest:
        raise _Blocked("PAIR_DIGEST_MISMATCH")
    if manifest["image_pins"] != expected_image_pins:
        raise _Blocked("IMAGE_PINS_MISMATCH")
    if manifest["expires_utc"] != expected_expiry:
        raise _Blocked("EXPIRY_MISMATCH")
    return manifest_digest, expected_intent, expires_dt


def _persist_once(path: Path, payload: dict[str, Any], *, exists_code: str) -> None:
    try:
        offline_witness._persist(path, payload)
    except FileExistsError:
        raise _Blocked(exists_code) from None
    except OSError:
        raise _Blocked("PERSIST_FAILED") from None


def _lock_result_file(snap: _TrustSnapshot, filename: str) -> None:
    _, dir_fd, dir_st = _open_authority_dir(str(snap.root))
    try:
        if (dir_st.st_dev, dir_st.st_ino) != (snap.dir_dev, snap.dir_ino):
            raise _Blocked("TRUST_SNAPSHOT_DRIFT")
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(filename, flags, dir_fd=dir_fd)
        except OSError:
            raise _Blocked("PERSIST_FAILED") from None
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1 or fst.st_uid != os.geteuid():
                raise _Blocked("PERSIST_FAILED")
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        except OSError:
            raise _Blocked("PERSIST_FAILED") from None
        finally:
            os.close(fd)
        try:
            os.fsync(dir_fd)
        except OSError:
            raise _Blocked("PERSIST_FAILED") from None
    finally:
        os.close(dir_fd)


def _build_output(state: str, reason_code: str, digests: _Digests) -> dict[str, Any]:
    safe_reason = reason_code if reason_code in _SAFE_REASONS else "INTERNAL_ERROR"
    required = (
        digests.synthetic_run_digest,
        digests.manifest_digest,
        digests.authority_intent_digest,
        digests.pair_digest,
        digests.trust_snapshot_digest,
        digests.pair_result_digest,
        digests.pair_canonical_digest,
    )
    if state != "VERIFIED_OFFLINE" or safe_reason != "OK" or not all(
        type(item) is str and _DIGEST_RE.fullmatch(item) is not None for item in required
    ):
        if state == "VERIFIED_OFFLINE":
            safe_reason = "INTERNAL_INCONSISTENCY"
        state = "BLOCKED"
    body: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "state": state,
        "reason_code": safe_reason,
        "synthetic": True,
        "operational": "BLOCKED",
        "dispatch_available": False,
        "release": False,
        "retry": False,
        "effect_authorized": False,
        "digests": {
            "synthetic_run_digest": digests.synthetic_run_digest,
            "manifest_digest": digests.manifest_digest,
            "authority_intent_digest": digests.authority_intent_digest,
            "pair_digest": digests.pair_digest,
            "trust_snapshot_digest": digests.trust_snapshot_digest,
            "pair_result_digest": digests.pair_result_digest,
            "pair_canonical_digest": digests.pair_canonical_digest,
        },
    }
    body["digests"]["output_digest"] = _jcs_digest(body)
    return body


def _run_rehearsal(authority_dir: str, raw_stdin: bytes, digests: _Digests) -> dict[str, Any]:
    envelope = _parse_strict_json(raw_stdin, "INVALID_ENVELOPE_JSON")
    if type(envelope) is not dict or set(envelope) != _ENVELOPE_KEYS:
        raise _Blocked("INVALID_ENVELOPE_SCHEMA")
    manifest = envelope["manifest"]
    sig_bytes = _decode_role_hex(envelope["signatures"], _HEX128_RE, "INVALID_SIGNATURES")
    pair = envelope["pair"]
    if type(pair) is not dict or set(pair) != _PAIR_KEYS:
        raise _Blocked("INVALID_PAIR_SCHEMA")
    pair_digest = _jcs_digest(pair)
    digests.pair_digest = pair_digest

    t0 = _read_monotonic()
    snap1 = _load_trust_snapshot(authority_dir)
    digests.trust_snapshot_digest = snap1.raw_digest
    digests.synthetic_run_digest = snap1.run

    manifest_digest, intent_digest, expires_dt = _verify_snapshot(
        snap1, manifest, sig_bytes, pair_digest, eval_at=snap1.at_str
    )
    digests.manifest_digest = manifest_digest
    digests.authority_intent_digest = intent_digest

    run_hex = snap1.run.removeprefix("sha256:")
    claim_path = snap1.root / run_hex
    intent_path = claim_path.with_suffix(".intent")
    result_path = claim_path.with_suffix(".result")
    if os.path.lexists(intent_path) or os.path.lexists(result_path):
        raise _Blocked("RUN_ALREADY_RESERVED")

    base_record = {
        "synthetic_run_digest": snap1.run,
        "manifest_digest": manifest_digest,
        "authority_intent_digest": intent_digest,
        "pair_digest": pair_digest,
        "trust_snapshot_digest": snap1.raw_digest,
        "synthetic": True,
        "operational": "BLOCKED",
        "effect_authorized": False,
    }
    _persist_once(
        claim_path,
        {"schema": CLAIM_SCHEMA, **base_record},
        exists_code="RUN_ALREADY_RESERVED",
    )
    _persist_once(
        intent_path,
        {"schema": INTENT_SCHEMA, "expires_utc": manifest["expires_utc"], **base_record},
        exists_code="RUN_ALREADY_RESERVED",
    )

    t_pre = _read_monotonic()
    if t_pre < t0:
        raise _Blocked("CLOCK_REGRESSION")
    remaining = (expires_dt - snap1.at_dt).total_seconds() - (t_pre - t0)
    if remaining <= 0.0:
        raise _Blocked("EXPIRED")
    pair_timeout = min(h31_pair.DEFAULT_TIMEOUT_SECONDS, remaining)

    try:
        pair_res = h31_pair.compare(pair, timeout_s=pair_timeout)
    except Exception:
        raise _Blocked("PAIR_EXECUTION_FAILED") from None

    if (
        type(pair_res) is not dict
        or pair_res.get("schema") != h31_pair.RESULT_SCHEMA
        or pair_res.get("synthetic") is not True
        or pair_res.get("effect_authorized") is not False
        or pair_res.get("operational") != "BLOCKED"
    ):
        raise _Blocked("PAIR_BLOCKED")
    res_digests = pair_res.get("digests")
    if type(res_digests) is dict:
        res_sha = res_digests.get("result_sha256")
        if type(res_sha) is str and _HEX64_RE.fullmatch(res_sha) is not None:
            digests.pair_result_digest = "sha256:" + res_sha
    if pair_res.get("status") != "VERIFIED" or pair_res.get("reason_code") != "OK":
        raise _Blocked("PAIR_BLOCKED")
    cand_sha = res_digests.get("candidate_canonical_sha256") if type(res_digests) is dict else None
    ref_sha = res_digests.get("reference_canonical_sha256") if type(res_digests) is dict else None
    if (
        type(cand_sha) is not str
        or _HEX64_RE.fullmatch(cand_sha) is None
        or cand_sha != ref_sha
        or digests.pair_result_digest is None
    ):
        raise _Blocked("PAIR_BLOCKED")
    unsigned = dict(res_digests)
    reported = unsigned.pop("result_sha256")
    if (reported != h31_pair._sha256_json(h31_pair.RESULT_SCHEMA, dict(pair_res, digests=unsigned))
            or unsigned.get("envelope_sha256") != h31_pair._sha256_json("smart_ads.h31.pair_envelope.v1", pair)
            or _jcs_digest(pair) != pair_digest):
        raise _Blocked("PAIR_BLOCKED")
    digests.pair_canonical_digest = "sha256:" + cand_sha

    t1 = _read_monotonic()
    if t1 < t_pre or t1 < t0:
        raise _Blocked("CLOCK_REGRESSION")
    effective_at = snap1.at_dt + timedelta(seconds=t1 - t0)
    if effective_at >= expires_dt:
        raise _Blocked("EXPIRED")

    snap2 = _load_trust_snapshot(authority_dir)
    if snap2.at_dt < snap1.at_dt:
        raise _Blocked("CLOCK_REGRESSION")
    manifest_digest2, intent_digest2, _ = _verify_snapshot(
        snap2, manifest, sig_bytes, pair_digest, eval_at=effective_at
    )
    if (
        not _same_snapshot(snap1, snap2)
        or manifest_digest2 != manifest_digest
        or intent_digest2 != intent_digest
    ):
        raise _Blocked("TRUST_SNAPSHOT_DRIFT")

    closed_at = _read_monotonic()
    if closed_at < t1:
        raise _Blocked("CLOCK_REGRESSION")
    if closed_at - t0 >= (expires_dt - snap1.at_dt).total_seconds():
        raise _Blocked("EXPIRED")
    output = _build_output("VERIFIED_OFFLINE", "OK", digests)
    if output["state"] != "VERIFIED_OFFLINE":
        raise _Blocked("INTERNAL_INCONSISTENCY")
    staged = result_path.with_suffix(".pending")
    _persist_once(staged, output, exists_code="RESULT_ALREADY_EXISTS")
    _lock_result_file(snap2, staged.name)
    _, fd, info = _open_authority_dir(str(snap2.root))
    try:
        if (info.st_dev, info.st_ino) != (snap2.dir_dev, snap2.dir_ino):
            raise _Blocked("TRUST_SNAPSHOT_DRIFT")
        os.link(staged.name, result_path.name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(staged.name, dir_fd=fd)
        os.fsync(fd)
    except FileExistsError:
        raise _Blocked("RESULT_ALREADY_EXISTS") from None
    except OSError:
        raise _Blocked("PERSIST_FAILED") from None
    finally:
        os.close(fd)
    return output


def _write_json_line(stream: Any, payload: dict[str, Any]) -> None:
    line = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    stream.write(line + "\n")
    stream.flush()


def main(
    argv: list[str] | None = None,
    *,
    stdin_stream: Any = None,
    stdout_stream: Any = None,
) -> int:
    args = list(sys.argv[1:]) if argv is None else list(argv)
    out = stdout_stream if stdout_stream is not None else sys.stdout
    digests = _Digests()
    try:
        if len(args) != 1:
            raise _Blocked("INVALID_CLI_ARGS")
        stream = stdin_stream if stdin_stream is not None else sys.stdin
        if getattr(stream, "isatty", lambda: False)():
            raise _Blocked("INVALID_CLI_ARGS")
        raw_stdin = _read_bounded_stream(stream, MAX_STDIN_BYTES)
        result = _run_rehearsal(args[0], raw_stdin, digests)
    except _Blocked as exc:
        result = _build_output("BLOCKED", exc.code, digests)
    except Exception:
        result = _build_output("BLOCKED", "INTERNAL_ERROR", digests)
    _write_json_line(out, result)
    return 0 if result["state"] == "VERIFIED_OFFLINE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
