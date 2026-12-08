"""In-process OpenSSL 3 libcrypto Ed25519 accelerator with strict CLI fallback."""
from __future__ import annotations

import base64
from pathlib import Path
import sys
from typing import Any

try:
    import ctypes
except ImportError:
    ctypes = None

_EVP_PKEY_ED25519 = 1087
_DER_ED25519_PKCS8_HEADER = bytes.fromhex("302e020100300506032b657004220420")
_DER_ED25519_SPKI_HEADER = bytes.fromhex("302a300506032b6570032100")

_LIB_SENTINEL: Any = object()
_CACHED_LIB: Any = _LIB_SENTINEL


def _candidate_library_names() -> tuple[str, ...]:
    if sys.platform.startswith("linux"):
        return ("libcrypto.so.3",)
    if sys.platform == "darwin":
        return (
            "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
            "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        )
    return ()


def _bind_libcrypto(lib: ctypes.CDLL) -> ctypes.CDLL | None:
    required = (
        "EVP_PKEY_new_raw_private_key",
        "EVP_PKEY_new_raw_public_key",
        "EVP_PKEY_get_raw_public_key",
        "EVP_PKEY_free",
        "EVP_MD_CTX_new",
        "EVP_MD_CTX_free",
        "EVP_DigestSignInit",
        "EVP_DigestSign",
        "EVP_DigestVerifyInit",
        "EVP_DigestVerify",
    )
    if any(not hasattr(lib, name) for name in required):
        return None
    c_vp, c_sz, c_cp, c_int = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int
    lib.EVP_PKEY_new_raw_private_key.argtypes = [c_int, c_vp, c_cp, c_sz]
    lib.EVP_PKEY_new_raw_private_key.restype = c_vp
    lib.EVP_PKEY_new_raw_public_key.argtypes = [c_int, c_vp, c_cp, c_sz]
    lib.EVP_PKEY_new_raw_public_key.restype = c_vp
    lib.EVP_PKEY_get_raw_public_key.argtypes = [c_vp, c_cp, ctypes.POINTER(c_sz)]
    lib.EVP_PKEY_get_raw_public_key.restype = c_int
    lib.EVP_PKEY_free.argtypes = [c_vp]
    lib.EVP_PKEY_free.restype = None
    lib.EVP_MD_CTX_new.argtypes = []
    lib.EVP_MD_CTX_new.restype = c_vp
    lib.EVP_MD_CTX_free.argtypes = [c_vp]
    lib.EVP_MD_CTX_free.restype = None
    lib.EVP_DigestSignInit.argtypes = [c_vp, c_vp, c_vp, c_vp, c_vp]
    lib.EVP_DigestSignInit.restype = c_int
    lib.EVP_DigestSign.argtypes = [c_vp, c_cp, ctypes.POINTER(c_sz), c_cp, c_sz]
    lib.EVP_DigestSign.restype = c_int
    lib.EVP_DigestVerifyInit.argtypes = [c_vp, c_vp, c_vp, c_vp, c_vp]
    lib.EVP_DigestVerifyInit.restype = c_int
    lib.EVP_DigestVerify.argtypes = [c_vp, c_cp, c_sz, c_cp, c_sz]
    lib.EVP_DigestVerify.restype = c_int
    if hasattr(lib, "ERR_clear_error"):
        lib.ERR_clear_error.argtypes = []
        lib.ERR_clear_error.restype = None
    return lib


def _clear_errors(lib: ctypes.CDLL) -> None:
    if hasattr(lib, "ERR_clear_error"):
        lib.ERR_clear_error()


def _get_lib() -> ctypes.CDLL | None:
    global _CACHED_LIB
    if ctypes is None:
        return None
    if _CACHED_LIB is not _LIB_SENTINEL:
        return _CACHED_LIB
    for cand in _candidate_library_names():
        try:
            loaded = _bind_libcrypto(ctypes.CDLL(cand))
        except OSError:
            continue
        if loaded is not None:
            _CACHED_LIB = loaded
            return loaded
    _CACHED_LIB = None
    return None


def _parse_standard_pem_der(path: Path, expected_kind: str) -> bytes | None:
    try:
        raw_text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        return None
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    if len(lines) < 3:
        return None
    begin, end = f"-----BEGIN {expected_kind}-----", f"-----END {expected_kind}-----"
    if lines[0] != begin or lines[-1] != end:
        return None
    if any(line.startswith("-----") for line in lines[1:-1]):
        return None
    try:
        return base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        return None


def is_available() -> bool:
    """Return True if versioned OpenSSL 3 libcrypto Ed25519 primitives loaded cleanly."""
    return _get_lib() is not None


def try_raw_public_key_from_pem(path: Path) -> bytes | None:
    """Extract raw 32-byte Ed25519 public key from standard unencrypted PEM, or None."""
    lib = _get_lib()
    if lib is None:
        return None
    pub_der = _parse_standard_pem_der(path, "PUBLIC KEY")
    if pub_der is not None:
        if len(pub_der) == 44 and pub_der[:12] == _DER_ED25519_SPKI_HEADER:
            return pub_der[12:]
        return None
    priv_der = _parse_standard_pem_der(path, "PRIVATE KEY")
    if (
        priv_der is None
        or len(priv_der) != 48
        or priv_der[:16] != _DER_ED25519_PKCS8_HEADER
    ):
        return None
    pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_ED25519, None, priv_der[16:], 32)
    if not pkey:
        _clear_errors(lib)
        return None
    try:
        pub_buf = ctypes.create_string_buffer(32)
        pub_len = ctypes.c_size_t(32)
        if lib.EVP_PKEY_get_raw_public_key(pkey, pub_buf, ctypes.byref(pub_len)) != 1:
            return None
        if pub_len.value != 32:
            return None
        return pub_buf.raw[:32]
    finally:
        lib.EVP_PKEY_free(pkey)
        _clear_errors(lib)


def try_sign_ed25519_pem(path: Path, msg: bytes) -> bytes | None:
    """Sign `msg` using an unencrypted PKCS#8 Ed25519 private key PEM, or None."""
    lib = _get_lib()
    if lib is None:
        return None
    priv_der = _parse_standard_pem_der(path, "PRIVATE KEY")
    if (
        priv_der is None
        or len(priv_der) != 48
        or priv_der[:16] != _DER_ED25519_PKCS8_HEADER
    ):
        return None
    pkey = lib.EVP_PKEY_new_raw_private_key(_EVP_PKEY_ED25519, None, priv_der[16:], 32)
    if not pkey:
        _clear_errors(lib)
        return None
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(pkey)
        _clear_errors(lib)
        return None
    try:
        if lib.EVP_DigestSignInit(ctx, None, None, None, pkey) != 1:
            return None
        sig_buf = ctypes.create_string_buffer(64)
        sig_len = ctypes.c_size_t(64)
        if lib.EVP_DigestSign(ctx, sig_buf, ctypes.byref(sig_len), msg, len(msg)) != 1:
            return None
        if sig_len.value != 64:
            return None
        return sig_buf.raw[:64]
    finally:
        lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)
        _clear_errors(lib)


def try_verify_ed25519(raw32: bytes, msg: bytes, sig: bytes) -> bool | None:
    """Verify Ed25519 `(raw32, msg, sig)` via libcrypto, or None if unavailable."""
    lib = _get_lib()
    if lib is None:
        return None
    if len(raw32) != 32 or len(sig) != 64:
        return False
    pkey = lib.EVP_PKEY_new_raw_public_key(_EVP_PKEY_ED25519, None, raw32, 32)
    if not pkey:
        _clear_errors(lib)
        return None
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        lib.EVP_PKEY_free(pkey)
        _clear_errors(lib)
        return None
    try:
        if lib.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
            return None
        result = lib.EVP_DigestVerify(ctx, sig, 64, msg, len(msg))
        return result == 1 if result in (0, 1) else None
    finally:
        lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)
        _clear_errors(lib)
