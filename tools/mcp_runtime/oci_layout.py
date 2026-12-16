"""Deterministic OCI Image Layout fixtures for structural verification (NON-PRODUCTION).

The Containerfile builds the executable image from the pinned Python base,
installed wheel, and external runtime dependencies.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import gzip
import hashlib
import io
from pathlib import Path, PurePosixPath
import re
import tarfile
from typing import Any, Final

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError, validate_sha256_prefixed

OCI_LAYOUT_VERSION: Final[str] = "1.0.0"
OCI_INDEX_MEDIA_TYPE: Final[str] = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST_MEDIA_TYPE: Final[str] = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE: Final[str] = "application/vnd.oci.image.config.v1+json"
OCI_LAYER_MEDIA_TYPE: Final[str] = "application/vnd.oci.image.layer.v1.tar+gzip"
_NONROOT_USER: Final[str] = "65532:65532"
_SENSITIVE_ENV_TOKENS: Final[tuple[str, ...]] = ("PASSWORD=", "SECRET=", "TOKEN=", "DATABASE_URL=", "DSN=", "PRIVATE_KEY=")
_RUNTIME_MODE: Final[str] = "mcp_runtime_non_production"
_ENTRY_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9._-]+)*\Z")
_PORT_TCP_RE: Final[re.Pattern[str]] = re.compile(r"\A([0-9]{1,5})/tcp\Z")
_SAFE_ENV_KEYS: Final[frozenset[str]] = frozenset({"PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "PYTHONNOUSERSITE", "PATH"})
_MAX_LAYER_UNCOMPRESSED_BYTES: Final[int] = 32 * 1024 * 1024
_READ_CHUNK_BYTES: Final[int] = 65_536
_DEFAULT_ENTRYPOINT: Final[tuple[str, ...]] = ("python3", "-I", "/app/tools/mcp_runtime/__main__.py")


@dataclass(frozen=True, slots=True)
class OciAppBundleSpec:
    """Verified digest pins for a generated application OCI image layout."""

    layout_dir: Path
    manifest_digest: str
    config_digest: str
    layer_digest: str
    diff_id: str
    entrypoint: tuple[str, ...]
    exposed_port: int
    effect_authorized: str
    runtime_mode: str


def _sha256_prefixed(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _normalize_tar_path(raw_path: str) -> str:
    if type(raw_path) is not str or not raw_path or raw_path.startswith("/") or "\\" in raw_path or "//" in raw_path:
        raise ClosedValidationError("oci_layout: invalid tar entry path")
    posix = PurePosixPath(raw_path)
    if not posix.parts or any(part in {".", ".."} for part in posix.parts):
        raise ClosedValidationError("oci_layout: invalid or traversal segment in tar entry path")
    cleaned = posix.as_posix()
    if not _ENTRY_RE.fullmatch(cleaned) or cleaned != raw_path:
        raise ClosedValidationError("oci_layout: non-canonical or disallowed tar entry path")
    return cleaned


def _build_deterministic_layer_tar_gz(entries: Mapping[str, bytes], *, executable_paths: frozenset[str]) -> tuple[bytes, str]:
    if not isinstance(entries, Mapping) or not entries:
        raise ClosedValidationError("oci_layout: entries must be a non-empty Mapping")
    dedup: dict[str, bytes] = {}
    for raw_path, payload in entries.items():
        if type(payload) is not bytes:
            raise ClosedValidationError("oci_layout: layer entry payload must be bytes")
        cleaned = _normalize_tar_path(raw_path)
        if cleaned in dedup:
            raise ClosedValidationError("oci_layout: duplicate tar entry path")
        dedup[cleaned] = payload
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for rel_path in sorted(dedup):
            payload = dedup[rel_path]
            info = tarfile.TarInfo(name=rel_path)
            info.size = len(payload)
            info.mode = 0o755 if rel_path in executable_paths else 0o644
            info.uid, info.gid = 0, 0
            info.uname, info.gname = "root", "root"
            info.mtime = 0
            tf.addfile(info, io.BytesIO(payload))
    raw_tar = tar_buf.getvalue()
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", compresslevel=6, mtime=0) as gz:
        gz.write(raw_tar)
    return gz_buf.getvalue(), _sha256_prefixed(raw_tar)


def _ensure_safe_dir(path: Path) -> None:
    if path.is_symlink():
        raise ClosedValidationError("oci_layout: symlink directory forbidden")
    if path.exists() and not path.is_dir():
        raise ClosedValidationError("oci_layout: expected directory path")


def _write_regular_file(path: Path, payload: bytes) -> None:
    if path.is_symlink() or path.exists():
        raise ClosedValidationError("oci_layout: target output file or symlink already exists")
    path.write_bytes(payload)


def _read_regular_file(path: Path, label: str, *, max_bytes: int = _MAX_LAYER_UNCOMPRESSED_BYTES) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ClosedValidationError(f"oci_layout: missing or symlink {label}")
    try:
        if path.lstat().st_size > max_bytes:
            raise ClosedValidationError(f"oci_layout: {label} exceeds max blob size")
        return path.read_bytes()
    except ClosedValidationError:
        raise
    except OSError:
        raise ClosedValidationError(f"oci_layout: unreadable {label}") from None


def _write_blob(blobs_dir: Path, payload: bytes) -> tuple[str, int]:
    digest = _sha256_prefixed(payload)
    _write_regular_file(blobs_dir / digest.split(":", 1)[1], payload)
    return digest, len(payload)


def _read_verified_blob(blobs_dir: Path, expected_digest: object, expected_size: object) -> bytes:
    if type(expected_digest) is not str:
        raise ClosedValidationError("oci_layout: invalid blob digest")
    validate_sha256_prefixed(expected_digest, field_name="oci_layout.digest")
    if type(expected_size) is not int or expected_size < 0:
        raise ClosedValidationError("oci_layout: invalid blob size")
    raw = _read_regular_file(blobs_dir / expected_digest.split(":", 1)[1], "blob")
    if _sha256_prefixed(raw) != expected_digest or len(raw) != expected_size:
        raise ClosedValidationError("oci_layout: blob digest or size mismatch")
    return raw


def _build_config_doc(checked_entry: tuple[str, ...], exposed_port: int, diff_id: str) -> bytes:
    config_doc: dict[str, Any] = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "User": _NONROOT_USER,
            "ExposedPorts": {f"{exposed_port}/tcp": {}},
            "Env": ["PYTHONDONTWRITEBYTECODE=1", "PYTHONUNBUFFERED=1", "PYTHONNOUSERSITE=1", "PATH=/usr/local/bin:/usr/bin:/bin"],
            "Entrypoint": list(checked_entry),
            "WorkingDir": "/app",
            "StopSignal": "SIGTERM",
            "Labels": {
                "org.opencontainers.image.title": "smart-ads-mcp-runtime",
                "smart_ads.runtime_mode": _RUNTIME_MODE,
                "smart_ads.effect_authorized": "false",
            },
        },
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
    }
    return canonicalize_jcs(config_doc)


def build_mcp_app_oci_layout(
    output_dir: Path,
    *,
    entries: Mapping[str, bytes],
    entrypoint: Sequence[str] = _DEFAULT_ENTRYPOINT,
    exposed_port: int = 8080,
    executable_paths: Sequence[str] = (),
) -> OciAppBundleSpec:
    """Build a deterministic single-layer OCI Image Layout v1.1 from caller-supplied fixture bytes."""
    if not isinstance(output_dir, Path):
        raise ClosedValidationError("oci_layout: output_dir must be Path")
    if type(exposed_port) is not int or not (1 <= exposed_port <= 65_535):
        raise ClosedValidationError("oci_layout: exposed_port must be 1..65535")
    if isinstance(entrypoint, (str, bytes)) or not isinstance(entrypoint, Sequence) or not entrypoint:
        raise ClosedValidationError("oci_layout: entrypoint must be non-empty Sequence[str]")
    if not all(type(x) is str and x for x in entrypoint):
        raise ClosedValidationError("oci_layout: entrypoint elements must be exact non-empty str")
    checked_entry = tuple(entrypoint)
    _ensure_safe_dir(output_dir)
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ClosedValidationError("oci_layout: output_dir must be absent or empty")
    blobs_root = output_dir / "blobs"
    blobs_dir = blobs_root / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True)
    _ensure_safe_dir(blobs_root)
    _ensure_safe_dir(blobs_dir)
    exec_set = frozenset(_normalize_tar_path(p) for p in executable_paths)
    layer_gz, diff_id = _build_deterministic_layer_tar_gz(entries, executable_paths=exec_set)
    layer_digest, layer_size = _write_blob(blobs_dir, layer_gz)
    config_digest, config_size = _write_blob(blobs_dir, _build_config_doc(checked_entry, exposed_port, diff_id))
    manifest_doc: dict[str, Any] = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {"mediaType": OCI_CONFIG_MEDIA_TYPE, "digest": config_digest, "size": config_size},
        "layers": [{"mediaType": OCI_LAYER_MEDIA_TYPE, "digest": layer_digest, "size": layer_size}],
    }
    manifest_digest, manifest_size = _write_blob(blobs_dir, canonicalize_jcs(manifest_doc))
    index_doc = {
        "schemaVersion": 2,
        "mediaType": OCI_INDEX_MEDIA_TYPE,
        "manifests": [{"mediaType": OCI_MANIFEST_MEDIA_TYPE, "digest": manifest_digest, "size": manifest_size}],
    }
    _write_regular_file(output_dir / "oci-layout", canonicalize_jcs({"imageLayoutVersion": OCI_LAYOUT_VERSION}))
    _write_regular_file(output_dir / "index.json", canonicalize_jcs(index_doc))
    return OciAppBundleSpec(
        output_dir, manifest_digest, config_digest, layer_digest, diff_id, checked_entry,
        exposed_port, "false", _RUNTIME_MODE,
    )


def _verify_config_doc(config: Mapping[str, Any], *, expected_diff_id: str) -> tuple[tuple[str, ...], int]:
    if config.get("architecture") != "amd64" or config.get("os") != "linux":
        raise ClosedValidationError("oci_layout: architecture/os mismatch")
    cfg, rootfs = config.get("config"), config.get("rootfs")
    if not isinstance(cfg, dict) or not isinstance(rootfs, dict):
        raise ClosedValidationError("oci_layout: malformed image config structure")
    if cfg.get("User") != _NONROOT_USER or cfg.get("StopSignal") != "SIGTERM":
        raise ClosedValidationError("oci_layout: non-root User and SIGTERM required")
    labels = cfg.get("Labels")
    if not isinstance(labels, dict) or labels.get("smart_ads.effect_authorized") != "false" or labels.get("smart_ads.runtime_mode") != _RUNTIME_MODE:
        raise ClosedValidationError("oci_layout: missing NON-PRODUCTION or effect_authorized=false label")
    env = cfg.get("Env")
    if not isinstance(env, list) or any(
        type(e) is not str
        or "=" not in e
        or e.split("=", 1)[0] not in _SAFE_ENV_KEYS
        or any(tok in e.upper() for tok in _SENSITIVE_ENV_TOKENS)
        for e in env
    ):
        raise ClosedValidationError("oci_layout: sensitive or invalid Env entry")
    if rootfs.get("type") != "layers" or rootfs.get("diff_ids") != [expected_diff_id]:
        raise ClosedValidationError("oci_layout: diff_id mismatch against layer tarball")
    exposed = cfg.get("ExposedPorts")
    if not isinstance(exposed, dict) or len(exposed) != 1:
        raise ClosedValidationError("oci_layout: expected exactly one ExposedPorts key")
    port_key = next(iter(exposed))
    m_port = _PORT_TCP_RE.fullmatch(port_key) if type(port_key) is str else None
    if m_port is None or not (1 <= int(m_port.group(1)) <= 65_535):
        raise ClosedValidationError("oci_layout: invalid ExposedPorts key")
    entrypoint = cfg.get("Entrypoint")
    if (
        not isinstance(entrypoint, list)
        or len(entrypoint) < 2
        or not all(type(x) is str and x for x in entrypoint)
        or entrypoint[0] != "python3"
        or "-I" not in entrypoint[1:]
    ):
        raise ClosedValidationError("oci_layout: invalid Entrypoint")
    return tuple(entrypoint), int(m_port.group(1))


def _decompress_gzip_bounded(layer_gz: bytes) -> bytes:
    chunks: list[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(layer_gz), mode="rb") as gz:
            while True:
                piece = gz.read(_READ_CHUNK_BYTES)
                if not piece:
                    return b"".join(chunks)
                total += len(piece)
                if total > _MAX_LAYER_UNCOMPRESSED_BYTES:
                    raise ClosedValidationError("oci_layout: layer exceeds max uncompressed size")
                chunks.append(piece)
    except ClosedValidationError:
        raise
    except (OSError, EOFError):
        raise ClosedValidationError("oci_layout: corrupt gzip layer stream") from None


def _verify_layer_gz(layer_gz: bytes) -> str:
    raw_tar = _decompress_gzip_bounded(layer_gz)
    seen: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            for member in tf.getmembers():
                cleaned = _normalize_tar_path(member.name)
                if cleaned in seen:
                    raise ClosedValidationError("oci_layout: duplicate layer entry")
                seen.add(cleaned)
                if member.issym() or member.islnk() or not member.isreg():
                    raise ClosedValidationError("oci_layout: only regular files allowed in layer tar")
                if member.mode & 0o7022:
                    raise ClosedValidationError("oci_layout: writable or special mode bits forbidden in layer tar")
                if member.uid != 0 or member.gid != 0:
                    raise ClosedValidationError("oci_layout: non-root file ownership required in layer tar")
    except ClosedValidationError:
        raise
    except (tarfile.TarError, EOFError, OSError):
        raise ClosedValidationError("oci_layout: corrupt tar layer archive") from None
    return _sha256_prefixed(raw_tar)


def verify_mcp_app_oci_layout(layout_dir: Path) -> OciAppBundleSpec:
    """Verify all digests, diff_ids, non-root user, labels, and safe tar entries in an OCI layout."""
    if not isinstance(layout_dir, Path) or layout_dir.is_symlink() or not layout_dir.is_dir():
        raise ClosedValidationError("oci_layout: layout_dir must be non-symlink directory")
    layout_marker = loads_strict_json(_read_regular_file(layout_dir / "oci-layout", "oci-layout"))
    if not isinstance(layout_marker, dict) or layout_marker.get("imageLayoutVersion") != OCI_LAYOUT_VERSION:
        raise ClosedValidationError("oci_layout: invalid oci-layout version marker")
    index_doc = loads_strict_json(_read_regular_file(layout_dir / "index.json", "index.json"))
    if not isinstance(index_doc, dict) or index_doc.get("schemaVersion") != 2 or index_doc.get("mediaType") != OCI_INDEX_MEDIA_TYPE:
        raise ClosedValidationError("oci_layout: invalid index.json")
    manifests = index_doc.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        raise ClosedValidationError("oci_layout: expected single manifest descriptor")
    m_desc = manifests[0]
    if m_desc.get("mediaType") != OCI_MANIFEST_MEDIA_TYPE:
        raise ClosedValidationError("oci_layout: invalid manifest descriptor mediaType")
    blobs_root = layout_dir / "blobs"
    blobs_dir = blobs_root / "sha256"
    if blobs_root.is_symlink() or blobs_dir.is_symlink() or not blobs_dir.is_dir():
        raise ClosedValidationError("oci_layout: invalid or symlink blobs directory")
    manifest = loads_strict_json(_read_verified_blob(blobs_dir, m_desc.get("digest"), m_desc.get("size")))
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST_MEDIA_TYPE:
        raise ClosedValidationError("oci_layout: invalid manifest")
    cfg_desc, layers = manifest.get("config"), manifest.get("layers")
    if not isinstance(cfg_desc, dict) or cfg_desc.get("mediaType") != OCI_CONFIG_MEDIA_TYPE or not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict) or layers[0].get("mediaType") != OCI_LAYER_MEDIA_TYPE:
        raise ClosedValidationError("oci_layout: invalid manifest config or layers")
    diff_id = _verify_layer_gz(_read_verified_blob(blobs_dir, layers[0].get("digest"), layers[0].get("size")))
    cfg_doc = loads_strict_json(_read_verified_blob(blobs_dir, cfg_desc.get("digest"), cfg_desc.get("size")))
    if not isinstance(cfg_doc, dict):
        raise ClosedValidationError("oci_layout: config must be JSON object")
    entrypoint, port = _verify_config_doc(cfg_doc, expected_diff_id=diff_id)
    return OciAppBundleSpec(
        layout_dir, str(m_desc["digest"]), str(cfg_desc["digest"]), str(layers[0]["digest"]),
        diff_id, entrypoint, port, "false", _RUNTIME_MODE,
    )
