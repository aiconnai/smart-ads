"""Deterministic portable OCI Image Layout v1.1 builder and verifier for ``mcp_runtime`` (NON-PRODUCTION)."""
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
_SENSITIVE_ENV_PREFIXES: Final[tuple[str, ...]] = ("PASSWORD=", "SECRET=", "TOKEN=", "DATABASE_URL=", "DSN=")
_RUNTIME_MODE: Final[str] = "mcp_runtime_non_production"
_ENTRY_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z")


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
    if type(raw_path) is not str or not raw_path or raw_path.startswith("/") or "\\" in raw_path:
        raise ClosedValidationError("oci_layout: invalid tar entry path")
    posix = PurePosixPath(raw_path)
    if ".." in posix.parts or "." in posix.parts:
        raise ClosedValidationError("oci_layout: traversal segment forbidden in tar entry path")
    cleaned = posix.as_posix()
    if not _ENTRY_RE.fullmatch(cleaned):
        raise ClosedValidationError("oci_layout: disallowed character in tar entry path")
    return cleaned


def _build_deterministic_layer_tar_gz(entries: Mapping[str, bytes], *, executable_paths: frozenset[str]) -> tuple[bytes, str]:
    if not isinstance(entries, Mapping) or not entries:
        raise ClosedValidationError("oci_layout: entries must be a non-empty Mapping")
    normalized: list[tuple[str, bytes]] = []
    for raw_path, payload in entries.items():
        if type(payload) is not bytes:
            raise ClosedValidationError("oci_layout: layer entry payload must be bytes")
        normalized.append((_normalize_tar_path(raw_path), payload))
    normalized.sort(key=lambda item: item[0])
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for rel_path, payload in normalized:
            info = tarfile.TarInfo(name=rel_path)
            info.size = len(payload)
            info.mode = 0o755 if rel_path in executable_paths else 0o644
            info.uid = 65532
            info.gid = 65532
            info.uname = "nonroot"
            info.gname = "nonroot"
            info.mtime = 0
            tf.addfile(info, io.BytesIO(payload))
    raw_tar = tar_buf.getvalue()
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", compresslevel=6, mtime=0) as gz:
        gz.write(raw_tar)
    return gz_buf.getvalue(), _sha256_prefixed(raw_tar)


def _write_blob(blobs_dir: Path, payload: bytes) -> tuple[str, int]:
    digest = _sha256_prefixed(payload)
    hex_digest = digest.split(":", 1)[1]
    (blobs_dir / hex_digest).write_bytes(payload)
    return digest, len(payload)


def _read_verified_blob(blobs_dir: Path, expected_digest: object, expected_size: object) -> bytes:
    if type(expected_digest) is not str:
        raise ClosedValidationError("oci_layout: invalid blob digest")
    validate_sha256_prefixed(expected_digest, field_name="oci_layout.digest")
    if type(expected_size) is not int or expected_size < 0:
        raise ClosedValidationError("oci_layout: invalid blob size")
    blob_path = blobs_dir / expected_digest.split(":", 1)[1]
    if blob_path.is_symlink() or not blob_path.is_file():
        raise ClosedValidationError("oci_layout: missing or symlink blob")
    raw = blob_path.read_bytes()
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
            "Env": [
                "PYTHONDONTWRITEBYTECODE=1",
                "PYTHONUNBUFFERED=1",
                "PYTHONNOUSERSITE=1",
                "PATH=/usr/local/bin:/usr/bin:/bin",
            ],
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
    entrypoint: Sequence[str] = ("python3", "-I", "-m", "tools.mcp_runtime"),
    exposed_port: int = 8080,
    executable_paths: Sequence[str] = (),
) -> OciAppBundleSpec:
    """Build a deterministic single-layer OCI Image Layout v1.1 directory for the non-root MCP server."""
    if not isinstance(output_dir, Path):
        raise ClosedValidationError("oci_layout: output_dir must be Path")
    if type(exposed_port) is not int or not (1 <= exposed_port <= 65_535):
        raise ClosedValidationError("oci_layout: exposed_port must be 1..65535")
    if isinstance(entrypoint, (str, bytes)) or not isinstance(entrypoint, Sequence) or not entrypoint:
        raise ClosedValidationError("oci_layout: entrypoint must be non-empty Sequence[str]")
    checked_entry = tuple(str(x) for x in entrypoint)
    if any(not x for x in checked_entry):
        raise ClosedValidationError("oci_layout: entrypoint elements must be non-empty")
    blobs_dir = output_dir / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True)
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
    (output_dir / "oci-layout").write_bytes(canonicalize_jcs({"imageLayoutVersion": OCI_LAYOUT_VERSION}))
    (output_dir / "index.json").write_bytes(canonicalize_jcs(index_doc))
    return OciAppBundleSpec(
        output_dir, manifest_digest, config_digest, layer_digest, diff_id, checked_entry,
        exposed_port, "false", _RUNTIME_MODE,
    )


def _verify_config_doc(config: Mapping[str, Any], *, expected_diff_id: str) -> tuple[tuple[str, ...], int]:
    cfg = config.get("config")
    rootfs = config.get("rootfs")
    if not isinstance(cfg, dict) or not isinstance(rootfs, dict):
        raise ClosedValidationError("oci_layout: malformed image config structure")
    if cfg.get("User") != _NONROOT_USER or cfg.get("StopSignal") != "SIGTERM":
        raise ClosedValidationError("oci_layout: non-root User and SIGTERM required")
    labels = cfg.get("Labels")
    if not isinstance(labels, dict):
        raise ClosedValidationError("oci_layout: missing Labels")
    if labels.get("smart_ads.effect_authorized") != "false" or labels.get("smart_ads.runtime_mode") != _RUNTIME_MODE:
        raise ClosedValidationError("oci_layout: missing NON-PRODUCTION or effect_authorized=false label")
    env = cfg.get("Env")
    if not isinstance(env, list) or any(type(e) is not str or any(e.upper().startswith(p) for p in _SENSITIVE_ENV_PREFIXES) for e in env):
        raise ClosedValidationError("oci_layout: sensitive or invalid Env entry")
    if rootfs.get("type") != "layers" or rootfs.get("diff_ids") != [expected_diff_id]:
        raise ClosedValidationError("oci_layout: diff_id mismatch against layer tarball")
    exposed = cfg.get("ExposedPorts")
    if not isinstance(exposed, dict) or len(exposed) != 1:
        raise ClosedValidationError("oci_layout: expected exactly one ExposedPorts key")
    port_key = next(iter(exposed))
    if not port_key.endswith("/tcp") or not port_key[:-4].isdigit():
        raise ClosedValidationError("oci_layout: invalid ExposedPorts key")
    entrypoint = cfg.get("Entrypoint")
    if not isinstance(entrypoint, list) or not entrypoint or not all(type(x) is str and x for x in entrypoint):
        raise ClosedValidationError("oci_layout: invalid Entrypoint")
    return tuple(entrypoint), int(port_key[:-4])


def _verify_layer_gz(layer_gz: bytes) -> str:
    raw_tar = gzip.decompress(layer_gz)
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for member in tf.getmembers():
            _normalize_tar_path(member.name)
            if member.issym() or member.islnk() or not member.isreg():
                raise ClosedValidationError("oci_layout: only regular files allowed in layer tar")
            if member.uid != 65532 or member.gid != 65532:
                raise ClosedValidationError("oci_layout: non-65532 ownership in layer tar")
    return _sha256_prefixed(raw_tar)


def verify_mcp_app_oci_layout(layout_dir: Path) -> OciAppBundleSpec:
    """Verify all digests, diff_ids, non-root user, labels, and safe tar entries in an OCI layout."""
    if not isinstance(layout_dir, Path) or not layout_dir.is_dir():
        raise ClosedValidationError("oci_layout: layout_dir must be existing directory")
    layout_marker = loads_strict_json((layout_dir / "oci-layout").read_bytes())
    if not isinstance(layout_marker, dict) or layout_marker.get("imageLayoutVersion") != OCI_LAYOUT_VERSION:
        raise ClosedValidationError("oci_layout: invalid oci-layout version marker")
    index_doc = loads_strict_json((layout_dir / "index.json").read_bytes())
    if not isinstance(index_doc, dict) or index_doc.get("mediaType") != OCI_INDEX_MEDIA_TYPE:
        raise ClosedValidationError("oci_layout: invalid index.json mediaType")
    manifests = index_doc.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        raise ClosedValidationError("oci_layout: expected single manifest descriptor")
    blobs_dir = layout_dir / "blobs" / "sha256"
    m_desc = manifests[0]
    manifest_bytes = _read_verified_blob(blobs_dir, m_desc.get("digest"), m_desc.get("size"))
    manifest = loads_strict_json(manifest_bytes)
    if not isinstance(manifest, dict) or manifest.get("mediaType") != OCI_MANIFEST_MEDIA_TYPE:
        raise ClosedValidationError("oci_layout: invalid manifest")
    cfg_desc = manifest.get("config")
    layers = manifest.get("layers")
    if not isinstance(cfg_desc, dict) or not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict):
        raise ClosedValidationError("oci_layout: invalid manifest config or layers")
    layer_bytes = _read_verified_blob(blobs_dir, layers[0].get("digest"), layers[0].get("size"))
    diff_id = _verify_layer_gz(layer_bytes)
    cfg_bytes = _read_verified_blob(blobs_dir, cfg_desc.get("digest"), cfg_desc.get("size"))
    cfg_doc = loads_strict_json(cfg_bytes)
    if not isinstance(cfg_doc, dict):
        raise ClosedValidationError("oci_layout: config must be JSON object")
    entrypoint, port = _verify_config_doc(cfg_doc, expected_diff_id=diff_id)
    return OciAppBundleSpec(
        layout_dir,
        str(m_desc["digest"]),
        str(cfg_desc["digest"]),
        str(layers[0]["digest"]),
        diff_id,
        entrypoint,
        port,
        "false",
        _RUNTIME_MODE,
    )
