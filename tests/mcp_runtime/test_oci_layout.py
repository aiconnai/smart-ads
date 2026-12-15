"""Deterministic application OCI Image Layout v1.1 builder and verifier tests."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from tools.mcp_runtime.oci_layout import (
    OCI_CONFIG_MEDIA_TYPE,
    OCI_INDEX_MEDIA_TYPE,
    OCI_LAYER_MEDIA_TYPE,
    OCI_MANIFEST_MEDIA_TYPE,
    build_mcp_app_oci_layout,
    verify_mcp_app_oci_layout,
)


def _sample_entries() -> dict[str, bytes]:
    return {
        "app/run.py": b"print('non-production')\n",
        "app/config.json": b'{"mode":"mcp_runtime_non_production"}\n',
    }


def _repack_valid_oci_layout(
    layout_dir: Path, *, layer_gz: bytes, diff_id: str, config_override: dict[str, object] | None = None
) -> None:
    blobs = layout_dir / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    l_dig = "sha256:" + hashlib.sha256(layer_gz).hexdigest()
    (blobs / l_dig.split(":", 1)[1]).write_bytes(layer_gz)
    cfg = config_override or {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "User": "65532:65532",
            "ExposedPorts": {"8080/tcp": {}},
            "Env": ["PYTHONDONTWRITEBYTECODE=1"],
            "Entrypoint": ["python3", "-I", "/app/tools/mcp_runtime/__main__.py"],
            "StopSignal": "SIGTERM",
            "Labels": {"smart_ads.runtime_mode": "mcp_runtime_non_production", "smart_ads.effect_authorized": "false"},
        },
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
    }
    cfg_b = canonicalize_jcs(cfg)
    c_dig = "sha256:" + hashlib.sha256(cfg_b).hexdigest()
    (blobs / c_dig.split(":", 1)[1]).write_bytes(cfg_b)
    man_b = canonicalize_jcs({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {"mediaType": OCI_CONFIG_MEDIA_TYPE, "digest": c_dig, "size": len(cfg_b)},
        "layers": [{"mediaType": OCI_LAYER_MEDIA_TYPE, "digest": l_dig, "size": len(layer_gz)}],
    })
    m_dig = "sha256:" + hashlib.sha256(man_b).hexdigest()
    (blobs / m_dig.split(":", 1)[1]).write_bytes(man_b)
    (layout_dir / "oci-layout").write_bytes(canonicalize_jcs({"imageLayoutVersion": "1.0.0"}))
    (layout_dir / "index.json").write_bytes(canonicalize_jcs({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX_MEDIA_TYPE,
        "manifests": [{"mediaType": OCI_MANIFEST_MEDIA_TYPE, "digest": m_dig, "size": len(man_b)}],
    }))


def test_oci_layout_build_is_deterministic_and_verifiable(tmp_path: Path) -> None:
    dir_a = tmp_path / "oci_a"
    dir_b = tmp_path / "oci_b"
    spec_a = build_mcp_app_oci_layout(dir_a, entries=_sample_entries(), executable_paths=("app/run.py",))
    spec_b = build_mcp_app_oci_layout(
        dir_b,
        entries={"app/config.json": _sample_entries()["app/config.json"], "app/run.py": _sample_entries()["app/run.py"]},
        executable_paths=("app/run.py",),
    )
    assert (
        spec_a.manifest_digest == spec_b.manifest_digest
        and spec_a.config_digest == spec_b.config_digest
        and spec_a.layer_digest == spec_b.layer_digest
        and spec_a.diff_id == spec_b.diff_id
        and spec_a.effect_authorized == "false"
        and spec_a.entrypoint == ("python3", "-I", "/app/tools/mcp_runtime/__main__.py")
    )
    assert verify_mcp_app_oci_layout(dir_a) == spec_a


def test_oci_layout_rejects_symlinks_traversal_root_user_secrets_and_gzip_bomb(tmp_path: Path) -> None:
    # 1. Tampered blob fails digest verification
    out = tmp_path / "oci_tamper"
    spec = build_mcp_app_oci_layout(out, entries=_sample_entries())
    cfg_hex = spec.config_digest.split(":", 1)[1]
    cfg_path = out / "blobs" / "sha256" / cfg_hex
    cfg_path.write_bytes(cfg_path.read_bytes().replace(b"65532:65532", b"00000:00000"))
    with pytest.raises(ClosedValidationError, match="blob digest"):
        verify_mcp_app_oci_layout(out)

    # 2. Traversal and dot paths rejected at build time
    for bad in ("../escape.txt", ".", "./.", "./app/run.py", "app//run.py"):
        with pytest.raises(ClosedValidationError):
            build_mcp_app_oci_layout(tmp_path / f"bad_{abs(hash(bad))}", entries={bad: b"x"})

    # 3. Valid-digest OCI layout with symlink member in layer fails verify_mcp_app_oci_layout end-to-end
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        sym = tarfile.TarInfo("app/sym")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        sym.uid = sym.gid = 0
        tf.addfile(sym)
    raw_sym_tar = buf.getvalue()
    gz_sym = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_sym, mode="wb", mtime=0) as gzf:
        gzf.write(raw_sym_tar)
    sym_dir = tmp_path / "oci_symlink_member"
    _repack_valid_oci_layout(sym_dir, layer_gz=gz_sym.getvalue(), diff_id="sha256:" + hashlib.sha256(raw_sym_tar).hexdigest())
    with pytest.raises(ClosedValidationError, match="only regular files"):
        verify_mcp_app_oci_layout(sym_dir)

    # 4. Symlinked layout directory / oci-layout file rejected
    real_dir = tmp_path / "real_oci"
    build_mcp_app_oci_layout(real_dir, entries=_sample_entries())
    link_dir = tmp_path / "link_oci"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ClosedValidationError, match="non-symlink directory"):
        verify_mcp_app_oci_layout(link_dir)

    # 5. Root User and sensitive/non-allowlisted env rejected end-to-end even with valid SHA-256 manifest
    valid_tar = io.BytesIO()
    with tarfile.open(fileobj=valid_tar, mode="w") as tf:
        ti = tarfile.TarInfo("app/ok.py")
        ti.size = 1
        ti.uid = ti.gid = 0
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(b"x"))
    raw_ok = valid_tar.getvalue()
    gz_ok = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_ok, mode="wb", mtime=0) as gzf:
        gzf.write(raw_ok)
    ok_diff = "sha256:" + hashlib.sha256(raw_ok).hexdigest()

    root_dir = tmp_path / "oci_root"
    _repack_valid_oci_layout(
        root_dir,
        layer_gz=gz_ok.getvalue(),
        diff_id=ok_diff,
        config_override={
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "0:0",
                "ExposedPorts": {"8080/tcp": {}},
                "Env": ["PYTHONDONTWRITEBYTECODE=1"],
                "Entrypoint": ["python3", "-I", "/app/tools/mcp_runtime/__main__.py"],
                "StopSignal": "SIGTERM",
                "Labels": {"smart_ads.runtime_mode": "mcp_runtime_non_production", "smart_ads.effect_authorized": "false"},
            },
            "rootfs": {"type": "layers", "diff_ids": [ok_diff]},
        },
    )
    with pytest.raises(ClosedValidationError, match="non-root User"):
        verify_mcp_app_oci_layout(root_dir)

    secret_env_dir = tmp_path / "oci_secret_env"
    _repack_valid_oci_layout(
        secret_env_dir,
        layer_gz=gz_ok.getvalue(),
        diff_id=ok_diff,
        config_override={
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "65532:65532",
                "ExposedPorts": {"8080/tcp": {}},
                "Env": ["API_KEY=nope"],
                "Entrypoint": ["python3", "-I", "/app/tools/mcp_runtime/__main__.py"],
                "StopSignal": "SIGTERM",
                "Labels": {"smart_ads.runtime_mode": "mcp_runtime_non_production", "smart_ads.effect_authorized": "false"},
            },
            "rootfs": {"type": "layers", "diff_ids": [ok_diff]},
        },
    )
    with pytest.raises(ClosedValidationError, match="sensitive or invalid Env"):
        verify_mcp_app_oci_layout(secret_env_dir)

    for bad_key in ("²/tcp", "٨٠٨٠/tcp", "99999/tcp"):
        bad_port_dir = tmp_path / f"oci_port_{abs(hash(bad_key))}"
        _repack_valid_oci_layout(
            bad_port_dir,
            layer_gz=gz_ok.getvalue(),
            diff_id=ok_diff,
            config_override={
                "architecture": "amd64",
                "os": "linux",
                "config": {
                    "User": "65532:65532",
                    "ExposedPorts": {bad_key: {}},
                    "Env": ["PYTHONDONTWRITEBYTECODE=1"],
                    "Entrypoint": ["python3", "-I", "/app/tools/mcp_runtime/__main__.py"],
                    "StopSignal": "SIGTERM",
                    "Labels": {"smart_ads.runtime_mode": "mcp_runtime_non_production", "smart_ads.effect_authorized": "false"},
                },
                "rootfs": {"type": "layers", "diff_ids": [ok_diff]},
            },
        )
        with pytest.raises(ClosedValidationError, match="invalid ExposedPorts"):
            verify_mcp_app_oci_layout(bad_port_dir)

    bad_entry_dir = tmp_path / "oci_shell_entry"
    _repack_valid_oci_layout(
        bad_entry_dir,
        layer_gz=gz_ok.getvalue(),
        diff_id=ok_diff,
        config_override={
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "User": "65532:65532",
                "ExposedPorts": {"8080/tcp": {}},
                "Env": ["PYTHONDONTWRITEBYTECODE=1"],
                "Entrypoint": ["sh", "-c", "id"],
                "StopSignal": "SIGTERM",
                "Labels": {"smart_ads.runtime_mode": "mcp_runtime_non_production", "smart_ads.effect_authorized": "false"},
            },
            "rootfs": {"type": "layers", "diff_ids": [ok_diff]},
        },
    )
    with pytest.raises(ClosedValidationError, match="invalid Entrypoint"):
        verify_mcp_app_oci_layout(bad_entry_dir)

    # 6. Oversized uncompressed gzip bomb fails closed cleanly
    bomb_gz = io.BytesIO()
    with gzip.GzipFile(fileobj=bomb_gz, mode="wb", mtime=0) as gzf:
        gzf.write(b"\x00" * (33 * 1024 * 1024))
    bomb_dir = tmp_path / "oci_bomb"
    _repack_valid_oci_layout(bomb_dir, layer_gz=bomb_gz.getvalue(), diff_id="sha256:" + "0" * 64)
    with pytest.raises(ClosedValidationError, match="max uncompressed size"):
        verify_mcp_app_oci_layout(bomb_dir)

    # Silence unused json import lint if any
    assert isinstance(json.dumps({}), str)
