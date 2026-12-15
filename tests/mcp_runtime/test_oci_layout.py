"""Deterministic application OCI Image Layout v1.1 builder and verifier tests."""
from __future__ import annotations

import gzip
import io
from pathlib import Path
import tarfile

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tools.mcp_runtime.oci_layout import build_mcp_app_oci_layout, verify_mcp_app_oci_layout


def _sample_entries() -> dict[str, bytes]:
    return {
        "app/run.py": b"print('non-production')\n",
        "app/config.json": b'{"mode":"mcp_runtime_non_production"}\n',
    }


def test_oci_layout_build_is_deterministic_and_verifiable(tmp_path: Path) -> None:
    dir_a = tmp_path / "oci_a"
    dir_b = tmp_path / "oci_b"
    spec_a = build_mcp_app_oci_layout(
        dir_a, entries=_sample_entries(), executable_paths=("app/run.py",)
    )
    spec_b = build_mcp_app_oci_layout(
        dir_b,
        entries={"app/config.json": _sample_entries()["app/config.json"], "app/run.py": _sample_entries()["app/run.py"]},
        executable_paths=("app/run.py",),
    )
    assert spec_a.manifest_digest == spec_b.manifest_digest
    assert spec_a.config_digest == spec_b.config_digest
    assert spec_a.layer_digest == spec_b.layer_digest
    assert spec_a.diff_id == spec_b.diff_id
    assert spec_a.effect_authorized == "false"

    verified = verify_mcp_app_oci_layout(dir_a)
    assert verified == spec_a


def test_oci_layout_verifier_rejects_tampered_blob_and_unsafe_paths(tmp_path: Path) -> None:
    out = tmp_path / "oci_tamper"
    spec = build_mcp_app_oci_layout(out, entries=_sample_entries())
    cfg_hex = spec.config_digest.split(":", 1)[1]
    cfg_path = out / "blobs" / "sha256" / cfg_hex
    raw_cfg = cfg_path.read_bytes()
    cfg_path.write_bytes(raw_cfg.replace(b"65532:65532", b"00000:00000"))

    with pytest.raises(ClosedValidationError, match="blob digest"):
        verify_mcp_app_oci_layout(out)

    with pytest.raises(ClosedValidationError, match="traversal segment"):
        build_mcp_app_oci_layout(tmp_path / "bad_path", entries={"../escape.txt": b"x"})

    # Symlink in layer blob is rejected even if tar/gz is crafted
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        sym = tarfile.TarInfo("app/sym")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        sym.uid = 65532
        sym.gid = 65532
        tf.addfile(sym)
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0) as gzf:
        gzf.write(buf.getvalue())
    # Confirm helper rejects symlink tarballs directly
    from tools.mcp_runtime.oci_layout import _verify_layer_gz

    with pytest.raises(ClosedValidationError, match="only regular files"):
        _verify_layer_gz(gz.getvalue())
