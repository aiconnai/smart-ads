"""NON-PRODUCTION capacity rehearsal. The only permissible inputs are synthetic pytest fixtures."""
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import sys
import time
import tracemalloc
from unittest.mock import patch

import pytest

from tests.provider_runtime._support import _pg_connect, postgres_provider_schema
from tests.readiness_ops import test_execution_host_crash as crash
from tests.readiness_ops.test_integrated_rehearsal import _enroll
from tests.readiness_ops.test_operational_composition import dependencies
from tests.readiness_ops.test_release_admission import admission_inputs
from tests.runtime_host import test_joint_backup as local
from tests.runtime_host.test_joint_backup_postgres import _database
from tests.runtime_ops import test_pg18_restore_and_exit_drills as pg
from tools.readiness_ops.ceremony_identity import inspect_checkpoint
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.postgres_fence import PostgresFence
from tools.runtime_host.joint_backup import JointBackupError, backup, restore
from tools.runtime_host.joint_backup_pg import Layout

world = local.world
role_keys = crash.role_keys
BLOCK = 256 * 1024
RPO_GOAL_SECONDS = 300
RTO_GOAL_MS = 1_800_000


def _measure(operation):
    """Time one call. Respect an existing tracing session instead of resetting its peak."""
    owned = not tracemalloc.is_tracing()
    if owned:
        tracemalloc.start()
    try:
        start = time.monotonic_ns()
        result = operation()
        elapsed = (time.monotonic_ns() - start + 999_999) // 1_000_000
        peak = tracemalloc.get_traced_memory()[1] if owned else None
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return result, dict(elapsed_ms=elapsed, python_peak_bytes=peak, stages_ms=result.timings_ms,
                            process_high_water_bytes=rss if sys.platform == "darwin" else rss * 1024)
    finally:
        if owned:
            tracemalloc.stop()


def _objects(volume: Path, count: int) -> None:
    destination = volume / "store" / "sha256"
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    stream = random.Random(702)  # deterministic synthetic bytes only
    for _ in range(count):
        data = stream.randbytes(BLOCK)
        path = destination / hashlib.sha256(data).hexdigest()
        with path.open("xb") as output:
            output.write(data)
        path.chmod(0o444)


def _capture(volume, db, ceremony, run, rows, blocks, load):
    def capture(name):
        return backup(volume, volume.parent / name, db, ceremony_digest=ceremony, run_digest=run)

    older = capture("older")
    _objects(volume, blocks)
    load(rows)
    point_ns = time.monotonic_ns()  # conservative start of the last recoverable snapshot
    latest, metrics = _measure(lambda: capture("latest"))
    assert older.manifest_digest != latest.manifest_digest
    assert metrics["stages_ms"]["quiescence_ms"] <= metrics["elapsed_ms"]
    # A third point fails after writing a prefix. It must never replace the approved second point.
    def partial(path):
        path.write_bytes(b"incomplete")
        raise InterruptedError

    with patch.object(db, "dump", partial), pytest.raises(JointBackupError, match="dump refused"):
        capture("interrupted")
    assert not (volume.parent / "interrupted").exists()
    assert not list(volume.parent.glob(".interrupted.*.partial"))
    outage_ns = time.monotonic_ns()
    volume.rename(volume.parent / "offline")
    return latest.manifest_digest, metrics, point_ns, outage_ns


def _recover(root, target, digest, capture_metrics, *, backend, rows, blocks, generation):
    destination = root / "recovered"

    def recover(name):
        return restore(root / name, destination, target, trusted_manifest_digest=digest)

    with pytest.raises(JointBackupError, match="not the trusted set"):
        recover("older")
    assert not destination.exists()
    target.require_empty()
    report, recovery = _measure(lambda: recover("latest"))
    assert report.generation == generation and report.effect_authorized is False
    assert target.ceremony(report.ceremony_digest)["lease_state"] == "revoked"
    size = sum(p.stat().st_size for p in (root / "latest").rglob("*") if p.is_file())
    assert size > blocks * BLOCK
    summary = dict(schema="smart_ads/joint_capacity/v1", backend=backend, synthetic=True,
                   effect_authorized=False, added_rows=rows, added_object_bytes=blocks * BLOCK,
                   set_bytes=size, capture=capture_metrics, restore=recovery,
                   rpo_goal_seconds=RPO_GOAL_SECONDS, rto_goal_ms=RTO_GOAL_MS,
                   rpo_proven=False, rto_proven=False, generation=generation)
    return summary


def _finish(summary, point_ns, outage_ns):
    validated_ns = time.monotonic_ns()
    assert point_ns <= outage_ns <= validated_ns
    summary.update(simulated=True,
                   simulated_rpo_ms=(outage_ns - point_ns + 999_999) // 1_000_000,
                   simulated_rto_ms=(validated_ns - outage_ns + 999_999) // 1_000_000)
    assert summary["simulated_rpo_ms"] >= summary["capture"]["elapsed_ms"]
    assert summary["simulated_rto_ms"] >= summary["restore"]["elapsed_ms"]
    encoded = json.dumps(summary, sort_keys=True)
    print("\n" + encoded)
    directory = os.getenv("SMART_ADS_CAPACITY_DIR")
    if directory:
        name = f"{summary['backend']}-{summary['added_rows']}.json"
        with (Path(directory) / name).open("x", encoding="utf-8") as stream:
            stream.write(encoded + "\n")


@pytest.mark.parametrize(("rows", "blocks"), [(128, 4), (4096, 32), (16384, 128)])
def test_synthetic_capacity(world, rows, blocks):
    def load(count):
        world.source.state["rows"].extend(hashlib.sha256(str(i).encode()).hexdigest() for i in range(count))

    digest, metrics, point_ns, outage_ns = _capture(
        world.volume, world.source, local.CEREMONY, local.RUN, rows, blocks, load)
    world.source.state = None
    damaged = local._Database("3")
    with patch.object(damaged, "quarantine", side_effect=InterruptedError), \
         pytest.raises(JointBackupError, match="quarantine refused"):
        restore(world.root / "latest", world.root / "unpublished", damaged, trusted_manifest_digest=digest)
    assert damaged.restores == 1 and not (world.root / "unpublished").exists()
    assert not list(world.root.glob(".unpublished.*.partial"))
    summary = _recover(world.root, world.target, digest, metrics, backend="memory-double",
                       rows=rows, blocks=blocks, generation=1)
    assert len(world.target.state["rows"]) == rows + 1
    for stage in ("capture", "restore"):
        assert summary[stage]["elapsed_ms"] > 0 and summary[stage]["process_high_water_bytes"] > 0
        assert summary[stage]["python_peak_bytes"] is None or summary[stage]["python_peak_bytes"] > 0
    _finish(summary, point_ns, outage_ns)


def test_postgres18_capacity(tmp_path, role_keys, monkeypatch):
    base = pg._require_dsn(pg.DSN_ENV)
    other = pg._require_dsn(pg.TARGET_DSN_ENV)
    pg._require_pg18_clis()
    root = tmp_path.resolve()
    volume = root / "volume"
    volume.mkdir(mode=0o700)
    (volume / "journal").mkdir(mode=0o700)
    packet = crash.fixture.build_packet(volume, role_keys)
    _, evidence, pins = packet
    pins.update(admission_inputs(packet)["pins"])
    contract = _enroll(volume / "journal", evidence)
    first = inspect_checkpoint(contract, evidence, pins, dependencies(evidence))
    assert first["status"] == "PASS"
    ceremony, head = first["ceremony_digest"], first["checkpoint_digest"]
    with pg._disposable_database(other) as destination, ExitStack() as source_stack:
        source = source_stack.enter_context(pg._disposable_database(base))
        monkeypatch.setenv(pg.DSN_ENV, source)
        specs = [source_stack.enter_context(postgres_provider_schema(apply_migrations=i < 2)) for i in range(4)]
        layout = Layout((specs[0].schema, specs[1].schema), specs[2].schema, specs[3].schema)
        LiveCertHeadStore(lambda: _pg_connect(specs[2]), POSTGRESQL_HEAD_DIALECT).install_schema()
        fence = PostgresFence(lambda: _pg_connect(specs[3]))
        fence.install_schema()
        fence.enroll(first, head)

        def load(count):
            fence.replace(ceremony, expected_generation=1, expected_head_digest=head)
            with _pg_connect(specs[0]) as conn:
                conn.execute("CREATE TABLE synthetic_load AS SELECT i, md5(i::text) AS value "
                             "FROM generate_series(1, %s) AS g(i)", (count,))

        digest, metrics, point_ns, outage_ns = _capture(
            volume, _database(source, layout), ceremony, contract.run_digest, 4096, 32, load)
        source_stack.close()
        summary = _recover(root, _database(destination, layout), digest, metrics,
                           backend="postgresql18", rows=4096, blocks=32, generation=2)
        with _pg_connect(replace(specs[0], target=destination)) as conn:
            assert conn.execute("SELECT count(*) FROM synthetic_load").fetchone()[0] == 4096
        _finish(summary, point_ns, outage_ns)


@pytest.mark.parametrize("delta", [0, -1, 1])
def test_manifest_read_is_bounded_and_detects_size_change(tmp_path, delta):
    from tools.runtime_host import joint_backup

    path = tmp_path / "manifest.json"
    path.write_bytes(b"abcd")
    with path.open("rb") as stream:
        read = stream.read

        def observe(requested):
            assert requested == 5
            path.write_bytes(b"a" * (4 + delta))
            return read(requested)

        with patch.object(stream, "read", observe):
            if delta:
                with pytest.raises(JointBackupError, match="manifest size"):
                    joint_backup._read_manifest(stream)
            else:
                assert joint_backup._read_manifest(stream) == b"aaaa"


def test_oversized_manifest_is_refused_before_read(tmp_path):
    from tools.runtime_host import joint_backup

    with (tmp_path / "manifest.json").open("w+b") as stream:
        stream.truncate(joint_backup._MAX_MANIFEST + 1)
        with patch.object(stream, "read", side_effect=AssertionError), \
             pytest.raises(JointBackupError, match="manifest size"):
            joint_backup._read_manifest(stream)


def test_capacity_artifact_reports_simulated_intervals_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SMART_ADS_CAPACITY_DIR", str(tmp_path))
    summary = dict(backend="memory-double", added_rows=128, capture={"elapsed_ms": 1}, restore={"elapsed_ms": 2},
                   synthetic=True, effect_authorized=False, rpo_proven=False, rto_proven=False)
    with patch.object(time, "monotonic_ns", return_value=8_000_001), patch("builtins.print"):
        _finish(summary, 1_000_000, 3_000_000)
    artifact = tmp_path / "memory-double-128.json"
    observed = json.loads(artifact.read_bytes())
    assert observed["simulated"] is True
    assert observed["simulated_rpo_ms"] == 2 and observed["simulated_rto_ms"] == 6
    assert not any(observed[name] for name in ("rpo_proven", "rto_proven", "effect_authorized"))
    assert str(tmp_path) not in artifact.read_text()
    with pytest.raises(FileExistsError), patch("builtins.print"):
        _finish(summary, 1_000_000, 3_000_000)


def test_capacity_upload_is_separate_from_acceptance_receipt():
    workflow = Path(".github/workflows/runtime-postgres.yml").read_text()
    receipt, capacity = workflow.split("      - name: Upload synthetic capacity measurements separately")
    assert "receipt: ${{ steps.upload.outputs.artifact-id }}" in receipt
    assert "name: acceptance-7b-" in receipt and "path: ${{ runner.temp }}/acceptance.json" in receipt
    upload = capacity.split("  postgres-governance:")[0]
    assert "name: joint-capacity-${{ github.run_id }}-${{ github.run_attempt }}" in upload
    paths = upload.split("path: |")[1].split("if-no-files-found: error")[0]
    expected = {"memory-double-128", "memory-double-4096", "memory-double-16384", "postgresql18-4096", "h23-recovery", "h31-continuity"}
    assert {line.strip() for line in paths.strip().splitlines()} == {
        "${{ runner.temp }}/joint-capacity/" + name + ".json" for name in expected
    }
