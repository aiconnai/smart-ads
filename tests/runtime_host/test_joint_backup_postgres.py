"""Operational joint backup on two disposable PostgreSQL 18 clusters, synthetic ceremony only."""
from contextlib import ExitStack
from dataclasses import replace
import time
import json
from pathlib import Path
from tools.readiness_ops import live_certification_db as heads
from types import SimpleNamespace
from tests.readiness_ops.test_private_roles import _custodian
from tests.readiness_ops._h2 import enrolled, sample, receipt
from tools.readiness_ops.private_reconciliation import anchor
from tools.runtime_host import recovery_inventory, offline_witness, h31_continuity
from tools.readiness_ops.ceremony_identity import _digest
import multiprocessing
import os
import signal
from unittest.mock import patch

import pytest

from tests.provider_runtime._support import _pg_connect, postgres_provider_schema
from tests.readiness_ops import test_execution_host_crash as crash
from tests.readiness_ops.test_integrated_rehearsal import _enroll
from tests.readiness_ops.test_operational_composition import dependencies
from tests.readiness_ops.test_release_admission import admission_inputs
from tests.runtime_ops import test_pg18_restore_and_exit_drills as pg
from tools.readiness_ops.ceremony_identity import inspect_checkpoint
from tools.readiness_ops.certification_runner import OfflinePair, Publication
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.operational_host import checkpoint_digest
from tools.readiness_ops.postgres_fence import FencedWriter, FenceLostError, PostgresFence, fence_effect
from tools.runtime_host.joint_backup import JointBackupError, backup, restore
from tools.runtime_host.joint_backup_pg import Layout, Postgres18Database

role_keys = crash.role_keys
PAYLOAD = "sha256:" + "c" * 64


def _publish_and_lose_answer(args, lease, first, schema):
    volume = args[0]
    host = replace(crash._open(*args), journal=volume / "journal")
    service = type(host.publication.service)
    publish = service.compare_and_set_head

    prepare = LiveCertHeadStore._prepare_tx

    def guarded(store, cur, *, write, lock_key):
        prepare(store, cur, write=write, lock_key=lock_key)
        if write:
            cur.execute("SHOW search_path")
            old_path = cur.fetchone()[0]
            cur.execute("SELECT set_config('search_path', %s, true)", (schema,))
            fence_effect(cur, lease, expected_head_digest=first, effect_id="publication:1", payload_digest=PAYLOAD)
            cur.execute("SELECT set_config('search_path', %s, true)", (old_path,))

    def lost(self, **kwargs):
        with patch.object(LiveCertHeadStore, "_prepare_tx", guarded):
            publish(self, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)

    with patch.object(service, "compare_and_set_head", lost):
        raise AssertionError(host.runner().run())


def _run_writer(args, lease, first, schema):
    worker = multiprocessing.get_context("spawn").Process(target=_publish_and_lose_answer, args=(args, lease, first, schema))
    worker.start()
    try:
        worker.join(timeout=120)
        assert worker.exitcode == -signal.SIGKILL
    finally:
        if worker.is_alive():
            worker.kill()
            worker.join(timeout=20)
        worker.close()


def _database(dsn, layout):
    driver = pg._require_pg_module()
    dump, load = pg._require_pg18_clis()
    return Postgres18Database(dsn=dsn, layout=layout, connect=driver.connect, pg_dump=dump, pg_restore=load,
                              base_env=dict(os.environ), allow_insecure_loopback_for_tests=True)


def _resume_without_repeating(volume, specs, packet, server):
    host = replace(crash._open(volume, specs, packet, server.base_url, reopen=True), journal=volume / "journal")
    with (
        patch.object(OfflinePair, "collect") as collect,
        patch.object(Publication, "publish") as publish,
        patch.object(type(host.publication.service), "compare_and_set_head") as cas,
    ):
        runner = host.runner()
        assert runner.status().status == "publication_in_doubt"
        result = runner.resume()
        assert result.status == "complete" and result.effect_authorized is False
        collect.assert_not_called()
        publish.assert_not_called()
        cas.assert_not_called()
    assert len(server.state.seen_requests) == 1


def _verify_fence(spec, old_lease, ceremony, head):
    def connect():
        return _pg_connect(spec)

    fence = PostgresFence(connect)
    status = fence.status(ceremony)
    assert (status.head_digest, status.generation, status.lease_state) == (head, 1, "revoked")
    assert fence.reconcile_effect(ceremony, "publication:1") is not None
    with pytest.raises(FenceLostError):
        FencedWriter(connect, old_lease).write(head, "stale", PAYLOAD, lambda cur: None)
    current = fence.replace(ceremony, expected_generation=1, expected_head_digest=head)
    assert FencedWriter(connect, current).write(head, "resume", PAYLOAD, lambda cur: None).generation == 2


def _references(spec):
    with _pg_connect(spec) as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {heads._COLS} FROM live_certification_head ORDER BY head_identity_digest")
        for row in cur.fetchall():
            head = heads.decode_head_row(row)
            yield from (head.head_locator, head.transition_locator, head.certificate_locator)


def _isolated(dsn, layout, *, wait=5):
    deadline = time.monotonic() + wait
    while not _clear(dsn, layout):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def _clear(dsn, layout):
    with pg._require_pg_module().connect(dsn) as conn:
        return conn.execute("""
            SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
                               AND pid<>pg_backend_pid() AND backend_type='client backend')
            AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                            JOIN pg_roles r ON r.rolcanlogin AND NOT r.rolsuper
                            WHERE n.nspname=ANY(%s) AND c.relkind='r'
                            AND (has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE')
                                 OR has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE')))
        """, ([layout.head_schema, layout.fence_schema, *layout.ledger_schemas],)).fetchone()[0]


def test_joint_backup_restores_without_source(tmp_path, role_keys, monkeypatch):
    base = pg._require_dsn(pg.DSN_ENV)
    target_base = pg._require_dsn(pg.TARGET_DSN_ENV)
    pg._require_pg18_clis()
    root = tmp_path.resolve()
    volume, restored = root / "source", root / "restored"
    for path in (volume, volume / "journal"):
        path.mkdir(mode=0o700)
    packet = crash.fixture.build_packet(volume, role_keys)
    world, evidence, pins = packet
    pins.update(admission_inputs(packet)["pins"])
    deps = dependencies(evidence)
    del world.store
    contract = _enroll(volume / "journal", evidence)
    first = inspect_checkpoint(contract, evidence, pins, deps)
    assert first["status"] == "PASS"
    ceremony, run = first["ceremony_digest"], contract.run_digest
    with ExitStack() as stack:
        destination = stack.enter_context(pg._disposable_database(target_base))
        sources = stack.enter_context(ExitStack())
        source = sources.enter_context(pg._disposable_database(base))
        monkeypatch.setenv(pg.DSN_ENV, source)
        specs = [sources.enter_context(postgres_provider_schema(apply_migrations=i < 2)) for i in range(4)]
        layout = Layout((specs[0].schema, specs[1].schema), specs[2].schema, specs[3].schema)
        LiveCertHeadStore(lambda: _pg_connect(specs[2]), POSTGRESQL_HEAD_DIALECT).install_schema()
        fence = PostgresFence(lambda: _pg_connect(specs[3]))
        fence.install_schema()
        lease = fence.enroll(first, first["checkpoint_digest"])
        server = stack.enter_context(crash.fixture.dual._MockProviderServer())
        server.state.meta_body = crash.fixture.dual._graph_body()
        server.state.required_token = "synthetic-loopback-only"

        def capture(name):
            return backup(volume, root / name, _database(source, layout), ceremony_digest=ceremony, run_digest=run)

        def now():
            tick = time.monotonic_ns() // 1_000_000
            return [tick, tick]

        previous_cut = now()
        older = capture("older")
        _run_writer((volume, specs[:3], packet, server.base_url), lease, first["checkpoint_digest"], specs[3].schema)
        current = replace(contract, checkpoint_digest=checkpoint_digest(contract.journal, run))
        successor = inspect_checkpoint(current, evidence, pins, deps, previous=first["checkpoint"],
                                       trusted_previous_digest=first["checkpoint_digest"],
                                       trusted_checkpoint_digest=current.checkpoint_digest)
        assert successor["status"] == "PASS"
        head = successor["checkpoint_digest"]
        writer = FencedWriter(lambda: _pg_connect(specs[3]), lease)
        writer.advance(successor, head)
        assert fence.reconcile_effect(ceremony, "publication:1").head_digest == first["checkpoint_digest"]
        store, _, rec = enrolled(root, _custodian(SimpleNamespace(ceremony=ceremony, first=head)))
        signed = receipt(store, rec, "anchor", "supervisor", dict(sequence=1, record=rec.record_digest))
        witness = root / "independent.sqlite"
        _, trusted = offline_witness.access(witness, rec.contract_digest, None, append=signed)

        origin = _database(source, layout)
        target = _database(destination, layout)
        boundary = dict(source=origin.identity()["system_id"], target=target.identity()["system_id"],
                        generation=1, checkpoint=head)
        source_name = origin.identity()["database"]
        ledger_export = now()
        pinned = recovery_inventory.pin(volume, origin, layout, references=lambda: _references(specs[2]))
        cut = now()
        latest = capture("latest")
        assert pinned == recovery_inventory.sealed(root / "latest", latest.manifest_digest, layout)
        incident = now()
        plan = dict(boundary, **pinned, recovered_at=cut, incident=incident, manifest=latest.manifest_digest,
                    ceremony=ceremony, previous_cut=previous_cut, ledger_export=ledger_export,
                    response=now(), witness=_digest(signed))
        plan_digest = _digest(plan)

        sources.close()  # Drop the source schemas and database before any restore.
        volume.rename(root / "offline")
        target = _database(destination, layout)
        with pytest.raises(JointBackupError, match="not the trusted set"):
            restore(root / "older", restored, target, trusted_manifest_digest=latest.manifest_digest)
        assert older.manifest_digest != latest.manifest_digest and not restored.exists()
        def witness_digest():
            return anchor(store, rec, lambda key: offline_witness.access(witness, key, trusted),
                          sample(3), "challenge_0000000000000003")

        def observe():
            with pg._require_pg_module().connect(base) as conn:
                removed = not conn.execute("SELECT FROM pg_database WHERE datname=%s", (source_name,)).fetchall()
            return dict(boundary, source_fenced=removed and not volume.exists(),
                        target_isolated=_isolated(destination, layout))

        with pg._require_pg_module().connect(destination):
            assert not _isolated(destination, layout, wait=0)

        def completed():
            restored_fence = PostgresFence(lambda: _pg_connect(replace(specs[3], target=destination)))
            mark = restored_fence.reconcile_effect(ceremony, "publication:1")
            assert mark.payload_digest == PAYLOAD and mark.head_digest == first["checkpoint_digest"]
            return now()

        report = h31_continuity.rehearse(root / "latest", restored, target, plan=plan, trusted_digest=plan_digest,
                                          observe=observe, witness=witness_digest, layout=layout,
                                          completion=completed)
        assert report["state"] == "VERIFIED_OFFLINE" and not report["release"], report
        if directory := os.getenv("SMART_ADS_CAPACITY_DIR"):
            with (Path(directory) / "h31-continuity.json").open("x") as file:
                json.dump(report, file)
            with (Path(directory) / "h23-recovery.json").open("x") as file:
                json.dump(dict(synthetic=True, release=False, rpo_ms=report["rpo_ms"], rto_ms=report["rto_ms"]), file)
        import uuid
        role = "restore_probe_" + uuid.uuid4().hex
        driver = pg._require_pg_module()
        table = layout.fence_schema + ".ceremony_writer_fence"
        with driver.connect(destination, autocommit=True) as admin:
            admin.execute(f"CREATE ROLE {role} LOGIN")
        try:
            with driver.connect(destination, autocommit=True) as admin:
                admin.execute(f"GRANT UPDATE (floor_instant_us) ON {table} TO {role}")
            assert not _isolated(destination, layout, wait=0.25)
        finally:
            with driver.connect(destination, autocommit=True) as admin:
                admin.execute(f"DROP OWNED BY {role}")
                admin.execute(f"DROP ROLE {role}")
        assert _isolated(destination, layout)
        moved = [replace(spec, target=destination) for spec in specs]
        _verify_fence(moved[3], lease, ceremony, head)
        _resume_without_repeating(restored, moved[:3], packet, server)
