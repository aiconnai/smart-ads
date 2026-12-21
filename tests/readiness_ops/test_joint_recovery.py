"""Disposable replacement after a committed CAS whose caller never received the result."""
from contextlib import ExitStack
from copy import copy
from dataclasses import replace
import multiprocessing
import shutil
import signal
from time import monotonic_ns
from unittest.mock import patch

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tests.provider_runtime._support import postgres_provider_schema
from tests.readiness_ops import test_execution_host_crash as crash
from tests.readiness_ops.test_integrated_rehearsal import _enroll
from tests.readiness_ops.test_operational_composition import dependencies
from tests.runtime_ops import test_pg18_restore_and_exit_drills as pg
from tools.governance.journal_fs import _exclusive, checkpoint_digest
from tools.provider_runtime.ports import LedgerIntegrityError
from tools.readiness_ops.live_certification_db import LiveCertHeadError, LiveCertHeadTamperError
from tools.readiness_ops.certification_runner import OfflinePair, Publication
from tools.readiness_ops.ceremony_identity import inspect_checkpoint

role_keys = crash.role_keys


def _ms(start):
    return (monotonic_ns() - start + 999999) // 1000000


def _writer(args, guard, run, committed):
    root = args[0]
    host = replace(crash._open(*args), journal=root / "journal")
    service = type(host.publication.service)
    publish = service.compare_and_set_head

    def pause(self, **kwargs):
        publish(self, **kwargs)
        committed.set()
        signal.pause()

    with _exclusive(guard, run), patch.object(service, "compare_and_set_head", pause):
        raise AssertionError(host.runner().run())


def _lose_writer(args, guard, run):
    ctx = multiprocessing.get_context("spawn")
    event = ctx.Event()
    process = ctx.Process(target=_writer, args=(args, guard, run, event))
    process.start()
    try:
        assert event.wait(timeout=90), "publication not reached"
        # A second host holding a different volume must still use the external fence.
        with pytest.raises(BlockingIOError), _exclusive(guard, run):
            pytest.fail("writer still active")
        start = monotonic_ns()
        process.kill()
        process.join(timeout=20)
        assert process.exitcode == -signal.SIGKILL
        return _ms(start)
    finally:
        if process.is_alive():
            process.kill()
            process.join(timeout=20)
        process.close()


def _relocate(specs, destination):
    if not specs:
        return None  # SQLite files, including WALs, travel with the quiescent volume.
    for source in specs:
        pg._run_pg_dump_and_restore(source_dsn=source.target, target_dsn=destination,
                                    schema=source.schema, preserve_ownership=False)
    return [replace(s, target=destination) for s in specs]


def _reject_missing_schemas(target, restored, packet, url):
    for index, spec in enumerate(restored):
        incomplete = restored.copy()
        incomplete[index] = replace(spec, schema=spec.schema + "_absent")
        isolated = (copy(packet[0]), *packet[1:])
        error = LiveCertHeadError if index == 2 else LedgerIntegrityError
        with pytest.raises(error, match="permanent current_schema required" if index == 2 else None):
            crash._open(target, incomplete, isolated, url, reopen=True)


def _reject_incomplete(archive, root, packet, url):
    for missing in ("store", "candidate.db", "reference.db", "head.db"):
        damaged = root / ("without-" + missing)
        shutil.copytree(archive, damaged)
        (damaged / missing).rename(root / ("lost-" + missing))
        for suffix in ("-shm", "-wal"):
            (damaged / (missing + suffix)).unlink(missing_ok=True)
        isolated = (copy(packet[0]), *packet[1:])
        if missing == "head.db":
            with pytest.raises(LiveCertHeadTamperError):
                crash._open(damaged, None, isolated, url, reopen=True)
            continue
        if missing == "store":
            with pytest.raises(ClosedValidationError, match="object missing"):
                crash._open(damaged, None, isolated, url, reopen=True)
            continue
        host = replace(crash._open(damaged, None, isolated, url, reopen=True), journal=damaged / "journal")
        assert host.runner().resume().status != "complete"


def run_drill(tmp_path, role_keys, postgres):
    root = tmp_path.resolve()
    source, guard, archive, target = (root / k for k in ("source", "guard", "archive", "target"))
    for path in (source, guard, source / "journal"):
        path.mkdir(mode=0o700)
    packet = crash.fixture.build_packet(source, role_keys)
    world, evidence, pins = packet
    deps = dependencies(evidence)
    del world.store
    initial = _enroll(source / "journal", evidence)
    run = initial.run_digest
    _enroll(guard, evidence)
    shutil.copytree(initial.journal, root / "prior")
    first = inspect_checkpoint(initial, evidence, pins, deps)
    assert first["status"] == "PASS"
    with ExitStack() as stack:
        specs = [stack.enter_context(postgres_provider_schema(apply_migrations=i < 2))
                 for i in range(3)] if postgres else None
        destination = None
        if specs:
            pg._require_pg18_clis()
            destination = stack.enter_context(pg._disposable_database(pg._require_dsn(pg.TARGET_DSN_ENV)))
            driver = pg._require_pg_module()
            def system(dsn):
                return pg.read_pg_system_identifier(lambda: pg._autocommit_connect(driver, dsn))
            assert system(destination) != system(specs[0].target)
        server = stack.enter_context(crash.fixture.dual._MockProviderServer())
        server.state.meta_body = crash.fixture.dual._graph_body()
        server.state.required_token = "synthetic-loopback-only"
        detection = _lose_writer((source, specs, packet, server.base_url), guard, run)
        stack.enter_context(_exclusive(guard, run))
        trusted = checkpoint_digest(initial.journal, run)
        shutil.copytree(source, archive)
        source.rename(root / "offline")
        start = monotonic_ns()
        shutil.copytree(archive, target)
        restored = _relocate(specs, destination)
        contract = replace(initial, journal=target / "journal", checkpoint_digest=trusted)
        trust = dict(previous=first["checkpoint"], trusted_previous_digest=first["checkpoint_digest"],
                     trusted_checkpoint_digest=trusted)
        assert inspect_checkpoint(contract, evidence, pins, deps, **trust)["status"] == "PASS"
        stale = replace(contract, journal=root / "prior")
        assert inspect_checkpoint(stale, evidence, pins, deps, **trust)["status"] == "BLOCKED"
        host = replace(crash._open(target, restored, packet, server.base_url, reopen=True),
                       journal=contract.journal)
        restore = _ms(start)
        with (
            patch.object(OfflinePair, "collect") as collect,
            patch.object(Publication, "publish") as publish,
            patch.object(type(host.publication.service), "compare_and_set_head") as cas,
        ):
            if restored:
                _reject_missing_schemas(target, restored, packet, server.base_url)
            else:
                _reject_incomplete(archive, root, packet, server.base_url)
            start = monotonic_ns()
            runner = host.runner()
            assert runner.status().status == "publication_in_doubt"
            result = runner.resume()
            assert result.status == "complete" and result.effect_authorized is False
            assert runner.verify() == runner.run() == result
            collect.assert_not_called()
            publish.assert_not_called()
            cas.assert_not_called()
        assert len(server.state.seen_requests) == 1
        return dict(status="PASS", synthetic=True, operational_targets="NOT_EVALUATED",
                    effect_authorized=False, detection_ms=detection, restore_ms=restore, resume_ms=_ms(start))


@pytest.mark.parametrize("postgres", [False, True], ids=["sqlite", "postgresql"])
def test_joint_recovery(tmp_path, role_keys, postgres):
    report = run_drill(tmp_path, role_keys, postgres)
    assert report["status"] == "PASS"
    assert all(report[key] >= 0 for key in ("detection_ms", "restore_ms", "resume_ms"))
