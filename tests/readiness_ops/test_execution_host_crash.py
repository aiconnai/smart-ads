"""Reopen the complete synthetic host after abrupt process death."""
from contextlib import ExitStack
from dataclasses import replace
import multiprocessing
import os
import signal
from unittest.mock import patch

import pytest

from tests.provider_runtime._support import _pg_connect, open_ledger, postgres_provider_schema
from tests.readiness_ops import test_execution_host as fixture
from tests.readiness_ops import test_live_certification_service as heads
from tools.readiness_ops.certification_runner import OfflinePair, Publication

role_keys = fixture.role_keys


def _open(root, specs, packet, url, *, reopen=False):
    if specs:
        first, second, head = specs
        backend = heads.Backend("postgresql", lambda: _pg_connect(head), heads.POSTGRESQL_HEAD_DIALECT)
    else:
        first, second = root / "candidate.db", root / "reference.db"
        backend = heads.Backend("sqlite", heads._sqlite_connect(root / "head.db"), heads.SQLITE_HEAD_DIALECT)
    packet[0].store = fixture.world.FilesystemCellObjectStore(root / "store")
    return fixture.make_host(root, (open_ledger(first), open_ledger(second), backend), packet, url, reopen=reopen)


def _crash(stage, args):
    host = _open(*args)
    reservations = type(host.pair.candidate.reservations)
    reserve = reservations.reserve_admitted_call
    service = type(host.publication.service)
    cas = service.compare_and_set_head
    collect = OfflinePair.collect

    def interrupt(point):
        if point == stage:
            os.kill(os.getpid(), signal.SIGKILL)

    def reserved(self, **kwargs):
        locator = reserve(self, **kwargs)
        interrupt("after-reservation")
        return locator

    def pair(self):
        interrupt("before-reservation")
        subject = collect(self)
        interrupt("after-seal")
        return subject

    def publish(self, **kwargs):
        interrupt("before-cas")
        cas(self, **kwargs)
        interrupt("after-cas")

    with ExitStack() as stack:
        stack.enter_context(patch.object(OfflinePair, "collect", pair))
        stack.enter_context(patch.object(reservations, "reserve_admitted_call", reserved))
        stack.enter_context(patch.object(service, "compare_and_set_head", publish))
        if stage == "before-seal":
            stack.enter_context(patch.object(fixture.dual, "_sealed_subject", lambda *a: interrupt(stage)))
        result = host.runner().run()
        raise AssertionError(result)


@pytest.mark.parametrize("postgres", [False, True], ids=["sqlite", "postgresql"])
@pytest.mark.parametrize("stage", ["before-reservation", "after-reservation", "before-seal", "after-seal", "before-cas", "after-cas"])
def test_reopen_after_process_death(tmp_path, role_keys, postgres, stage):
    packet = fixture.build_packet(tmp_path, role_keys)
    del packet[0].store  # Only the on-disk namespace crosses the process boundary.
    with ExitStack() as stack:
        specs = [stack.enter_context(postgres_provider_schema(apply_migrations=i < 2))
                 for i in range(3)] if postgres else None
        server = stack.enter_context(fixture.dual._MockProviderServer())
        server.state.meta_body = fixture.dual._graph_body()
        server.state.required_token = "synthetic-loopback-only"
        args = tmp_path, specs, packet, server.base_url
        worker = multiprocessing.get_context("spawn").Process(target=_crash, args=(stage, args))
        worker.start()
        worker.join(timeout=90)
        if worker.is_alive():
            worker.kill()
            worker.join()
            pytest.fail("crash point not reached")
        assert worker.exitcode == -signal.SIGKILL
        worker.close()

        host = _open(*args, reopen=True)
        if stage == "after-cas":
            host = replace(host, instant=lambda: ("2026-11-11T05:01:00Z", 0))
            assert not host.preflight()
        with patch.object(OfflinePair, "collect", autospec=True) as collect, patch.object(
            Publication, "publish", autospec=True, side_effect=Publication.publish
        ) as publish:
            runner = host.runner()
            result = runner.resume()
            assert result.status == {
                "before-reservation": "collection_in_doubt",
                "after-reservation": "collection_in_doubt",
                "before-seal": "collection_in_doubt",
                "after-seal": "complete",
                "before-cas": "publication_in_doubt",
                "after-cas": "complete",
            }[stage]
            assert not result.effect_authorized
            assert runner.run() == runner.resume() == result
            collect.assert_not_called()
            assert publish.call_count == int(stage == "after-seal")
        assert len(server.state.seen_requests) == int(stage not in ("before-reservation", "after-reservation"))


databases = fixture.databases
example = fixture.example


def test_competing_executor_cannot_claim_collection(example):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    host, state = example
    entered, release = Event(), Event()
    original = OfflinePair.collect

    def pause(pair):
        entered.set()
        assert release.wait(timeout=30)
        return original(pair)

    with patch.object(OfflinePair, "collect", autospec=True, side_effect=pause) as collect:
        with ThreadPoolExecutor(max_workers=1) as pool:
            winner = pool.submit(host.runner().run)
            try:
                assert entered.wait(timeout=30)
                assert host.runner().run().status == "collection_in_doubt"
                assert not state.seen_requests
            finally:
                release.set()
            assert winner.result(timeout=60).status == "complete"
        collect.assert_called_once()
    assert len(state.seen_requests) == 1
