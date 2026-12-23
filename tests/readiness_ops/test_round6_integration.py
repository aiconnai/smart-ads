"""NON-PRODUCTION. Ensaio integrado da Rodada 6: perda do executor assinado, restauração conjunta e só releitura.

O filho executa ``OperationalExecutor`` e recebe SIGKILL logo após o COMMIT do efeito. A origem é retirada antes
de restaurar. Dados, chaves e provedores são sintéticos. No caso ``sqlite`` a cerca é o ``FenceShim`` e o banco do
conjunto é um substituto local, portanto só o caso ``postgresql`` comprova PostgreSQL 18, pg_dump e pg_restore.
"""
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, replace
import hashlib
from itertools import count
import json
import multiprocessing
import os
import shutil
import signal
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from tests.provider_runtime._support import ProviderBackendSpec, _pg_connect, open_ledger, postgres_provider_schema
from tests.readiness_ops import _signed_7b_world as signed
from tests.readiness_ops import test_operational_executor as ex
from tests.readiness_ops._fence_shim import FenceShim, LostAck
from tests.readiness_ops.test_operational_composition import dependencies
from tests.readiness_ops.test_reobservation import _compose
from tests.runtime_host.test_joint_backup_postgres import _database
from tests.runtime_ops import test_pg18_restore_and_exit_drills as pg
from tools.readiness_ops import decision, diagnose, meta_transport_adapter, publication_closure
from tools.readiness_ops import operational_executor as op
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.certification_runner import OfflinePair, Publication
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.live_certification_service import LiveCertificationHeadService
from tools.readiness_ops.postgres_fence import PostgresFence
from tools.runtime_host.joint_backup import JointBackupError, backup, restore
from tools.runtime_host.joint_backup_pg import Layout

role_keys = ex.role_keys


def _connector(custody, first=500):
    """``custody`` is a PostgreSQL schema spec or the file of an already installed SQLite shim."""
    if isinstance(custody, ProviderBackendSpec):
        return lambda: _pg_connect(custody)
    shim = object.__new__(FenceShim)  # Reopen without installing. ``first`` keeps synthetic lease tokens distinct.
    shim._path, shim._ids = custody, count(first)
    return shim.connect


def _sqlite_digest(path):
    with closing(sqlite3.connect(path)) as conn:
        return hashlib.sha256("\n".join(conn.iterdump()).encode()).hexdigest()


def _sqlite_copy(source, target):
    with closing(sqlite3.connect(source)) as left, closing(sqlite3.connect(target)) as right:
        left.backup(right)


class _SqliteDatabase:
    """``SnapshotDatabase`` of the joint backup over the shim file, which stays outside the volume."""

    def __init__(self, path, system_id):
        self.path, self.system_id = path, system_id

    def identity(self):
        return {"system_id": self.system_id, "database": "synthetic-sqlite"}

    def require_empty(self):
        if self.path.exists():
            raise ValueError("destination is not empty")

    def inventory(self):
        return {"fence": _sqlite_digest(self.path)}

    def ceremony(self, ceremony_digest):
        status = PostgresFence(_connector(self.path)).status(ceremony_digest)
        head = status.checkpoint
        return {"ceremony_digest": status.ceremony_digest, "release_digest": head["release_digest"],
                "head_digest": status.head_digest, "head_sequence": head["sequence"],
                "generation": status.generation, "lease_state": status.lease_state,
                "snapshot": head["snapshot"], "members": head["members"]}

    def dump(self, output):
        _sqlite_copy(self.path, output)

    def restore(self, archive):
        self.path.parent.mkdir(mode=0o700)
        _sqlite_copy(archive, self.path)

    def quarantine(self, ceremony_digest, generation):
        PostgresFence(_connector(self.path)).revoke(ceremony_digest, expected_generation=generation)


@contextmanager
def _sqlite_backend(root, monkeypatch):
    source, target = root / "db-source" / "fence.db", root / "db-target" / "fence.db"
    source.parent.mkdir(mode=0o700)
    FenceShim(source)
    yield SimpleNamespace(
        custody=source, ledgers=None, database=_SqliteDatabase(source, "1"),
        destination=_SqliteDatabase(target, "2"), moved_custody=target, moved_ledgers=None,
        drop_source=lambda: shutil.rmtree(source.parent))


@contextmanager
def _postgres_backend(root, monkeypatch):
    base, other = pg._require_dsn(pg.DSN_ENV), pg._require_dsn(pg.TARGET_DSN_ENV)
    pg._require_pg18_clis()
    with ExitStack() as stack:
        destination = stack.enter_context(pg._disposable_database(other))
        sources = stack.enter_context(ExitStack())
        source = sources.enter_context(pg._disposable_database(base))
        monkeypatch.setenv(pg.DSN_ENV, source)
        specs = [sources.enter_context(postgres_provider_schema(apply_migrations=i < 2)) for i in range(3)]
        PostgresFence(_connector(specs[2])).install_schema()
        LiveCertHeadStore(_connector(specs[2]), POSTGRESQL_HEAD_DIALECT).install_schema()
        layout = Layout((specs[0].schema, specs[1].schema), specs[2].schema, specs[2].schema)
        moved = [replace(spec, target=destination) for spec in specs]
        yield SimpleNamespace(
            custody=specs[2], ledgers=dict(candidate=specs[0], reference=specs[1]),
            database=_database(source, layout), destination=_database(destination, layout), moved_custody=moved[2],
            moved_ledgers=dict(candidate=moved[0], reference=moved[1]), drop_source=sources.close)


@pytest.fixture(params=["sqlite", "postgresql"])
def backend(tmp_path, monkeypatch, request):
    build = _sqlite_backend if request.param == "sqlite" else _postgres_backend
    with build(tmp_path.resolve(), monkeypatch) as made:
        yield made


def _ports(ev, volume, evidence, url, ledgers):
    """The executor test ports, with PostgreSQL ledgers when the backend supplies them."""
    if ledgers is None:
        return ex._ports(ev, volume, evidence, url)
    with patch.object(ex, "open_ledger", lambda path: open_ledger(ledgers[path.stem])):
        return ex._ports(ev, volume, evidence, url)


def _bind(env, volume, url, ledgers):
    """Point every trusted port at one volume. Objects live on disk so the joint backup carries them."""
    env.ev.store = signed.FilesystemCellObjectStore(volume / "store")
    env.root, env.release_dir = volume, volume / "release"
    env.contract = replace(env.contract, journal=volume / "journal")
    env.ports = _ports(env.ev, volume, env.evidence, url, ledgers)


class _DieAfterEffect(LostAck):
    """The process dies once the effect transaction has committed, before any caller sees the answer."""

    def cursor(self):
        return _DieAfterEffect(self._inner.cursor())

    def execute(self, sql, params=None):
        try:
            super().execute(sql, params)
        except ConnectionError:
            os.kill(os.getpid(), signal.SIGKILL)


def _writer(job):
    job.ev.store = signed.FilesystemCellObjectStore(job.root / "store")
    clock = ex.Clock(job.ev)
    clock.evidence = job.evidence
    connect = _connector(job.custody)
    executor = op.OperationalExecutor(
        clock=clock, composition=dependencies(job.evidence),
        custody=op.Custody(lambda: _DieAfterEffect(connect()), job.lease),
        **job.fields, **_ports(job.ev, job.root, job.evidence, job.url, job.ledgers))
    raise AssertionError(executor.execute("run"))


def _kill_after_effect(env, backend, url):
    signed_run = env.executor()
    names = ("admission", "admission_key", "pins", "release_dir", "release_pin", "contract", "closure_ledger")
    ev = SimpleNamespace(**{key: value for key, value in vars(env.ev).items() if key != "store"})
    job = SimpleNamespace(root=env.root, ev=ev, evidence=env.evidence, url=url, custody=backend.custody,
                          ledgers=backend.ledgers, lease=env.lease,
                          fields={name: getattr(signed_run, name) for name in names})
    process = multiprocessing.get_context("spawn").Process(target=_writer, args=(job,))
    process.start()
    try:
        process.join(timeout=180)
        assert process.exitcode == -signal.SIGKILL
    finally:
        if process.is_alive():
            process.kill()
            process.join(timeout=20)
        process.close()


def _enrolled(backend, outside, role_keys, server):
    volume = outside / "source"
    volume.mkdir(mode=0o700)
    ledgers = backend.ledgers
    with patch.object(ex, "open_ledger", lambda path: open_ledger(ledgers[path.stem] if ledgers else path)):
        env = ex.Env(volume, role_keys, _connector(backend.custody, 1), server.base_url, server.state)
    env.closure_ledger.rename(outside / "closure")
    env.closure_ledger = outside / "closure"
    pem = outside / "approver.pem"  # The approver key is never part of the recovered set.
    env.key.pem.rename(pem)
    env.key.pem = pem
    _bind(env, volume, server.base_url, ledgers)
    return env


@pytest.fixture
def restored(backend, tmp_path, role_keys, monkeypatch):
    """Lose the writer after its effect, drop the source and restore only the latest trusted set."""
    monkeypatch.setattr(meta_transport_adapter, "_DISPATCH_CLAIMS", meta_transport_adapter._DispatchClaims())
    outside = tmp_path.resolve()
    with ex.dual._MockProviderServer() as server:
        server.state.meta_body = ex.dual._graph_body()
        server.state.required_token = op.SYNTHETIC_CREDENTIAL.decode()
        env = _enrolled(backend, outside, role_keys, server)
        ids = dict(ceremony_digest=env.head["ceremony_digest"], run_digest=env.contract.run_digest)
        older = backup(env.root, outside / "older", backend.database, **ids)
        _kill_after_effect(env, backend, server.base_url)
        assert len(server.state.seen_requests) == 1
        latest = backup(env.root, outside / "latest", backend.database, **ids)
        backend.drop_source()
        env.root.rename(outside / "offline")
        volume = outside / "restored"
        with pytest.raises(JointBackupError, match="not the trusted set"):
            restore(outside / "older", volume, backend.destination, trusted_manifest_digest=latest.manifest_digest)
        assert older.manifest_digest != latest.manifest_digest and not volume.exists()
        report = restore(outside / "latest", volume, backend.destination,
                         trusted_manifest_digest=latest.manifest_digest)
        assert (report.head_digest, report.generation) == (env.head["checkpoint_digest"], 1)
        assert report.effect_authorized is False
        env.connect = _connector(backend.moved_custody, 1000)
        env.fence = PostgresFence(env.connect)
        _bind(env, volume, server.base_url, backend.moved_ledgers)
        yield SimpleNamespace(env=env, state=server.state, outside=outside, ledgers=backend.moved_ledgers,
                              database=backend.destination)


@contextmanager
def _no_external_effects():
    targets = ((OfflinePair, "collect"), (Publication, "publish"), (op.RecordedCandidate, "fetch"),
               (LiveCertificationHeadService, "compare_and_set_head"), (op, "ZeroizableCredentialHandle"))
    with ExitStack() as stack:
        spies = [stack.enter_context(patch.object(*target)) for target in targets]
        yield
    for spy in spies:
        spy.assert_not_called()


def _digests(root):
    return {path.relative_to(root): hashlib.sha256(path.read_bytes()).digest()
            for path in root.rglob("*") if path.is_file()}


def _objects(env):
    return _digests(env.root / "store" / "sha256")


def _ledger_state(case):
    if case.ledgers is None:
        return {side: _sqlite_digest(case.env.root / f"{side}.db") for side in ("candidate", "reference")}
    names = {spec.schema for spec in case.ledgers.values()}
    return {name: digest for name, digest in case.database.inventory().items() if name in names}


def _heads(env, table):
    with closing(env.connect()) as conn:
        cur = conn.cursor()
        cur.execute(f"SELECT head_digest FROM {table}")  # noqa: S608 - fixed table names
        return [row[0] for row in cur.fetchall()]


def _refused(env, **changes):
    before = _digests(env.contract.journal), _objects(env)
    args = dict(clock=env.new_clock("04:18:10"), admission=env.admission(action="resume")) | changes
    assert env.executor(**args).execute("resume") == op.Outcome("blocked")
    assert (_digests(env.contract.journal), _objects(env)) == before


def _decide(env, directory, head):
    """Offline v3 decision over a copy of the restored inputs, at the instant the executor will sample."""
    shutil.copytree(env.release_dir, directory)
    envelope = env.new_clock().envelope("04:18:10")
    packet, data, trust = (json.loads((directory / name).read_text())
                           for name in ("packet.json", "composition.json", "pins.json"))
    snapshot = head["checkpoint"]["snapshot"]
    host = dict(asdict(env.contract), journal=str(env.contract.journal), checkpoint_digest=snapshot)
    trust.update(composition_digest=_compose(env.evidence, envelope).expected_digest, host=host)
    documents = {"packet.json": dict(packet, at=ex._iso("04:18:10"), uncertainty_ms=0),
                 "composition.json": dict(data, clock=envelope), "pins.json": trust,
                 "checkpoint.json": head["checkpoint"],
                 "head.json": dict(mode="reobserve", digest=head["checkpoint_digest"], snapshot=snapshot)}
    for name, value in documents.items():
        (directory / name).write_text(json.dumps(value))
    paths = (directory / name for name in ("pins.json", "independent.json", "head.json"))
    with patch("socket.socket") as sock:
        report = decision.assess(directory, *paths, diagnose._dependencies)
        sock.assert_not_called()
    assert report["authorization"] == "NOT_GRANTED" and report["operational"] == "BLOCKED"
    assert report["dispatch_available"] is report["effect_authorized"] is False
    return report


def _close(env, ledger, head):
    """Administrative closure from an independent readback of the restored head table."""
    run = env.contract.run_digest.removeprefix("sha256:")
    record = json.loads((env.contract.journal / f"{run}.publish.json").read_text())["record"]
    evidence = dict(schema="smart_ads/publication_evidence/v2", run=run, record=record,
                    journal_snapshot=env.contract.checkpoint_digest, source="publication_store_readback", observer="principal:observer",
                    observed_at=ex._iso("04:18:01"), head=head, history_complete=False, writer_fenced=True)
    request = dict(disposition="confirmed", responsible="principal:closure", reason="synthetic readback",
                   decided_at=ex._iso("04:18:02"))
    assert ledger == env.closure_ledger
    pins = dict(journal_snapshot=env.contract.checkpoint_digest, evidence=[_digest(evidence)], tip=None)
    before = _digests(env.contract.journal)
    result = publication_closure.reconcile(env.contract.journal, env.contract.run_digest, ledger, request,
                                           [evidence], pins)
    assert _digests(env.contract.journal) == before
    return result


def _takeover_with_refusals(case):
    """Quarantine, supervisor succession, then lease and binding refusals before any admitted command."""
    env = case.env
    old_lease = env.lease
    assert env.fence.status(env.head["ceremony_digest"]).lease_state == "revoked"
    _refused(env)
    assert _decide(env, case.outside / "decision-early", env.head)["engineering"] == "BLOCKED"
    assert env.takeover(env.floor)
    assert env.lease.generation == old_lease.generation + 1
    _refused(env, custody=op.Custody(env.connect, old_lease),
             admission=env.admission(action="resume", writer_generation=old_lease.generation))
    _refused(env, composition=replace(env.deps, candidate_credential_ref="slot:other"))
    _refused(env, composition=replace(env.deps, reference=replace(env.deps.reference,
                                                                  base_url="https://other.invalid")))
    files = _digests(env.contract.journal)  # A signed ``run`` cannot reopen a journal that already has intents.
    again = env.executor(clock=env.new_clock("04:18:10"), admission=env.admission())
    assert again.execute("run") == op.Outcome("blocked") and _digests(env.contract.journal) == files


def test_loss_restore_and_readback_only(restored):
    env, state = restored.env, restored.state
    effect, ledgers, objects = env.effect(), _ledger_state(restored), _objects(env)
    assert (effect.generation, effect.head_digest) == (1, env.head["checkpoint_digest"])
    floor = env.fence.status(env.head["ceremony_digest"]).time_floor  # The killed process returned no floor.
    assert (floor.generation, floor.instant_us) == (1, op.ceremony._us(ex._iso(ex.TIMES[-1])))
    (published,), history = _heads(env, "live_certification_head"), _heads(env, "live_certification_head_history")
    assert history == [published]
    with _no_external_effects():
        _takeover_with_refusals(restored)
        report = _decide(env, restored.outside / "decision", env.head)
        assert report["engineering"] == "PASS", report["blockers"]
        assert report["blockers"] == ["custody", "target", "providers", "authorization"]
        assert (report["stage"], report["sequence"]) == ("publication_in_doubt", 2)
        closure = _close(env, restored.outside / "closure", published.removeprefix("sha256:"))
        assert (closure["status"], closure["disposition"]) == ("PASS", "confirmed")
        assert closure["reentry"]["collect"] == closure["reentry"]["publish"] == "never"
        assert closure["effect_authorized"] is closure["dispatch_available"] is False
        _refused(env)  # Even a valid signature cannot ignore an existing decision.
        tip = closure["entry_digest"]
        executor = env.executor(admission=env.admission(action="resume", closure_tip=tip))
        result = executor.execute("resume")
        assert (result.status, result.head_digest) == ("complete", closure["head"])
        assert result.effect_authorized is False
        assert result.observation_digest == report["observation_digest"]
        assert executor.execute("resume") == op.Outcome("blocked")  # The journal moved.
        assert env.takeover(result.time_floor)
        again = env.executor(admission=env.admission(action="resume", closure_tip=tip)).execute("resume")
        assert (again.status, again.head_digest) == ("complete", result.head_digest)
    assert len(state.seen_requests) == 1
    assert env.effect() == effect and _ledger_state(restored) == ledgers and _objects(env) == objects
    assert _heads(env, "live_certification_head_history") == history
