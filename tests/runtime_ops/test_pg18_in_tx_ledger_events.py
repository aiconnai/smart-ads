"""Real PostgreSQL 18: events commit with their transition; ``40001``/``40P01`` aborts are counted, not retried."""
from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
import hashlib
import hmac
from pathlib import Path
import time
from typing import Any
import uuid

import pytest

from smart_ads.adapters.storage import StdlibParquetLandingCodec
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.domain.catalog import DatasetSnapshot
from smart_ads.domain.registry import PrivateRegistrySnapshot
from tests.catalog_runtime._support import cut_kwargs, genesis_cut_args, new_fs_world
from tests.provider_runtime._world import T_EXEC, T_FIN, T_RES, build_world, ts6
from tests.runtime_ops.test_pg18_restore_and_exit_drills import (
    DSN_ENV, _autocommit_connect, _disposable_database, _require_dsn, _require_pg_module, _run_pg_dump_and_restore,
)
from tools.catalog_runtime import (
    POSTGRESQL_DIALECT as CAT_PG_DIALECT, AmbiguousCutPending, CatalogLedger, DurableCatalogTransactionService,
)
from tools.mcp_runtime import POSTGRESQL_POINTER_DIALECT, ServedSnapshotPointerStore
from tools.provider_runtime import ReservationLedger, apply_pg_migrations, execute_live_call
from tools.provider_runtime.backends import POSTGRESQL_DIALECT
from tools.runtime_ops import (
    ExternalAnchorRecord, InMemoryExternalAnchorStore, InMemoryRedactedSink, LedgerEventError, LedgerEventTxError,
    RuntimeOpsError, append_ledger_event, append_ledger_event_in_tx, compute_ledger_event_digest,
    compute_schema_inventory, export_ledger_events, install_ledger_event_schema, make_in_tx_event_recorder,
    make_tx_retryable_failure_observer, read_ledger_event_sql, upgrade_ledger_event_schema, verify_inventory_parity,
    verify_ledger_event_chain, verify_ledger_event_schema, verify_restored_against_external_anchor,
)
from tools.runtime_ops.ledger_events import _ledger_event_lock_key

_AT = "2026-12-15T00:00:00Z"


@dataclass(frozen=True)
class _Db:
    dsn: str
    prov: str
    cat: str
    events: str

    def connect(self, schema: str | None = None, *options: str) -> Any:
        if not options:
            return _autocommit_connect(_require_pg_module(), self.dsn, schema)
        opts = " ".join(f"-c {o}" for o in (f"search_path={schema}", *options))
        return _require_pg_module().connect(self.dsn, autocommit=True, options=opts)

    def export(self) -> tuple[Any, ...]:
        return export_ledger_events(lambda: self.connect(self.events))

    def scalar(self, sql: str) -> Any:
        with self.connect() as conn:
            return conn.execute(sql).fetchone()[0]


@pytest.fixture
def db() -> Iterator[_Db]:
    base = _require_dsn(DSN_ENV)
    _require_pg_module()
    with _disposable_database(base) as dsn:
        tag = uuid.uuid4().hex[:8]
        made = _Db(dsn, f"prov_{tag}", f"cat_{tag}", f"ev_{tag}")
        with made.connect() as conn:
            for schema in (made.prov, made.cat, made.events):
                conn.execute(f"CREATE SCHEMA {schema}")
        apply_pg_migrations(lambda: made.connect(made.prov))
        CatalogLedger(lambda: made.connect(made.cat), CAT_PG_DIALECT).install_schema()
        install_ledger_event_schema(lambda: made.connect(made.events))
        yield made


def _provider(db: _Db, tmp_path: Path, recorder: Any, *options: str, **kwargs: Any) -> Any:
    world = build_world(tmp_path / "unused.db")
    ledger = ReservationLedger.from_connection_factory(
        lambda: db.connect(db.prov, *options), POSTGRESQL_DIALECT, tx_event_recorder=recorder, **kwargs)
    world.ledger = world.service._ledger = world.executor._ledger = ledger
    return world


def _execute(world: Any, loc: Any) -> Any:
    return execute_live_call(
        executor=world.executor, bundle=world.bundle, call_side=world.call_side,
        reservation_locator=loc, inventory_port=world.inventory())


def _catalog(db: _Db, root: Path, recorder: Any, *, hook: Any = None, **kwargs: Any) -> tuple[Any, dict[str, Any]]:
    world = new_fs_world(root)
    _, gen_loc = world.build_genesis_generation(tag="ev")
    ledger = CatalogLedger(lambda: db.connect(db.cat), CAT_PG_DIALECT, **kwargs)
    service = DurableCatalogTransactionService(
        ledger, world.store, world.epoch0_loc, parquet_codec=StdlibParquetLandingCodec(),
        tx_event_recorder=recorder, **({} if hook is None else {"fault_hook": hook}))
    service.install_genesis()
    return service, cut_kwargs(genesis_cut_args(world, "ev", gen_loc))


def _observed(sink: InMemoryRedactedSink) -> list[tuple[str, int, dict[str, str]]]:
    return [(r.signal_name, r.value, dict(r.labels)) for r in sink.records()]


def test_one_verified_chain_spans_provider_and_catalog_transitions(db: _Db, tmp_path: Path) -> None:
    recorder = make_in_tx_event_recorder(schema_name=db.events)
    world = _provider(db, tmp_path, recorder)
    loc = world.reserve()
    _execute(world, loc)
    service, args = _catalog(db, tmp_path / "store", recorder)
    service.commit_partition_cut(**args)
    service.publish_dataset_snapshot(cut_id="cut:ev", snapshot_id="snapshot:ev", created_at="2026-11-11T03:10:00Z")
    events = db.export()
    verify_ledger_event_chain(events)
    assert [(e.runtime_kind, e.event_type, e.entity_ref, e.recorded_at_utc) for e in events] == [
        ("provider", "reservation_created", loc.content_digest, ts6(T_RES)),
        ("provider", "reservation_claimed", loc.content_digest, ts6(T_RES)),
        ("provider", "reservation_dispatch_started", loc.content_digest, ts6(T_RES)),
        ("provider", "reservation_response_received", loc.content_digest, ts6(T_EXEC)),
        ("provider", "reservation_consumed", loc.content_digest, ts6(T_FIN)),
        ("catalog", "catalog_cut_committed", "cut:ev", "2026-11-11T03:07:00Z"),
        ("catalog", "catalog_publication_pinned", "cut:ev", "2026-11-11T03:10:00Z"),
        ("catalog", "catalog_snapshot_published", "cut:ev", "2026-11-11T03:10:00Z"),
    ]
    assert verify_ledger_event_schema(lambda: db.connect(db.events)) == db.events
    for kind, schema in (("provider", db.prov), ("catalog", db.cat), ("ledger_event", db.events)):
        compute_schema_inventory(db.connect, runtime_kind=kind, schema_name=schema)  # no foreign relation leaked in


def test_failed_append_rolls_the_transition_back(db: _Db, tmp_path: Path) -> None:
    world = _provider(db, tmp_path, make_in_tx_event_recorder(schema_name="missing_schema"))
    with pytest.raises(LedgerEventTxError) as exc:
        world.reserve()
    assert "missing_schema" not in str(exc.value)
    assert db.scalar(f"SELECT count(*) FROM {db.prov}.reservation") == 0


def test_failure_after_the_append_rolls_the_event_back(db: _Db, tmp_path: Path) -> None:
    def hook(point: str) -> None:
        if point == "tx2_before_commit":
            assert db.scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'") >= 1  # appended, uncommitted
            raise RuntimeError("crash after append")

    recorder = make_in_tx_event_recorder(schema_name=db.events)
    service, args = _catalog(db, tmp_path / "store", recorder, hook=hook)
    with pytest.raises((AmbiguousCutPending, RuntimeError)):
        service.commit_partition_cut(**args)
    assert db.export() == ()
    assert db.scalar(f"SELECT state FROM {db.cat}.catalog_cut") == "intent"


def _append(handle: Any, schema: str | None, ref: str = "cut:x") -> Any:
    return append_ledger_event_in_tx(
        handle, runtime_kind="catalog", event_type="catalog_cut_committed", entity_ref=ref,
        recorded_at_utc=_AT, schema_name=schema)


def test_connection_cursor_and_transaction_state_contract(db: _Db) -> None:
    with db.connect(db.events) as conn:
        for handle in (conn, conn.cursor()):
            with pytest.raises(LedgerEventError, match="open transaction required"):
                _append(handle, db.events)
        with conn.transaction():  # a finished transaction must not leave the probe satisfied
            first = _append(conn, None)
            assert conn.execute("SHOW search_path").fetchone()[0] == db.events
        with pytest.raises(LedgerEventError, match="open transaction required"):
            _append(conn, db.events)
    with _require_pg_module().connect(db.dsn) as implicit:  # non-autocommit driver transaction
        second = _append(implicit, db.events)
        assert db.export() == (first,)
        implicit.commit()
        _append(implicit, db.events)
        implicit.rollback()
    assert db.export() == (first, second)


def test_session_value_of_the_probe_setting_does_not_open_the_gate_in_autocommit(db: _Db) -> None:
    with db.connect(db.events) as conn:
        conn.execute("SET smart_ads.ledger_event_tx = 'open'")
        with pytest.raises(LedgerEventError, match="open transaction required"):
            _append(conn, db.events)
        assert db.export() == ()
        with conn.transaction():
            kept = _append(conn, db.events)
    assert db.export() == (kept,)


def test_legacy_ids_use_digest_references_accepted_by_the_real_chain(db: _Db, tmp_path: Path) -> None:
    recorder = make_in_tx_event_recorder(schema_name=db.events)
    plain, args = _catalog(db, tmp_path / "store", None)
    args["cut_id"] = "cut:token=demo legacy"
    plain.commit_partition_cut(**args)
    service, _ = _catalog(db, tmp_path / "store", recorder)
    service.publish_dataset_snapshot(
        cut_id=args["cut_id"], snapshot_id="snapshot:ev", created_at="2026-11-11T03:10:00Z")
    ref = "cut_ref:sha256:" + hashlib.sha256(args["cut_id"].encode()).hexdigest()
    assert [(e.event_type, e.entity_ref) for e in db.export()] == [
        ("catalog_publication_pinned", ref), ("catalog_snapshot_published", ref)]


def test_stale_tip_under_repeatable_read_is_rejected_instead_of_forking(db: _Db) -> None:
    with db.connect(db.events) as stale:
        stale.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
        stale.execute(f"SELECT count(*) FROM {db.events}.ledger_event").fetchone()  # pins the snapshot
        kept = append_ledger_event(
            lambda: db.connect(db.events), runtime_kind="d4", event_type="d4_floor_cas", entity_ref="d4:1",
            recorded_at_utc=_AT)
        with pytest.raises((LedgerEventTxError, LedgerEventError)):
            _append(stale, db.events)
        stale.execute("ROLLBACK")
    assert db.export() == (kept,)


def test_concurrent_appends_and_rollbacks_leave_one_gapless_chain(db: _Db) -> None:
    def worker(index: int) -> None:
        with db.connect(db.events) as conn:
            for step in range(6):
                conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
                _append(conn, db.events, f"cut:{index}-{step}")
                conn.execute("ROLLBACK" if step % 3 == 2 else "COMMIT")

    with ThreadPoolExecutor(max_workers=5) as pool:
        for future in [pool.submit(worker, i) for i in range(5)]:
            future.result(timeout=60)
    events = db.export()
    verify_ledger_event_chain(events)
    assert len(events) == 20 and {e.entity_ref for e in events} == {f"cut:{i}-{s}" for i in range(5) for s in (0, 1, 3, 4)}


def _wait_blocked(db: _Db, pid: int) -> None:
    deadline = time.monotonic() + 10
    while db.scalar(f"SELECT count(*) FROM pg_stat_activity WHERE pid = {pid} AND wait_event_type = 'Lock'") != 1:
        if time.monotonic() > deadline:
            raise TimeoutError("rival session never blocked")
        time.sleep(0.01)


def test_real_deadlock_after_the_external_effect_is_counted_once_and_never_redispatched(
    db: _Db, tmp_path: Path,
) -> None:
    """A rival takes the chain lock first and then the reservation row: the inverse of the runtime's lock order."""
    sink = InMemoryRedactedSink()
    real = make_in_tx_event_recorder(schema_name=db.events)
    rivals: list[Future[None]] = []
    with ThreadPoolExecutor(max_workers=1) as pool, db.connect(db.prov, "deadlock_timeout=10s") as rival:

        def rival_run() -> None:
            rival.execute("SELECT state FROM reservation FOR UPDATE").fetchone()
            rival.execute("COMMIT")

        def recorder(cur: Any, kind: str, event: str, ref: str, nonce: str | None, at: str) -> Any:
            if event == "reservation_consumed":
                rival.execute("BEGIN")
                rival.execute("SELECT pg_advisory_xact_lock(%s)", (_ledger_event_lock_key(db.events),))
                rivals.append(pool.submit(rival_run))
                _wait_blocked(db, rival.info.backend_pid)
            return real(cur, kind, event, ref, nonce, at)

        world = _provider(
            db, tmp_path, recorder, "deadlock_timeout=100ms",
            retryable_failure_observer=make_tx_retryable_failure_observer(sink, observed_at_utc=lambda: _AT))
        loc = world.reserve()
        with pytest.raises(Exception) as exc:  # noqa: PT011 - redaction is asserted below
            _execute(world, loc)
        rivals[0].result(timeout=15)
    assert len(rivals) == 1
    assert "process" not in str(exc.value).lower() and db.dsn not in repr(exc.value)
    assert _observed(sink) == [("tx_retryable_failure_total", 1, {"runtime_kind": "provider", "sqlstate": "40P01"})]
    assert (world.transport.builds, world.transport.fetches) == (1, 1)
    assert world.ledger.get(loc).state == "in_doubt"
    assert db.scalar(f"SELECT count(*) FROM {db.prov}.consumption") == 0
    assert [e.event_type for e in db.export()] == [
        "reservation_created", "reservation_claimed", "reservation_dispatch_started", "reservation_response_received",
        "reservation_in_doubt"]
    with pytest.raises(Exception, match="reservation_terminal"):
        world.executor.fetch_observations(world.call_for(loc))
    assert (world.transport.builds, world.transport.fetches) == (1, 1)


def test_server_raised_serialization_failure_is_counted_and_leaves_the_cut_pending(db: _Db, tmp_path: Path) -> None:
    sink = InMemoryRedactedSink()
    calls: list[str] = []

    def failing(cur: Any, _kind: str, event: str, *_rest: Any) -> None:
        calls.append(event)
        cur.execute("DO $$ BEGIN RAISE EXCEPTION 'token=hunter2' USING ERRCODE = '40001'; END $$")

    service, args = _catalog(
        db, tmp_path / "store", failing,
        retryable_failure_observer=make_tx_retryable_failure_observer(sink, observed_at_utc=lambda: _AT))
    with pytest.raises(AmbiguousCutPending) as exc:
        service.commit_partition_cut(**args)
    assert "hunter2" not in str(exc.value) and calls == ["catalog_cut_committed"]
    assert _observed(sink) == [("tx_retryable_failure_total", 1, {"runtime_kind": "catalog", "sqlstate": "40001"})]
    assert service.reconcile().status == "intent_pending" and db.export() == ()


def test_ledger_event_and_mcp_inventories_are_deterministic_and_content_sensitive(db: _Db) -> None:
    def digest(kind: str, schema: str) -> Any:
        return compute_schema_inventory(db.connect, runtime_kind=kind, schema_name=schema)

    empty = digest("ledger_event", db.events)
    append_ledger_event(
        lambda: db.connect(db.events), runtime_kind="d4", event_type="d4_floor_cas", entity_ref="d4:1",
        recorded_at_utc=_AT)
    filled = digest("ledger_event", db.events)
    assert [t.row_count for t in filled.tables] == [1]
    assert filled == digest("ledger_event", db.events) and filled.combined_digest != empty.combined_digest

    snapshot = ArtifactLocator.from_digest(DatasetSnapshot.SCHEMA, "sha256:" + "1" * 64)
    registry = ArtifactLocator.from_digest(PrivateRegistrySnapshot.SCHEMA, "sha256:" + "2" * 64)
    digests = []
    for name, cells in (("mcp_a", ("cell:a", "cell:B")), ("mcp_b", ("cell:B", "cell:a"))):
        with db.connect() as conn:
            conn.execute(f"CREATE SCHEMA {name}")
        store = ServedSnapshotPointerStore(lambda n=name: db.connect(n), POSTGRESQL_POINTER_DIALECT)
        store.install_schema()
        for cell in cells:
            for epoch in (1, 2):
                store.advance_pointer(
                    cell_ref=cell, served_epoch=epoch, snapshot_locator=snapshot, registry_locator=registry,
                    scope_inventory_locators={("tenant:a", "binding:a", "scope:a"): (snapshot,)}, promoted_at_utc=_AT)
        digests.append(digest("mcp", name))
    assert [(t.table_name, t.row_count) for t in digests[0].tables] == [
        ("served_snapshot_history", 4), ("served_snapshot_pointer", 2)]
    assert [t.digest for t in digests[0].tables] == [t.digest for t in digests[1].tables]  # insertion order is irrelevant


# ------------------------------------------------------------------ in-place upgrade of a base-revision chain

_BASE_DDL_SHA256 = "3b019ece2ccf4fd5a755c5559691bf6a741285b32d848f10c809d9ad6f09ae25"
_LEGACY_SCHEMA = "ev_base"


def _base_revision_ddl() -> str:
    """The exact script shipped before ``catalog_publication_pinned``, pinned by its digest."""
    ddl = read_ledger_event_sql().replace("            'catalog_publication_pinned',\n", "")
    assert hashlib.sha256(ddl.encode()).hexdigest() == _BASE_DDL_SHA256
    return ddl


def _install_base_revision(db: _Db) -> None:
    with db.connect() as conn:
        conn.execute(f"CREATE SCHEMA {_LEGACY_SCHEMA}")
    with db.connect(_LEGACY_SCHEMA) as conn:
        conn.execute(_base_revision_ddl())


def _seed_base_chain(connect: Any) -> tuple[Any, ...]:
    first = append_ledger_event(
        connect, runtime_kind="provider", event_type="reservation_created", entity_ref="res:1", nonce="n-1",
        recorded_at_utc=_AT)
    fields = {"event_seq": 2, "runtime_kind": "catalog", "event_type": "catalog_cut_committed",
              "entity_ref": "cut:\x7flegacy", "nonce": None, "recorded_at_utc": _AT,
              "prev_event_digest": first.event_digest}
    with connect() as conn:  # only the base-revision writer accepted this reference
        conn.execute(
            f"INSERT INTO ledger_event ({', '.join(fields)}, event_digest) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (*fields.values(), compute_ledger_event_digest(**fields)))
    append_ledger_event(
        connect, runtime_kind="d4", event_type="d4_floor_cas", entity_ref="d4:1", recorded_at_utc=_AT)
    return export_ledger_events(connect)


class _HmacAnchorSigner:
    _KEY = b"disposable-test-key"

    def sign(self, anchor: ExternalAnchorRecord) -> ExternalAnchorRecord:
        body = replace(anchor, signature_digest="sha256:" + "0" * 64).canonical_json()
        return replace(anchor, signature_digest="sha256:" + hmac.new(self._KEY, body, hashlib.sha256).hexdigest())

    def verify_anchor(self, anchor: ExternalAnchorRecord) -> bool:
        return hmac.compare_digest(self.sign(anchor).signature_digest, anchor.signature_digest)


def _anchor_at(tip: Any) -> Any:
    """Publish a signed anchor at ``tip``; return a check of any exported chain against it."""
    signer, store, pinned = _HmacAnchorSigner(), InMemoryExternalAnchorStore(), "sha256:" + "a" * 64
    store.publish_anchor(signer.sign(ExternalAnchorRecord(
        anchor_id="anchor:base", anchor_seq=1, catalog_head_epoch=1, catalog_head_digest=pinned, d4_floor_epoch=0,
        d4_floor_head_digest=None, ledger_event_seq=tip.event_seq, ledger_event_digest=tip.event_digest,
        anchored_at_utc=_AT, signature_digest=pinned)))

    def check(events: tuple[Any, ...]) -> None:
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=signer, catalog_head_epoch=1, catalog_head_digest=pinned, d4_floor_epoch=0,
            d4_floor_head_digest=None, ledger_event_seq=events[-1].event_seq,
            ledger_event_digest=events[-1].event_digest,
            ledger_event_anchor_seq_digest=events[tip.event_seq - 1].event_digest)

    return check


def _physical_state(conn: Any) -> tuple[Any, ...]:
    table = conn.execute(
        "SELECT oid, relfilenode, relowner, relacl::text FROM pg_class WHERE oid = 'ledger_event'::regclass").fetchone()
    triggers = conn.execute(
        "SELECT oid, tgname, tgenabled::text FROM pg_trigger WHERE tgrelid = 'ledger_event'::regclass ORDER BY oid")
    rows = conn.execute("SELECT ctid::text, xmin::text, l.* FROM ledger_event l ORDER BY event_seq")
    return table, triggers.fetchall(), rows.fetchall()


def _constraints(conn: Any) -> list[Any]:
    return conn.execute(
        "SELECT conname, pg_get_constraintdef(oid), convalidated FROM pg_constraint "
        "WHERE conrelid = 'ledger_event'::regclass ORDER BY conname").fetchall()


@pytest.mark.parametrize("conname", ["ledger_event_event_type_check", 'Odd "name" %s'])
def test_restored_base_revision_chain_is_upgraded_in_place_under_its_signed_anchor(db: _Db, conname: str) -> None:
    _install_base_revision(db)
    with db.connect(_LEGACY_SCHEMA) as conn:
        if conname != "ledger_event_event_type_check":
            quoted = conname.replace('"', '""')
            conn.execute(f'ALTER TABLE ledger_event RENAME CONSTRAINT ledger_event_event_type_check TO "{quoted}"')
    before = _seed_base_chain(lambda: db.connect(_LEGACY_SCHEMA))
    check_anchor = _anchor_at(before[-1])
    with _disposable_database(_require_dsn(DSN_ENV)) as target_dsn:
        target = replace(db, dsn=target_dsn, events=_LEGACY_SCHEMA)
        _run_pg_dump_and_restore(
            source_dsn=db.dsn, target_dsn=target_dsn, schema=_LEGACY_SCHEMA, preserve_ownership=False)
        pinned = {"runtime_kind": "catalog", "event_type": "catalog_publication_pinned", "entity_ref": "cut:1",
                  "recorded_at_utc": _AT}

        def connect() -> Any:
            return target.connect(_LEGACY_SCHEMA)

        def inventory() -> Any:
            return compute_schema_inventory(target.connect, runtime_kind="ledger_event", schema_name=_LEGACY_SCHEMA)

        with pytest.raises(LedgerEventError, match="constraints missing or tampered"):
            verify_ledger_event_schema(connect)
        with pytest.raises(RuntimeOpsError, match="storage_unavailable"):
            append_ledger_event(connect, **pinned)
        with connect() as conn:
            conn.execute("GRANT SELECT, INSERT ON ledger_event TO PUBLIC")
            physical, restored_inventory = _physical_state(conn), inventory()

            assert upgrade_ledger_event_schema(connect) is True
            upgraded = _constraints(conn)
            assert upgrade_ledger_event_schema(connect) is False
            assert _constraints(conn) == upgraded and _physical_state(conn) == physical
        assert verify_ledger_event_schema(connect) == _LEGACY_SCHEMA
        verify_inventory_parity(restored_inventory, inventory(), allow_schema_rename=False)
        assert target.export() == before
        check_anchor(before)

        added = append_ledger_event(connect, **pinned)
        assert (added.event_seq, added.prev_event_digest) == (4, before[-1].event_digest)
        assert target.export() == (*before, added)
        check_anchor(target.export())


def test_concurrent_upgrades_apply_once_and_a_current_schema_is_a_no_op(db: _Db) -> None:
    assert upgrade_ledger_event_schema(lambda: db.connect(db.events)) is False
    _install_base_revision(db)
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(upgrade_ledger_event_schema, lambda: db.connect(_LEGACY_SCHEMA)) for _ in range(4)]
        assert sorted(f.result(timeout=30) for f in futures) == [False, False, False, True]


_EVENT_CHECK = "ledger_event_event_type_check"


@pytest.mark.parametrize("tamper", [
    f"ALTER TABLE ledger_event DROP CONSTRAINT {_EVENT_CHECK}",
    f"ALTER TABLE ledger_event DROP CONSTRAINT {_EVENT_CHECK}; "
    f"ALTER TABLE ledger_event ADD CONSTRAINT {_EVENT_CHECK} CHECK (event_type IN ('d4_floor_cas', 'other'))",
    "ALTER TABLE ledger_event ADD CHECK (entity_ref <> 'x')",
    "ALTER TABLE ledger_event ADD CHECK (event_seq >= 1)",
    "ALTER TABLE ledger_event DROP CONSTRAINT ledger_event_event_seq_check; "
    "ALTER TABLE ledger_event ADD CHECK (event_seq >= 1) NOT VALID",
    "ALTER TABLE ledger_event ADD COLUMN extra TEXT",
    "ALTER TABLE ledger_event DISABLE TRIGGER ledger_event_append_only",
    "DROP TRIGGER ledger_event_no_delete ON ledger_event",
    "CREATE OR REPLACE FUNCTION ledger_event_append_only_fn() RETURNS TRIGGER SECURITY INVOKER "
    "SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql",
])
def test_upgrade_refuses_any_other_schema_without_changing_it(db: _Db, tamper: str) -> None:
    _install_base_revision(db)
    with db.connect(_LEGACY_SCHEMA) as conn:
        conn.execute(tamper)
        before = (_constraints(conn), _physical_state(conn))
        with pytest.raises(LedgerEventError, match="missing or tampered"):
            upgrade_ledger_event_schema(lambda: db.connect(_LEGACY_SCHEMA))
        assert (_constraints(conn), _physical_state(conn)) == before


def test_upgrade_requires_an_existing_table_in_the_active_schema(db: _Db) -> None:
    with pytest.raises(LedgerEventError, match="schema missing or tampered"):
        upgrade_ledger_event_schema(lambda: db.connect(db.prov))


def test_failed_upgrade_is_redacted_and_rolls_back(db: _Db) -> None:
    """A name clash makes ``ADD CONSTRAINT`` fail after ``DROP CONSTRAINT`` already ran."""
    _install_base_revision(db)
    with db.connect(_LEGACY_SCHEMA) as conn:
        conn.execute(f"ALTER TABLE ledger_event RENAME CONSTRAINT {_EVENT_CHECK} TO renamed_check")
        conn.execute(f"ALTER TABLE ledger_event RENAME CONSTRAINT ledger_event_event_seq_check TO {_EVENT_CHECK}")
        before = (_constraints(conn), _physical_state(conn))
        with pytest.raises(RuntimeOpsError) as exc:
            upgrade_ledger_event_schema(lambda: db.connect(_LEGACY_SCHEMA))
        assert str(exc.value) == "runtime_ops.ledger_event: migration_failed" and exc.value.__cause__ is None
        assert (_constraints(conn), _physical_state(conn)) == before
