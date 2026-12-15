"""Dedicated PostgreSQL 18 tests for ``tools/provider_runtime`` (ADR-0002 F-01, R-02, A-05..A-09, A-16)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import Any
import uuid

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tests.provider_runtime._fakes import count_lines
from tests.provider_runtime._support import (
    ProviderBackendSpec, _pg_connect, exec_raw, is_db_integrity_error, open_ledger,
    postgres_provider_schema, wait_no_pg_advisory_locks,
)
from tests.provider_runtime._world import T_EXEC, T_FIN, T_RES, build_world, make_clock
from tools.provider_runtime.backends import (
    PG_MIGRATIONS, apply_pg_migrations, read_pg_migration_sql, verify_pg_schema,
)
from tools.provider_runtime.executor import execute_live_call
from tools.provider_runtime.ports import (
    LedgerIntegrityError, LedgerTransitionError,
    PreDispatchFreshnessError, RecoveryBlockedError, ReservationRefusedError,
    ReservationUnavailableError,
)
from tools.provider_runtime.reservation_ledger import (
    POSTGRESQL_DIALECT, ReservationKey, ReservationLedger,
)

AMB = "ambiguous_external_effect"


def _norm_ws(text: str | None) -> str | None:
    return None if text is None else " ".join(text.split())


def _strip_schema(text: str | None, schema: str) -> str | None:
    if text is None:
        return None
    return _norm_ws(text.replace(f'"{schema}".', "").replace(f"{schema}.", ""))


def _introspect_pg_provider(spec: ProviderBackendSpec) -> dict[str, Any]:
    conn = _pg_connect(spec)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name"
            )
            tables = [r[0] for r in cur.fetchall()]
            cur.execute(
                "SELECT table_name, ordinal_position, column_name, data_type, udt_name, is_nullable, column_default "
                "FROM information_schema.columns WHERE table_schema = current_schema() "
                "ORDER BY table_name, ordinal_position"
            )
            columns = [tuple(r) for r in cur.fetchall()]
            cur.execute(
                "SELECT cls.relname, con.contype::text, con.conname, pg_get_constraintdef(con.oid, true) "
                "FROM pg_catalog.pg_constraint con "
                "JOIN pg_catalog.pg_class cls ON cls.oid = con.conrelid "
                "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
                "WHERE ns.nspname = current_schema() AND con.contype IN ('p', 'u', 'f', 'c', 'n') "
                "ORDER BY cls.relname, con.contype, con.conname"
            )
            constraints = [(r[0], r[1], r[2], _strip_schema(r[3], spec.schema)) for r in cur.fetchall()]
            cur.execute(
                "SELECT tablename, indexname, indexdef FROM pg_catalog.pg_indexes "
                "WHERE schemaname = current_schema() ORDER BY tablename, indexname"
            )
            indexes = [(r[0], r[1], _strip_schema(r[2], spec.schema)) for r in cur.fetchall()]
            cur.execute(
                "SELECT cls.relname, trg.tgname, trg.tgenabled::text, trg.tgtype, trg.tgqual IS NULL, "
                "proc.proname, pg_get_triggerdef(trg.oid) "
                "FROM pg_catalog.pg_trigger trg "
                "JOIN pg_catalog.pg_class cls ON cls.oid = trg.tgrelid "
                "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
                "JOIN pg_catalog.pg_proc proc ON proc.oid = trg.tgfoid "
                "WHERE ns.nspname = current_schema() AND NOT trg.tgisinternal "
                "ORDER BY cls.relname, trg.tgname"
            )
            triggers = [
                (r[0], r[1], r[2], int(r[3]), r[4], r[5], _strip_schema(r[6], spec.schema))
                for r in cur.fetchall()
            ]
            cur.execute(
                "SELECT proc.proname, proc.pronargs, proc.prosecdef, lang.lanname, proc.proconfig, proc.prosrc "
                "FROM pg_catalog.pg_proc proc "
                "JOIN pg_catalog.pg_namespace ns ON ns.oid = proc.pronamespace "
                "JOIN pg_catalog.pg_language lang ON lang.oid = proc.prolang "
                "WHERE ns.nspname = current_schema() ORDER BY proc.proname, proc.pronargs"
            )
            procs = [
                (r[0], int(r[1]), bool(r[2]), r[3], tuple(r[4] or ()), _norm_ws(r[5]))
                for r in cur.fetchall()
            ]
            cur.execute("SELECT version FROM reservation_schema_migrations ORDER BY version")
            versions = [int(r[0]) for r in cur.fetchall()]
    finally:
        conn.close()
    return {
        "tables": tables,
        "columns": columns,
        "indexes": indexes,
        "constraints": constraints,
        "triggers": triggers,
        "procs": procs,
        "versions": versions,
    }


def _apply_raw_pg_scripts(spec: ProviderBackendSpec, files: tuple[str, ...]) -> None:
    conn = _pg_connect(spec)
    try:
        with conn.cursor() as cur:
            cur.execute("BEGIN")
            try:
                cur.execute("\n".join(read_pg_migration_sql(name) for name in files))
                cur.execute("COMMIT")
            except BaseException:
                cur.execute("ROLLBACK")
                raise
    finally:
        conn.close()


# ------------------------------------------------------------------ F-01: direct-session kill


def _terminate_advisory_session(spec: ProviderBackendSpec, app_tag: str) -> int:
    rows = exec_raw(
        spec,
        "SELECT a.pid, pg_terminate_backend(a.pid, 5000) "
        "FROM pg_catalog.pg_stat_activity a "
        "JOIN pg_catalog.pg_locks l ON l.pid = a.pid "
        "WHERE a.application_name = ? AND a.pid <> pg_backend_pid() "
        "AND l.locktype = 'advisory' AND l.granted",
        (app_tag,),
    )
    assert len(rows) == 1 and rows[0][1] is True
    return int(rows[0][0])


def test_f01_pg_terminate_backend_at_response_marked_blocks_finalize_and_recovers(tmp_path: Path) -> None:
    with postgres_provider_schema() as spec:
        import psycopg  # noqa: PLC0415

        app_tag = f"f01_lease_{spec.schema}"
        terminated: list[int] = []

        def tagged_connect() -> Any:
            return psycopg.connect(
                spec.target, autocommit=True, options=f"-c search_path={spec.schema} -c application_name={app_tag}",
            )

        def kill_lease_session(point: str) -> None:
            if point == "executor.after_response_marked":
                terminated.append(_terminate_advisory_session(spec, app_tag))

        log = tmp_path / "f01_resp.log"
        # Seed reservation using clean spec first, then drive execute_live_call on tagged session.
        seed_world = build_world(spec, log_path=str(log))
        loc = seed_world.reserve()
        exec_world = build_world(spec, clocks=(make_clock(T_EXEC), make_clock(T_FIN)), log_path=str(log), fault_hook=kill_lease_session)
        from tools.provider_runtime.executor import LiveProviderExecutor  # noqa: PLC0415
        from tests.provider_runtime._fakes import StaticBundles  # noqa: PLC0415

        tagged_ledger = ReservationLedger.from_connection_factory(
            tagged_connect, POSTGRESQL_DIALECT, fault_hook=kill_lease_session,
        )
        surviving = LiveProviderExecutor(
            ledger=tagged_ledger,
            bundles=StaticBundles(exec_world.bundle),
            clock_port=exec_world.clock,
            selection_port=exec_world.selection,
            authority_port=exec_world.authority,
            credential_port=exec_world.credentials,
            transport_factory=exec_world.transport,
            fault_hook=kill_lease_session,
        )
        with pytest.raises(LedgerIntegrityError, match="storage_unavailable"):
            execute_live_call(
                executor=surviving, bundle=exec_world.bundle, call_side=exec_world.call_side,
                reservation_locator=loc, inventory_port=exec_world.inventory(),
            )
        assert len(terminated) == 1
        assert count_lines(str(log), "dispatch") == 1
        wait_no_pg_advisory_locks(spec)
        observer = open_ledger(spec)
        row = observer.get(loc)
        assert (row.state, row.phase) == ("reserved", 3)
        assert observer.get_consumption(row.key) is None
        assert observer.recover() == (row.key,)
        after = observer.get(loc)
        assert (after.state, after.in_doubt_reason, after.failure_code) == ("in_doubt", AMB, "worker_loss_recovered")
        with pytest.raises(ReservationUnavailableError) as term:
            exec_world.executor.fetch_observations(exec_world.call_for(loc))
        assert term.value.reason_code == "reservation_terminal"


def test_f01_pg_terminate_backend_during_pre_dispatch_leaves_orphan_until_recover(tmp_path: Path) -> None:
    with postgres_provider_schema() as spec:
        import psycopg  # noqa: PLC0415

        app_tag = f"f01_pre_{spec.schema}"
        terminated: list[int] = []

        def tagged_connect() -> Any:
            return psycopg.connect(
                spec.target, autocommit=True, options=f"-c search_path={spec.schema} -c application_name={app_tag}",
            )

        def kill_and_fail_second_check(point: str) -> None:
            if point == "executor.after_dispatch_marked":
                terminated.append(_terminate_advisory_session(spec, app_tag))

        log = tmp_path / "f01_pre.log"
        # Clock mismatch on second check triggers pre_dispatch failure handler, which fails on dead lease conn.
        bad_second = build_world(
            spec,
            clocks=(make_clock(T_RES), make_clock(T_RES - 10_000_000)),
            log_path=str(log),
            fault_hook=kill_and_fail_second_check,
        )
        loc = bad_second.reserve()
        from tools.provider_runtime.executor import LiveProviderExecutor  # noqa: PLC0415
        from tests.provider_runtime._fakes import StaticBundles  # noqa: PLC0415

        tagged_ledger = ReservationLedger.from_connection_factory(
            tagged_connect, POSTGRESQL_DIALECT, fault_hook=kill_and_fail_second_check,
        )
        surviving = LiveProviderExecutor(
            ledger=tagged_ledger,
            bundles=StaticBundles(bad_second.bundle),
            clock_port=bad_second.clock,
            selection_port=bad_second.selection,
            authority_port=bad_second.authority,
            credential_port=bad_second.credentials,
            transport_factory=bad_second.transport,
            fault_hook=kill_and_fail_second_check,
        )
        with pytest.raises(LedgerIntegrityError, match="storage_unavailable"):
            execute_live_call(
                executor=surviving, bundle=bad_second.bundle, call_side=bad_second.call_side,
                reservation_locator=loc, inventory_port=bad_second.inventory(),
            )
        assert len(terminated) == 1
        assert (count_lines(str(log), "build"), count_lines(str(log), "dispatch")) == (0, 0)
        wait_no_pg_advisory_locks(spec)
        observer = open_ledger(spec)
        assert (observer.get(loc).state, observer.get(loc).phase) == ("reserved", 2)
        assert observer.recover() == (observer.get(loc).key,)
        assert observer.get(loc).state == "in_doubt"


# ------------------------------------------------------------------ R-02: 3-way schema parity + v1->v2


def test_pg18_r02_three_way_schema_parity_and_populated_v1_upgrade(tmp_path: Path) -> None:
    with ExitStack() as stack:
        spec_sql = stack.enter_context(postgres_provider_schema(apply_migrations=False))
        spec_fresh = stack.enter_context(postgres_provider_schema(apply_migrations=True))
        spec_v1 = stack.enter_context(postgres_provider_schema(apply_migrations=True, target_version=20260101))

        _apply_raw_pg_scripts(spec_sql, tuple(fname for _, fname in PG_MIGRATIONS))

        # Populate spec_v1 while still at v1 (20260101): 1 consumed reservation + 1 phase-3 reservation without dispatch clocks.
        src_world = build_world(tmp_path / "seed_v1.sqlite3")
        loc_consumed = src_world.reserve()
        _, fin = execute_live_call(
            executor=src_world.executor, bundle=src_world.bundle, call_side=src_world.call_side,
            reservation_locator=loc_consumed, inventory_port=src_world.inventory(),
        )
        row_consumed = src_world.ledger.get(loc_consumed)
        stored_consumed = src_world.ledger.get_consumption(row_consumed.key)
        assert fin and row_consumed and stored_consumed is not None

        w2 = build_world(tmp_path / "seed_v1_p3.sqlite3", nonce="nonce-v1-p3")
        loc_p3 = w2.reserve()
        w2.executor.fetch_observations(w2.call_for(loc_p3))
        row_p3 = w2.ledger.get(loc_p3)
        assert row_p3 is not None and row_p3.phase == 3

        _insert_v1_row(
            spec_v1,
            row_consumed,
            state="consumed",
            resp_digest="sha256:" + "9" * 64,
        )
        exec_raw(
            spec_v1,
            "INSERT INTO consumption (authorization_digest, nonce, execution_digest, execution_json, "
            "consumption_digest, consumption_json) VALUES (?, ?, ?, ?, ?, ?)",
            (
                row_consumed.key.authorization_digest,
                row_consumed.key.nonce,
                stored_consumed.execution_digest,
                stored_consumed.execution_json,
                stored_consumed.consumption_digest,
                stored_consumed.consumption_json,
            ),
        )
        _insert_v1_row(
            spec_v1,
            row_p3,
            state="reserved",
            resp_digest="sha256:" + "8" * 64,
        )

        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_v1)

        applied = apply_pg_migrations(lambda: _pg_connect(spec_v1), target_version=20261214)
        assert applied == (20261212, 20261214)
        assert _introspect_pg_provider(spec_sql) == _introspect_pg_provider(spec_fresh) == _introspect_pg_provider(spec_v1)

        ledger_v1 = open_ledger(spec_v1)
        assert ledger_v1.get_consumption(row_consumed.key) == stored_consumed
        migrated_consumed = ledger_v1.get(loc_consumed)
        assert migrated_consumed is not None
        assert migrated_consumed.state == "consumed"
        assert migrated_consumed.dispatch_now_us is None
        with pytest.raises(LedgerTransitionError, match="dispatch_clock_missing"):
            ledger_v1.finalize_consumed(
                row_p3.key,
                execution_json=stored_consumed.execution_json,
                consumption_json=stored_consumed.consumption_json,
            )


def test_pg18_r02_populated_v2_to_v3_upgrade_preserves_dispatch_clocks(tmp_path: Path) -> None:
    with ExitStack() as stack:
        spec_fresh = stack.enter_context(postgres_provider_schema(apply_migrations=True))
        spec_v2 = stack.enter_context(postgres_provider_schema(apply_migrations=True, target_version=20261212))

        w_con = build_world(tmp_path / "seed_v2_con.sqlite3", nonce="nonce-v2-con")
        loc_con = w_con.reserve()
        execute_live_call(
            executor=w_con.executor, bundle=w_con.bundle, call_side=w_con.call_side,
            reservation_locator=loc_con, inventory_port=w_con.inventory(),
        )
        row_con = w_con.ledger.get(loc_con)
        assert row_con is not None
        stored_con = w_con.ledger.get_consumption(row_con.key)
        assert stored_con is not None

        w_p3 = build_world(tmp_path / "seed_v2_p3.sqlite3", nonce="nonce-v2-p3")
        loc_p3 = w_p3.reserve()
        w_p3.executor.fetch_observations(w_p3.call_for(loc_p3))
        row_p3 = w_p3.ledger.get(loc_p3)
        assert row_p3 is not None and row_p3.phase == 3
        assert row_p3.dispatch_now_us is not None and row_p3.dispatch_lower_us is not None

        from smart_ads.contracts.jcs import canonicalize_jcs  # noqa: PLC0415

        for row, state, resp in ((row_con, "consumed", "sha256:" + "9" * 64), (row_p3, "reserved", "sha256:" + "8" * 64)):
            exec_raw(
                spec_v2,
                "INSERT INTO reservation (authorization_digest, nonce, reservation_digest, reservation_json, "
                "authorization_json, state, phase, response_digest, authority_epoch, authority_digest, "
                "selection_digest, fingerprint_digest, clock_lower_us, clock_now_us, dispatch_lower_us, dispatch_now_us) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row.key.authorization_digest, row.key.nonce, row.reservation_locator.content_digest,
                    canonicalize_jcs(row.record.to_dict()), canonicalize_jcs(row.authorization.to_dict()),
                    state, 3, resp, row.facts.authority_epoch, row.facts.authority_digest,
                    row.facts.selection_digest, row.facts.fingerprint_digest, row.facts.clock_lower_us,
                    row.facts.clock_now_us, row.dispatch_lower_us, row.dispatch_now_us,
                ),
            )
        exec_raw(
            spec_v2,
            "INSERT INTO consumption (authorization_digest, nonce, execution_digest, execution_json, "
            "consumption_digest, consumption_json) VALUES (?, ?, ?, ?, ?, ?)",
            (
                row_con.key.authorization_digest, row_con.key.nonce, stored_con.execution_digest,
                stored_con.execution_json, stored_con.consumption_digest, stored_con.consumption_json,
            ),
        )

        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_v2)

        assert apply_pg_migrations(lambda: _pg_connect(spec_v2), target_version=20261214) == (20261214,)
        assert _introspect_pg_provider(spec_v2) == _introspect_pg_provider(spec_fresh)

        ledger_v2 = open_ledger(spec_v2)
        assert ledger_v2.get_consumption(row_con.key) == stored_con
        migrated_p3 = ledger_v2.get(loc_p3)
        assert migrated_p3 is not None and migrated_p3.phase == 3
        assert migrated_p3.dispatch_now_us == row_p3.dispatch_now_us
        assert migrated_p3.dispatch_lower_us == row_p3.dispatch_lower_us


def _insert_v1_row(spec: ProviderBackendSpec, r: Any, *, state: str, resp_digest: str) -> None:
    from smart_ads.contracts.jcs import canonicalize_jcs  # noqa: PLC0415

    rec_b = canonicalize_jcs(r.record.to_dict())
    auth_b = canonicalize_jcs(r.authorization.to_dict())
    exec_raw(
        spec,
        "INSERT INTO reservation (authorization_digest, nonce, reservation_digest, reservation_json, "
        "authorization_json, state, phase, response_digest, authority_epoch, authority_digest, "
        "selection_digest, fingerprint_digest, clock_lower_us, clock_now_us) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            r.key.authorization_digest, r.key.nonce, r.reservation_locator.content_digest, rec_b, auth_b,
            state, 3, resp_digest, r.facts.authority_epoch, r.facts.authority_digest,
            r.facts.selection_digest, r.facts.fingerprint_digest, r.facts.clock_lower_us, r.facts.clock_now_us,
        ),
    )


# ------------------------------------------------------------------ A-05..A-09, A-16: tamper + redaction + lifecycle


def test_pg18_tamper_trigger_truncate_and_schema_guards() -> None:
    with postgres_provider_schema() as spec:
        w = build_world(spec)
        loc = w.reserve()
        execute_live_call(
            executor=w.executor, bundle=w.bundle, call_side=w.call_side,
            reservation_locator=loc, inventory_port=w.inventory(),
        )
        for stmt in (
            "TRUNCATE TABLE consumption",
            "TRUNCATE TABLE reservation CASCADE",
            "TRUNCATE TABLE quarantined_nonce",
            "TRUNCATE TABLE restoration_quarantine CASCADE",
        ):
            with pytest.raises(Exception) as exc_info:
                exec_raw(spec, stmt)
            assert is_db_integrity_error(exc_info.value)

        exec_raw(spec, "DROP TRIGGER reservation_guard ON reservation")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec)

    with postgres_provider_schema() as spec_dis:
        exec_raw(spec_dis, "ALTER TABLE reservation DISABLE TRIGGER dispatch_clock_guard")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_dis)

    with postgres_provider_schema() as spec_fn:
        exec_raw(
            spec_fn,
            "CREATE OR REPLACE FUNCTION reservation_guard_fn() RETURNS TRIGGER "
            "SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END; $$ "
            "LANGUAGE plpgsql",
        )
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_fn)

    with postgres_provider_schema() as spec_con:
        exec_raw(spec_con, "ALTER TABLE reservation DROP CONSTRAINT reservation_nonce_key")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_con)

    with postgres_provider_schema() as spec_when:
        exec_raw(spec_when, "DROP TRIGGER reservation_guard ON reservation")
        exec_raw(
            spec_when,
            "CREATE TRIGGER reservation_guard BEFORE UPDATE ON reservation "
            "FOR EACH ROW WHEN (false) EXECUTE FUNCTION reservation_guard_fn()",
        )
        exec_raw(spec_when, "ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_guard")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_when)

    with postgres_provider_schema() as spec_sp:
        exec_raw(spec_sp, "ALTER FUNCTION reservation_guard_fn() RESET search_path")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_sp)

    with postgres_provider_schema() as spec_sec:
        exec_raw(spec_sec, "ALTER FUNCTION reservation_guard_fn() SECURITY DEFINER")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_sec)

    with ExitStack() as stack:
        spec_host = stack.enter_context(postgres_provider_schema())
        spec_other = stack.enter_context(postgres_provider_schema(apply_migrations=False))
        raw_001 = read_pg_migration_sql("001_initial_reservation_ledger.sql")
        fn_start = raw_001.index("CREATE FUNCTION reservation_guard_fn()")
        fn_end = raw_001.index("$$ LANGUAGE plpgsql;", fn_start) + len("$$ LANGUAGE plpgsql;")
        exec_raw(spec_other, raw_001[fn_start:fn_end])
        exec_raw(spec_host, "DROP TRIGGER reservation_guard ON reservation")
        exec_raw(
            spec_host,
            f"CREATE TRIGGER reservation_guard BEFORE UPDATE ON reservation "
            f"FOR EACH ROW EXECUTE FUNCTION {spec_other.schema}.reservation_guard_fn()",
        )
        exec_raw(spec_host, "ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_guard")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_host)

    with postgres_provider_schema() as spec_lit:
        exec_raw(spec_lit, "ALTER TABLE reservation DROP CONSTRAINT reservation_state_check")
        exec_raw(
            spec_lit,
            f"ALTER TABLE reservation ADD CONSTRAINT reservation_state_check "
            f"CHECK (state IN ('reserved', 'cons{spec_lit.schema}.umed', 'in_doubt'))",
        )
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_lit)

    with postgres_provider_schema() as spec_nn:
        exec_raw(spec_nn, "ALTER TABLE reservation ALTER COLUMN authority_digest DROP NOT NULL")
        exec_raw(spec_nn, "ALTER TABLE reservation ADD CONSTRAINT nn_tamper NOT NULL authority_digest NOT VALID")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_nn)

    with postgres_provider_schema() as spec_unlogged:
        exec_raw(spec_unlogged, "ALTER TABLE consumption SET UNLOGGED")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_unlogged)

    # A-03 & A-04: partial unique index tamper, quarantine triggers, UNLOGGED, pre-existing table
    with postgres_provider_schema() as spec_idx:
        for bad_ddl in (
            "CREATE UNIQUE INDEX one_active_restoration_quarantine ON restoration_quarantine (state)",
            "CREATE UNIQUE INDEX one_active_restoration_quarantine ON restoration_quarantine ((1)) INCLUDE (state) WHERE state = 'active'",
            "CREATE INDEX one_active_restoration_quarantine ON restoration_quarantine (state) WHERE state = 'active'",
        ):
            exec_raw(spec_idx, "DROP INDEX one_active_restoration_quarantine")
            exec_raw(spec_idx, bad_ddl)
            with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
                open_ledger(spec_idx)

    with postgres_provider_schema() as spec_upd_trg:
        exec_raw(spec_upd_trg, "DROP TRIGGER reservation_update_quarantine_guard ON reservation")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_upd_trg)

    with postgres_provider_schema() as spec_con_trg:
        exec_raw(spec_con_trg, "ALTER TABLE consumption DISABLE TRIGGER consumption_quarantine_guard")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_con_trg)

    with postgres_provider_schema() as spec_q_unlogged:
        exec_raw(spec_q_unlogged, "ALTER TABLE quarantined_nonce SET UNLOGGED")
        exec_raw(spec_q_unlogged, "ALTER TABLE restoration_quarantine SET UNLOGGED")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            open_ledger(spec_q_unlogged)

    with postgres_provider_schema(apply_migrations=True, target_version=20261212) as spec_pre_q:
        exec_raw(spec_pre_q, "CREATE TABLE restoration_quarantine (quarantine_id TEXT PRIMARY KEY)")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            apply_pg_migrations(lambda: _pg_connect(spec_pre_q), target_version=20261214)


def test_pg18_least_privilege_select_only_quarantine_allows_reserve() -> None:
    with postgres_provider_schema() as spec:
        import psycopg  # noqa: PLC0415

        lp_role = f"smart_ads_lp_{uuid.uuid4().hex[:10]}"
        exec_raw(spec, f"CREATE ROLE {lp_role} LOGIN PASSWORD 'lp_test_pw'")
        try:
            exec_raw(spec, f"GRANT USAGE ON SCHEMA {spec.schema} TO {lp_role}")
            exec_raw(spec, f"GRANT SELECT, INSERT, UPDATE ON {spec.schema}.reservation TO {lp_role}")
            exec_raw(spec, f"GRANT SELECT, INSERT ON {spec.schema}.consumption TO {lp_role}")
            exec_raw(
                spec,
                f"GRANT SELECT ON {spec.schema}.restoration_quarantine, "
                f"{spec.schema}.quarantined_nonce, {spec.schema}.reservation_schema_migrations TO {lp_role}",
            )
            lp_dsn = psycopg.conninfo.make_conninfo(spec.target, user=lp_role, password="lp_test_pw")
            lp_spec = ProviderBackendSpec("postgresql", lp_dsn, spec.schema)
            w_lp = build_world(lp_spec, nonce="nonce-lp-1")
            loc_lp = w_lp.reserve()
            execute_live_call(
                executor=w_lp.executor, bundle=w_lp.bundle, call_side=w_lp.call_side,
                reservation_locator=loc_lp, inventory_port=w_lp.inventory(),
            )
            row_lp = w_lp.ledger.get(loc_lp)
            assert row_lp is not None and row_lp.state == "consumed"
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                exec_raw(
                    lp_spec,
                    "INSERT INTO restoration_quarantine (quarantine_id, state, restored_point_us,"
                    " lost_window_end_us, reason_code) VALUES ('q-x', 'active', 1, 2, 'restore_quarantine')",
                )
        finally:
            exec_raw(spec, f"REVOKE ALL ON ALL TABLES IN SCHEMA {spec.schema} FROM {lp_role}")
            exec_raw(spec, f"REVOKE ALL ON SCHEMA {spec.schema} FROM {lp_role}")
            exec_raw(spec, f"DROP ROLE IF EXISTS {lp_role}")


def test_pg18_autocommit_and_dsn_redaction() -> None:
    with postgres_provider_schema() as spec:
        import psycopg  # noqa: PLC0415

        opened: list[Any] = []

        def non_autocommit_connect() -> Any:
            conn = psycopg.connect(spec.target, autocommit=False, options=f"-c search_path={spec.schema}")
            opened.append(conn)
            return conn

        with pytest.raises(ClosedValidationError, match="autocommit"):
            ReservationLedger.from_connection_factory(non_autocommit_connect, POSTGRESQL_DIALECT)
        assert len(opened) == 1 and opened[0].closed

        bad_dsn = psycopg.conninfo.make_conninfo(spec.target, dbname="smart_ads_missing_supersecret_db")
        with pytest.raises(LedgerIntegrityError) as live_exc:
            ReservationLedger.from_connection_factory(
                lambda: psycopg.connect(bad_dsn, autocommit=True),
                POSTGRESQL_DIALECT,
            )
        assert str(live_exc.value) == "reservation_ledger: storage_unavailable"
        assert "supersecret" not in str(live_exc.value)
        assert live_exc.value.__cause__ is None and live_exc.value.__suppress_context__ is True

        def fail_with_secret() -> Any:
            raise RuntimeError("connect failed: postgresql://u:supersecret@db/prod")

        with pytest.raises(LedgerIntegrityError) as synth_exc:
            ReservationLedger.from_connection_factory(fail_with_secret, POSTGRESQL_DIALECT)
        assert str(synth_exc.value) == "reservation_ledger: storage_unavailable"
        assert "supersecret" not in str(synth_exc.value)
        assert synth_exc.value.__cause__ is None and synth_exc.value.__suppress_context__ is True


def test_pg18_search_path_shadowing_concurrent_migrations_and_error_redaction() -> None:
    with ExitStack() as stack:
        spec_shadow = stack.enter_context(postgres_provider_schema(apply_migrations=False))
        spec_real = stack.enter_context(postgres_provider_schema(apply_migrations=True))
        import psycopg  # noqa: PLC0415

        exec_raw(spec_shadow, "CREATE TABLE consumption (id INT)")
        shadow_spec = ProviderBackendSpec("postgresql", spec_real.target, f"{spec_shadow.schema},{spec_real.schema}")
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            verify_pg_schema(lambda: psycopg.connect(shadow_spec.target, autocommit=True, options=f"-c search_path={shadow_spec.schema}"))
        with pytest.raises(LedgerIntegrityError, match="missing or tampered"):
            apply_pg_migrations(lambda: psycopg.connect(shadow_spec.target, autocommit=True, options=f"-c search_path={shadow_spec.schema}"))

    with postgres_provider_schema(apply_migrations=False) as spec_race:
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: apply_pg_migrations(lambda: _pg_connect(spec_race)), range(4)))
        assert sorted(results) == [(), (), (), (20260101, 20261212, 20261214)]

    with postgres_provider_schema(apply_migrations=True, target_version=20260101) as spec_up_race:
        with ThreadPoolExecutor(max_workers=4) as pool:
            up_results = list(pool.map(lambda _: apply_pg_migrations(lambda: _pg_connect(spec_up_race)), range(4)))
        assert sorted(up_results) == [(), (), (), (20261212, 20261214)]

    with postgres_provider_schema() as spec_err:
        w = build_world(spec_err)
        loc = w.reserve()
        row = w.ledger.get(loc)
        assert row is not None
        bad_auth = replace(row.authorization, single_use_nonce="nonce-overflow")
        bad_auth_loc = bad_auth.locator()
        bad_rec = replace(
            row.record,
            authorization_locator=bad_auth_loc,
            authorization_receipt_digest=bad_auth_loc.content_digest,
            single_use_nonce="nonce-overflow",
        )
        with pytest.raises(ClosedValidationError, match="rejected by schema constraints"):
            w.ledger.reserve(
                record=bad_rec,
                authorization=bad_auth,
                facts=replace(row.facts, authority_epoch=2**63),
            )
        with pytest.raises(LedgerTransitionError, match="empty phases"):
            w.ledger.mark_in_doubt(ReservationKey(row.key.authorization_digest, row.key.nonce), reason="ambiguous_external_effect", failure_code="x", phases=())


def test_pg18_full_lifecycle_credential_zeroization_and_active_lease_blocks_recovery(tmp_path: Path) -> None:
    with postgres_provider_schema() as spec:
        # 1) 4-record success + credential zeroization + transport close
        ok_log = tmp_path / "pg_ok.log"
        ok_world = build_world(spec, nonce="nonce-ok", clocks=(make_clock(T_EXEC), make_clock(T_FIN)), log_path=str(ok_log))
        loc_ok = ok_world.reserve()
        outcome, fin = execute_live_call(
            executor=ok_world.executor, bundle=ok_world.bundle, call_side=ok_world.call_side,
            reservation_locator=loc_ok, inventory_port=ok_world.inventory(),
        )
        ok_row = ok_world.ledger.get(loc_ok)
        assert ok_row is not None and ok_row.state == "consumed"
        stored_ok = ok_world.ledger.get_consumption(ok_row.key)
        assert stored_ok is not None
        assert outcome.result_locator is not None
        assert stored_ok.execution_digest == fin.execution_locator.content_digest
        assert stored_ok.consumption_digest == fin.consumption_locator.content_digest
        assert ok_world.credentials.lookups == 1
        assert ok_world.credentials.issued[0].zeroized is True
        assert (ok_world.transport.builds, ok_world.transport.fetches, ok_world.transport.closes) == (1, 1, 1)
        assert ok_world.transport.saw_secret is True

        # 2) First-check failure: stale auth clock on reserve -> ReservationRefusedError, 0 counters
        bad1_log = tmp_path / "pg_bad1.log"
        bad1 = build_world(spec, nonce="nonce-bad1", auth_valid_until="2026-11-11T15:00:05Z", log_path=str(bad1_log))
        with pytest.raises(ReservationRefusedError):
            bad1.reserve()
        assert (
            count_lines(str(bad1_log), "credential"),
            count_lines(str(bad1_log), "build"),
            count_lines(str(bad1_log), "dispatch"),
        ) == (0, 0, 0)

        # 3) Second-check failure: clock regresses after claim -> terminal in_doubt, 0 transport/RPC, credential zeroized
        bad2_log = tmp_path / "pg_bad2.log"
        bad2 = build_world(
            spec,
            nonce="nonce-bad2",
            clocks=(make_clock(T_RES), make_clock(T_RES - 10_000_000)),
            log_path=str(bad2_log),
        )
        loc_bad2 = bad2.reserve()
        with pytest.raises(PreDispatchFreshnessError):
            bad2.executor.fetch_observations(bad2.call_for(loc_bad2))
        row_bad2 = bad2.ledger.get(loc_bad2)
        assert row_bad2 is not None and row_bad2.state == "in_doubt"
        assert (bad2.transport.builds, bad2.transport.fetches, bad2.transport.closes) == (0, 0, 0)
        assert bad2.credentials.lookups == 1 and bad2.credentials.issued[0].zeroized is True

        # 4) Duplicate reserve for active nonce raises ReservationRefusedError without disturbing active row
        active_world = build_world(spec, nonce="nonce-active")
        loc_active = active_world.reserve()
        dup_world = build_world(spec, nonce="nonce-active")
        with pytest.raises(ReservationRefusedError):
            dup_world.reserve()
        active_row = active_world.ledger.get(loc_active)
        assert active_row is not None and (active_row.state, active_row.phase) == ("reserved", 0)

        # 5) Active shared lease blocks recover() from an observer connection
        observer = open_ledger(spec)
        with active_world.ledger.shared_lease():
            with pytest.raises(RecoveryBlockedError):
                observer.recover()
