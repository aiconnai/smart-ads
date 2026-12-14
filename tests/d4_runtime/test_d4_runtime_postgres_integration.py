"""Opt-in tests against a REAL, DISPOSABLE PostgreSQL 16+ (SMART_ADS_TEST_POSTGRES_DSN + psycopg 3).

Skipped when psycopg is missing or the DSN is unset. Never point the DSN at production: the
`pg` fixture drops and recreates the `smart_ads_d4` schema (only if this suite created it).
The shared conformance and publish cases also run against the database through the
`pg-real` backend in test_d4_runtime_conformance.py / test_d4_runtime_adapter.py.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import threading

import pytest

psycopg = pytest.importorskip("psycopg", reason="psycopg (v3) is required for real PostgreSQL tests")

from tests.d4_runtime._harness import NOW, Harness, build_harness, constant_clock  # noqa: E402
from tests.d4_runtime._workers import run_cas_race  # noqa: E402
from tools.d4_runtime import (  # noqa: E402
    NOT_INSTALLED,
    NotInstalledError,
    PostgresProtectedRuntime,
    ProtectedRuntimeError,
    RuntimeUnavailableError,
    admin,
    open_protected_runtime,
    registers,
)
from tools.d4_runtime.readback import classify_cas_outcome, observe_cas_readback  # noqa: E402
from tools.governance.decomposition_runtime import Floor  # noqa: E402
from tools.governance.jcs import canonicalize  # noqa: E402
from tools.governance.locator import make_locator  # noqa: E402

OTHER_DIGEST = "sha256:" + "2" * 64
NULL_ARGS_PUBLISH = "NULL::text, NULL::text, NULL::text, NULL::text, NULL::text, NULL::bigint, NULL::text"
NULL_ARGS_INSTALL = (
    "NULL::text, NULL::text, NULL::text, NULL::text, NULL::text, NULL::boolean, NULL::bytea, "
    "NULL::text, NULL::text, NULL::text, NULL::bigint, NULL::text, NULL::bigint, NULL::text, NULL::text"
)


@pytest.fixture
def h(pg, tmp_path: Path) -> Harness:
    return build_harness("pg-real", tmp_path, pg)


def _direct_cas(conn, h: Harness, old, new, head_locator=None, clock=None) -> bool:
    head_text = canonicalize(h.head_locator if head_locator is None else head_locator).decode()
    pins = h.pins
    with conn.cursor() as cur:
        cur.execute(registers.CAS_SQL, (
            pins.installation_authority, pins.cell_id, pins.checkpoint_register, pins.head_register,
            old[0], old[1], old[2], new[0], new[1], head_text, clock,
        ))
        value = cur.fetchone()[0]
    conn.commit()
    return value


# -- schema and roles ----------------------------------------------------------------------------
def test_roles_are_nologin_non_superuser_and_schema_is_not_reapplied_blindly(pg) -> None:
    for role in ("smart_ads_d4_owner", "smart_ads_d4_runtime", "smart_ads_d4_admin"):
        can_login, is_super = pg.row(
            f"SELECT rolcanlogin, rolsuper FROM pg_roles WHERE rolname = '{role}'"
        )
        assert (can_login, is_super) == (False, False), role
    conn = pg.connect()
    try:
        with pytest.raises(RuntimeUnavailableError, match="42P06"):
            admin.apply_schema(conn)
    finally:
        conn.close()


@pytest.mark.parametrize("floor_epoch,floor_digest", [(1, None), (1, "sha256:" + "4" * 64), (2, "sha256:" + "4" * 64), (0, "sha256:" + "4" * 64)])
def test_check_constraints_reject_inconsistent_installs(pg, h: Harness, floor_epoch, floor_digest) -> None:
    pins = replace(h.pins, cell_id="another-cell")
    conn = pg.connect("smart_ads_d4_admin")
    try:
        with pytest.raises(RuntimeUnavailableError, match="23514"):
            admin.install_installation(
                conn, pins=pins, config_bytes=h.config_bytes, head_locator=h.head_locator,
                key_head_epoch=1, checkpoint_locator=h.checkpoint_locator,
                floor_epoch=floor_epoch, floor_head_digest=floor_digest,
            )
    finally:
        conn.close()


def test_install_is_one_time(pg, h: Harness) -> None:
    conn = pg.connect("smart_ads_d4_admin")
    try:
        with pytest.raises(RuntimeUnavailableError, match="23505"):
            admin.install_installation(
                conn, pins=h.pins, config_bytes=h.config_bytes, head_locator=h.head_locator,
                key_head_epoch=1, checkpoint_locator=h.checkpoint_locator, floor_epoch=0, floor_head_digest=None,
            )
    finally:
        conn.close()


# -- least privilege -----------------------------------------------------------------------------
@pytest.mark.parametrize("statement", [
    "SELECT 1 FROM smart_ads_d4.installation",
    "UPDATE smart_ads_d4.installation SET floor_seq = floor_seq",
    "INSERT INTO smart_ads_d4.installation (cell_id) VALUES ('x')",
    "DELETE FROM smart_ads_d4.installation",
    "TRUNCATE smart_ads_d4.installation",
    "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER ALL",
    "CREATE TABLE smart_ads_d4.rogue (id int)",
    f"SELECT smart_ads_d4.publish_key_state({NULL_ARGS_PUBLISH})",
    f"SELECT smart_ads_d4.install_installation({NULL_ARGS_INSTALL})",
])
def test_runtime_role_has_no_table_ddl_or_admin_function_access(pg, h: Harness, statement: str) -> None:
    conn = h.connect_runtime()
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.cursor() as cur:
                cur.execute(statement)
    finally:
        conn.rollback()
        conn.close()
    assert pg.floor_row()[:3] == (0, None, 1)


def test_admin_role_cannot_use_the_runtime_cas(pg, h: Harness) -> None:
    conn = pg.connect("smart_ads_d4_admin")
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            _direct_cas(conn, h, (0, None, "v:1"), (1, h.head_digest))
    finally:
        conn.rollback()
        conn.close()


# -- the SQL compare-and-swap itself --------------------------------------------------------------
def test_sql_cas_returns_false_for_each_single_field_mismatch_and_writes_nothing(pg, h: Harness) -> None:
    conn = h.connect_runtime()
    try:
        new = (1, h.head_digest)
        other_head = make_locator("smart_ads/current_key_state_head/v1", b"other")
        mismatches = [
            dict(old=(1, None, "v:1")), dict(old=(0, OTHER_DIGEST, "v:1")), dict(old=(0, None, "v:2")),
            dict(old=(0, None, "v:1"), head_locator=other_head),
        ]
        for case in mismatches:
            case.setdefault("old", (0, None, "v:1"))
            assert _direct_cas(conn, h, new=new, **case) is False
            assert pg.floor_row() == (0, None, 1, 1)
        assert _direct_cas(conn, h, (0, None, "v:1"), new, clock="2026-09-07T10:00:05Z") is True
        assert pg.floor_row() == (1, h.head_digest, 2, 1)
        assert pg.scalar("SELECT last_clock_lower_utc FROM smart_ads_d4.installation") == "2026-09-07T10:00:05Z"
    finally:
        conn.close()


def test_sql_cas_raises_for_rollback_fork_and_head_mismatch_before_comparing(pg, h: Harness) -> None:
    conn = h.connect_runtime()
    try:
        assert _direct_cas(conn, h, (0, None, "v:1"), (1, h.head_digest)) is True
        current = (1, h.head_digest, "v:2")
        cases = [((0, None), "SAD01"), ((1, OTHER_DIGEST), "SAD02"), ((2, h.head_digest), "SAD04")]
        for new, sqlstate in cases:
            with pytest.raises(psycopg.Error) as info:
                _direct_cas(conn, h, current, new)
            conn.rollback()
            assert info.value.sqlstate == sqlstate, (new, info.value.sqlstate)
        assert pg.floor_row() == (1, h.head_digest, 2, 1)
    finally:
        conn.close()


@pytest.mark.parametrize("statement,sqlstate", [
    ("UPDATE smart_ads_d4.installation SET floor_epoch = 0, floor_head_digest = NULL", "SAD01"),
    ("UPDATE smart_ads_d4.installation SET floor_head_digest = 'sha256:' || repeat('3', 64)", "SAD02"),
    ("UPDATE smart_ads_d4.installation SET floor_seq = 1", "SAD08"),
    ("UPDATE smart_ads_d4.installation SET key_head_epoch = 0", "SAD06"),
    ("UPDATE smart_ads_d4.installation SET cell_id = 'renamed'", "SAD08"),
    ("UPDATE smart_ads_d4.installation SET config_bytes = convert_to('x', 'UTF8')", "SAD08"),
    ("UPDATE smart_ads_d4.installation SET last_clock_lower_utc = '2000-01-01T00:00:00Z'", "SAD08"),
    ("DELETE FROM smart_ads_d4.installation", "SAD08"),
    ("TRUNCATE smart_ads_d4.installation", "SAD08"),
])
def test_guard_triggers_block_regression_deletion_and_truncation_even_for_the_owner(
    pg, h: Harness, statement: str, sqlstate: str,
) -> None:
    runtime = h.runtime()
    assert h.cas(runtime, Floor(0, None, "v:1"), Floor(1, h.head_digest, "v:1")) is True
    owner = pg.connect("smart_ads_d4_owner")
    try:
        with pytest.raises(psycopg.Error) as info:
            with owner.cursor() as cur:
                cur.execute(statement)
        assert info.value.sqlstate == sqlstate
    finally:
        owner.rollback()
        owner.close()
    assert pg.floor_row() == (1, h.head_digest, 2, 1)


# -- concurrency and locking ---------------------------------------------------------------------
def test_many_connections_race_one_cas_and_exactly_one_wins(pg, h: Harness) -> None:
    workers = 16
    barrier = threading.Barrier(workers)
    outcomes: list[bool] = []
    failures: list[BaseException] = []

    def work() -> None:
        try:
            rt = h.runtime()
            barrier.wait(timeout=60)
            outcomes.append(h.cas(rt, Floor(0, None, "v:1"), Floor(1, h.head_digest, "v:1")))
        except BaseException as exc:  # noqa: BLE001 - surfaced by the assertion below
            failures.append(exc)
    threads = [threading.Thread(target=work) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not failures, failures
    assert sorted(outcomes) == [False] * (workers - 1) + [True]
    assert pg.floor_row() == (1, h.head_digest, 2, 1)


def test_clock_callback_really_holds_a_share_lock_against_cas(pg, h: Harness) -> None:
    competitor, outcome, seen = h.runtime(), {}, {}
    thread = threading.Thread(
        target=lambda: outcome.setdefault("ok", h.cas(competitor, Floor(0, None, "v:1"), Floor(1, h.head_digest, "v:1")))
    )

    def provider():
        thread.start()
        thread.join(timeout=0.8)
        seen["blocked"] = thread.is_alive()
        return NOW
    assert h.runtime(provider).authenticated_clock() == NOW
    thread.join(timeout=30)
    assert seen["blocked"] is True and outcome == {"ok": True}
    assert pg.floor_row() == (1, h.head_digest, 2, 1)


def test_lock_timeout_is_enforced_and_reported_as_unavailable_not_as_false(pg, h: Harness) -> None:
    impatient = open_protected_runtime(
        connection_factory=h.connect_runtime, pins=h.pins, clock_provider=constant_clock(), lock_timeout_ms=250,
    )
    assert isinstance(impatient, PostgresProtectedRuntime)
    seen: dict[str, BaseException] = {}

    def provider():
        try:
            h.cas(impatient, Floor(0, None, "v:1"), Floor(1, h.head_digest, "v:1"))
        except BaseException as exc:  # noqa: BLE001 - asserted below
            seen["error"] = exc
        return NOW
    h.runtime(provider).authenticated_clock()
    assert isinstance(seen.get("error"), RuntimeUnavailableError) and "55P03" in str(seen["error"])
    assert pg.floor_row() == (0, None, 1, 1)


# -- injection, pins and redaction against the real database ---------------------------------------
def test_pin_mismatch_and_missing_installation_are_not_installed(pg, h: Harness) -> None:
    for change in ({"configuration_digest": "sha256:" + "5" * 64}, {"cell_id": "not-installed-cell"}):
        assert open_protected_runtime(
            connection_factory=h.connect_runtime, pins=replace(h.pins, **change), clock_provider=constant_clock()
        ) is NOT_INSTALLED
    assert isinstance(h.runtime(), PostgresProtectedRuntime)


def test_connection_errors_never_echo_the_dsn(pg, h: Harness) -> None:
    from psycopg.conninfo import make_conninfo

    bad_dsn = make_conninfo(pg.dsn, dbname="smart_ads_missing_database_zz", connect_timeout="3")
    with pytest.raises(RuntimeUnavailableError) as info:
        PostgresProtectedRuntime(lambda: psycopg.connect(bad_dsn), h.pins, clock_provider=constant_clock())
    message = str(info.value)
    leaked = any(value in message for value in (pg.dsn, bad_dsn, "smart_ads_missing_database_zz"))
    assert not leaked
    assert info.value.__cause__ is None


# -- multiprocessing A-13 and corrupted-row tamper readback A-16/F-03 ----------------------------
def _exec_pg(pg, *statements: str) -> None:
    conn = pg.connect()
    try:
        with conn.cursor() as cur:
            for statement in statements:
                cur.execute(statement)
        conn.commit()
    finally:
        conn.close()


def test_many_processes_race_one_cas_and_exactly_one_wins(pg, h: Harness) -> None:
    workers = 8
    exit_codes, results = run_cas_race(
        dsn=pg.dsn, role="smart_ads_d4_runtime", pins=h.pins,
        expected=Floor(0, None, "v:1"), proposed=Floor(1, h.head_digest, "v:1"),
        head_locator=h.head_locator, clock=NOW, workers=workers,
    )
    assert exit_codes == [0] * workers
    assert len(results) == workers and all(item[0] == "ok" for item in results)
    assert len({item[1] for item in results}) == workers
    assert sorted(item[2] for item in results) == [False] * (workers - 1) + [True]
    assert pg.floor_row() == (1, h.head_digest, 2, 1)
    assert h.floor() == Floor(1, h.head_digest, "v:2")

    exit_codes_2, results_2 = run_cas_race(
        dsn=pg.dsn, role="smart_ads_d4_runtime", pins=h.pins,
        expected=Floor(1, h.head_digest, "v:2"), proposed=Floor(1, h.head_digest, "v:2"),
        head_locator=h.head_locator, clock=NOW, workers=workers,
    )
    assert exit_codes_2 == [0] * workers
    assert len(results_2) == workers and all(item[0] == "ok" for item in results_2)
    assert len({item[1] for item in results_2}) == workers
    assert sorted(item[2] for item in results_2) == [False] * (workers - 1) + [True]
    assert pg.floor_row() == (1, h.head_digest, 3, 1)


@pytest.mark.parametrize(
    ("statements", "message", "exc_cls", "opens_as_not_installed"),
    [
        (
            ("UPDATE smart_ads_d4.installation SET checkpoint_locator = '{}'",),
            "stored locator invalid",
            ProtectedRuntimeError,
            False,
        ),
        (
            ("UPDATE smart_ads_d4.installation SET checkpoint_locator = checkpoint_locator || ' '",),
            "stored locator is not canonical",
            ProtectedRuntimeError,
            False,
        ),
        (
            (
                "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER installation_guard_row",
                "UPDATE smart_ads_d4.installation "
                "SET config_bytes = convert_to('{}', 'UTF8'), "
                "config_digest = 'sha256:' || encode(sha256(convert_to('{}', 'UTF8')), 'hex')",
            ),
            "protected configuration digest mismatch",
            NotInstalledError,
            True,
        ),
        (
            (
                "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER installation_guard_row",
                "ALTER TABLE smart_ads_d4.installation DROP CONSTRAINT installation_config_digest",
                "UPDATE smart_ads_d4.installation SET config_bytes = config_bytes || E'\\\\x20'::bytea",
            ),
            "protected configuration digest mismatch",
            NotInstalledError,
            True,
        ),
        (
            (
                "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER installation_guard_row",
                "UPDATE smart_ads_d4.installation SET checkpoint_register = 'checkpoint:tampered'",
            ),
            "installation pins mismatch",
            NotInstalledError,
            True,
        ),
        (
            (
                "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER installation_guard_row",
                "ALTER TABLE smart_ads_d4.installation DROP CONSTRAINT installation_floor_shape",
                "ALTER TABLE smart_ads_d4.installation DROP CONSTRAINT installation_floor_not_above_head",
                "UPDATE smart_ads_d4.installation SET floor_epoch = 2",
            ),
            "stored floor invalid",
            ProtectedRuntimeError,
            False,
        ),
        (
            (
                "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER installation_guard_row",
                "DELETE FROM smart_ads_d4.installation",
            ),
            "installation not found",
            NotInstalledError,
            True,
        ),
    ],
)
def test_corrupted_row_fails_closed_on_readback_in_real_pg(
    pg, h: Harness, statements: tuple[str, ...], message: str, exc_cls: type[Exception],
    opens_as_not_installed: bool,
) -> None:
    rt = h.runtime()
    proposed = Floor(1, h.head_digest, "v:1")
    _exec_pg(pg, *statements)

    with pytest.raises(exc_cls, match=message):
        rt.read_checkpoint(h.pins.checkpoint_register)
    with pytest.raises(exc_cls, match=message):
        observe_cas_readback(rt, h.pins.checkpoint_register, Floor(0, None, "v:1"), proposed)
    with pytest.raises(exc_cls, match=message):
        classify_cas_outcome(rt, h.pins.checkpoint_register, Floor(0, None, "v:1"), proposed)
    if opens_as_not_installed:
        assert open_protected_runtime(
            connection_factory=h.connect_runtime, pins=h.pins, clock_provider=constant_clock()
        ) is NOT_INSTALLED


def test_non_canonical_key_head_locator_fails_closed_in_real_pg(pg, h: Harness) -> None:
    rt = h.runtime()
    _exec_pg(
        pg,
        "ALTER TABLE smart_ads_d4.installation DISABLE TRIGGER installation_guard_row",
        "UPDATE smart_ads_d4.installation SET key_head_locator = key_head_locator || ' '",
    )
    with pytest.raises(ProtectedRuntimeError, match="stored locator is not canonical"):
        rt.read_head(h.pins.head_register)
    with pytest.raises(ProtectedRuntimeError, match="stored locator is not canonical"):
        rt.observe_head_and_clock(h.pins.head_register)
    with pytest.raises(ProtectedRuntimeError, match="stored locator is not canonical"):
        rt.observe_coherent_state_and_clock()
