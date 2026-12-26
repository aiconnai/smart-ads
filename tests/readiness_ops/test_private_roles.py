"""Private database roles: pure contract always, real privileges and restore on the disposable PostgreSQL 18."""
from contextlib import contextmanager
import re
from types import SimpleNamespace

import pytest

from tests.readiness_ops import test_live_certification_service as heads
from tests.readiness_ops._private_contract import AT, private_world, successor
from tests.readiness_ops.test_postgres_fence import (  # noqa: F401 - fixtures
    PAYLOAD, _never, _sql, cycle, db, packet, role_keys, setup,
)
from tests.runtime_ops import test_pg18_restore_and_exit_drills as pg
from tools.provider_runtime.backends import sqlstate_of
from tools.readiness_ops import postgres_fence as fence, private_contract as pc, private_roles as pr
from tools.readiness_ops import transition_custody as tc
from tools.readiness_ops.live_certification_db import (
    POSTGRESQL_HEAD_DIALECT, LiveCertHeadError, LiveCertHeadStore, LiveCertHeadTamperError,
)

SCHEMA = "provider_test_" + "0" * 32
HEAD_TABLES = ("live_certification_head", "live_certification_head_history")
RESERVE, CREDENTIAL, DISPATCH = (tc.transition_id(step, "candidate") for step in ("reserve", "credential", "dispatch"))


# Offline


def test_statements_are_exactly_the_contract():
    names, grants, usage = pr.role_names(SCHEMA), {}, []
    for statement in pr.grant_statements(SCHEMA):
        if statement.startswith("GRANT USAGE"):
            usage.append(statement)
            continue
        verb, columns, table, name = re.fullmatch(
            rf"GRANT (\w+)(?: \(([^)]+)\))? ON {SCHEMA}\.(\w+) TO (\w+)", statement).groups()
        role = next(role for role, value in names.items() if value == name)
        grants.setdefault(role, {}).setdefault(table, {})[verb] = columns.split(", ") if columns else "*"
    assert grants == pc.DATABASE_GRANTS
    assert usage == [f"GRANT USAGE ON SCHEMA {SCHEMA} TO {name}" for name in names.values()]
    for role in grants.values():
        assert all(set(role.get(table, {})) <= {"SELECT"} for table in HEAD_TABLES)


@pytest.mark.parametrize("schema", ["public", "smart_ads", "provider_test_1", SCHEMA + "\n", SCHEMA + "; x"])
def test_only_a_disposable_schema_has_role_names(schema):
    with pytest.raises(pr.PrivateRolesError, match="disposable"):
        pr.grant_statements(schema)


class _Catalog:
    """Answers the target checks only."""

    def __init__(self, *rows):
        self.rows, self.log = list(rows), []

    def cursor(self):
        return self

    def execute(self, sql, params=None):
        self.log.append(sql)

    def fetchone(self):
        return self.rows.pop(0)

    def fetchall(self):
        return self.rows.pop(0)

    def close(self):
        pass


@pytest.mark.parametrize("operation", [pr.install, pr.uninstall, pr.audit, pr.quarantine])
@pytest.mark.parametrize("rows", [[("public",)], [(None,)], [(SCHEMA,), (17, True)], [(SCHEMA,), (18, False)]],
                         ids=["schema", "no_schema", "version", "not_owner"])
def test_wrong_target_is_refused_before_any_change(operation, rows):
    catalog = _Catalog(*rows)
    with pytest.raises(fence.FenceError):
        operation(lambda: catalog)
    assert catalog.log[-1] == "ROLLBACK"
    assert not [sql for sql in catalog.log if sql.startswith(("CREATE", "GRANT", "REVOKE", "UPDATE", "DROP"))]


def test_snapshot_binds_reference_and_every_mark():
    row = ("ceremony", "head", 1, "revoked", "lease", "proof", 10, 9, 1, None)
    mark = ("ceremony", "reserve", 1, "head", "payload", "proof", "13")

    def digest(marks, reference="ref", heads=(), history=()):
        return pr._snapshot(_Catalog([row], marks, heads, history), "ceremony", reference)

    assert digest([mark]) != digest([mark], heads=[("head",)])
    assert digest([mark]) != digest([mark], history=[("history",)])
    assert digest([mark]) != digest([])
    assert digest([mark]) != digest([mark], "other")
    assert digest([mark]) != digest([(*mark[:-1], "14")])
    with pytest.raises(pr.PrivateRolesError, match="revoked"):
        pr._snapshot(_Catalog([("ceremony", "head", 1, "active")]), "ceremony", "ref")


def test_deviations_report_excess_and_missing_rights():
    expected = pc.DATABASE_GRANTS["executor"]
    exact = [("live_certification_head", "row_digest", "SELECT", True),
             ("live_certification_head", "row_digest", "UPDATE", False),
             ("ceremony_writer_fence", "floor_proof", "UPDATE", True),
             ("ceremony_writer_fence", "lease_state", "UPDATE", False), ("other", "*", "DELETE", False)]
    assert pr._deviations(expected, exact) == []
    inverted = [(table, column, verb, not held) for table, column, verb, held in exact]
    assert len(pr._deviations(expected, inverted)) == len(exact)
    assert len(pr._deviations({}, exact)) == 2  # Quarantine tolerates no right at all.


def _readmit(connect, world, reference, **clock):
    clock = dict(at=AT, uncertainty_ms=100) | clock
    pr.readmit(connect, world.contract, reference, world.retained, world.subject, **clock)


@pytest.mark.parametrize("change", [
    lambda w: w.retained, lambda w: None, lambda w: successor(w.retained, state="stopped"),
    lambda w: successor(w.retained, revoked=[w.contract["principals"]["executor"]]),
    lambda w: successor(w.retained, sequence=3),
], ids=["not_refreshed", "missing", "stopped", "revoked", "gap"])
def test_readmission_needs_a_refreshed_reference_before_connecting(change):
    world = private_world()
    with pytest.raises(pr.PrivateRolesError, match="custodian reference"):
        _readmit(_never, world, change(world))


# Disposable PostgreSQL


def _sessions(connect, names):
    """One connection factory per role. ``SET SESSION AUTHORIZATION`` makes ``SET ROLE`` obey memberships."""
    def session(name):
        def opened():
            conn = connect()
            conn.execute(f"SET SESSION AUTHORIZATION {name}")
            return conn

        return opened

    return SimpleNamespace(owner=connect, **{role: session(name) for role, name in names.items()})


def _existing(connect, names):
    return [name for name in names.values() if _sql(connect, "SELECT 1 FROM pg_roles WHERE rolname = %s", (name,))]


@pytest.fixture
def private(db):  # noqa: F811
    schema = _sql(db.connect, "SELECT pg_catalog.current_schema()")[0][0]
    names = pr.role_names(schema)
    head = LiveCertHeadStore(db.connect, POSTGRESQL_HEAD_DIALECT)
    head.install_schema()
    installation = pr.install(db.connect)
    try:
        yield SimpleNamespace(**vars(_sessions(db.connect, names)), names=names, schema=schema,
                              installation=installation, head=head,
                              lease=db.fence.enroll(db.initial, db.first), ceremony=db.ceremony, first=db.first)
    finally:
        for name in _existing(db.connect, names):
            _sql(db.connect, f"DROP OWNED BY {name}")
            _sql(db.connect, f"DROP ROLE {name}")


def _mark(private, transition, *, lease=None, connect=None):
    tc.TransitionCustody(connect or private.executor, lease or private.lease, private.first, PAYLOAD).record(transition)


def _replace(private, connect):
    return fence.PostgresFence(connect).replace(private.ceremony, expected_generation=1,
                                                expected_head_digest=private.first)


def _denied(connect, *statements):
    for sql in statements:
        with pytest.raises(Exception) as caught:
            _sql(connect, sql)
        assert sqlstate_of(caught.value) == "42501", sql


def _publication_denied(private, connect, lease):
    effect = "publish:denied"
    store = LiveCertHeadStore(fence.fenced_connection_factory(
        connect, lease, expected_head_digest=private.first, effect_id=effect, payload_digest=PAYLOAD,
    ), POSTGRESQL_HEAD_DIALECT)
    with pytest.raises(LiveCertHeadError, match="InsufficientPrivilege"):
        store.compare_and_set(heads._IDENT, expected_previous=None, build=lambda *_: heads._advance())


def test_executor_cannot_publish_or_bypass_a_guard(private):
    for table in HEAD_TABLES:
        _denied(private.executor, f"INSERT INTO {table} SELECT * FROM {table}",
                f"UPDATE {table} SET row_digest = row_digest", f"SELECT 1 FROM {table} FOR UPDATE",
                f"DELETE FROM {table}", f"TRUNCATE {table}", f"ALTER TABLE {table} DISABLE TRIGGER ALL")
    _denied(private.executor, "UPDATE ceremony_writer_fence SET lease_state = 'active'",
            "UPDATE ceremony_writer_effect SET generation = 1", "DELETE FROM ceremony_writer_effect",
            "SET session_replication_role = replica", f"SET ROLE {private.names['supervisor']}",
            f"CREATE TABLE {private.schema}.planted (x int)")
    # A valid lease is custody, not permission to publish.
    _publication_denied(private, private.executor, private.lease)
    assert fence.PostgresFence(private.owner).reconcile_effect(private.ceremony, "publish:denied") is None
    reader = LiveCertHeadStore(private.executor, POSTGRESQL_HEAD_DIALECT)
    assert reader.read_head(heads._IDENT) is None and private.head.list_history(heads._IDENT) == ()


def test_supervisor_cannot_write_effects_or_read_the_publication(private):
    _denied(private.supervisor, "SELECT 1 FROM live_certification_head",
            "INSERT INTO ceremony_writer_effect SELECT * FROM ceremony_writer_effect",
            "UPDATE ceremony_writer_fence SET floor_lower_us = 0", "DELETE FROM ceremony_writer_fence",
            f"SET ROLE {private.names['executor']}")
    with pytest.raises(fence.FenceError, match="InsufficientPrivilege"):
        _mark(private, RESERVE, connect=private.supervisor)


def test_custody_marks_stop_with_revocation_and_replacement(private):
    _mark(private, RESERVE)
    with pytest.raises(fence.FenceError, match="InsufficientPrivilege"):
        _replace(private, private.executor)
    fence.PostgresFence(private.supervisor).revoke(private.ceremony, expected_generation=1)
    with pytest.raises(fence.FenceLostError):
        _mark(private, CREDENTIAL)
    assert tc.inspect_transitions(private.supervisor, private.ceremony)[RESERVE] == "in_doubt"
    current = _replace(private, private.supervisor)
    with pytest.raises(fence.FenceLostError):
        _mark(private, CREDENTIAL)
    with pytest.raises(fence.FenceDuplicateEffectError):
        _mark(private, RESERVE, lease=current)
    _mark(private, CREDENTIAL, lease=current)


@pytest.mark.parametrize("change", [
    "GRANT USAGE ON SCHEMA {schema} TO {executor} WITH GRANT OPTION",
    "GRANT INSERT ON ceremony_writer_effect TO {executor} WITH GRANT OPTION",
    "GRANT UPDATE (floor_proof) ON ceremony_writer_fence TO {executor} WITH GRANT OPTION",
    "GRANT UPDATE (row_digest) ON live_certification_head TO {executor}",
    "GRANT INSERT ON live_certification_head_history TO PUBLIC",
    "GRANT DELETE ON fence_sink TO {supervisor}",
    "GRANT CREATE ON SCHEMA {schema} TO {executor}",
    "GRANT {supervisor} TO {executor}",
    "ALTER ROLE {executor} LOGIN",
    "ALTER ROLE {executor} SUPERUSER",
    "ALTER TABLE live_certification_head_history OWNER TO {executor}",
    "ALTER FUNCTION live_cert_head_cas_guard_fn() SECURITY DEFINER",
    "REVOKE INSERT ON ceremony_writer_effect FROM {executor}",
], ids=["schema_delegate", "table_delegate", "column_delegate", "runbook_lock", "public", "other_table", "create", "member", "login", "superuser", "owner", "definer",
        "missing"])
def test_audit_refuses_unrestricted_roles(private, change):
    pr.audit(private.owner)
    _sql(private.owner, change.format(schema=private.schema, **private.names))
    with pytest.raises(pr.PrivateRolesError):
        pr.audit(private.owner)


def test_audit_refuses_a_disabled_guard(private):
    _sql(private.owner, "ALTER TABLE live_certification_head DISABLE TRIGGER live_cert_head_cas_guard")
    with pytest.raises(LiveCertHeadTamperError):
        pr.audit(private.owner)


def test_containment_survives_failed_audit(private):
    _sql(private.owner, "GRANT INSERT ON live_certification_head_history TO PUBLIC")
    with pytest.raises(pr.PrivateRolesError, match="deviates"):
        pr.quarantine(private.owner)
    assert fence.PostgresFence(private.owner).status(private.ceremony).lease_state == "revoked"
    _denied(private.supervisor, f"SELECT 1 FROM {private.schema}.ceremony_writer_fence")
    _sql(private.owner, "REVOKE INSERT ON live_certification_head_history FROM PUBLIC")
    pr.audit(private.owner, quarantined=True)


def test_quarantine_refuses_concurrent_supervisor_until_quiescent(private):
    supervisor = private.supervisor()
    try:
        supervisor.execute("BEGIN")
        supervisor.execute(f"SELECT 1 FROM {private.schema}.ceremony_writer_fence FOR UPDATE")
        with pytest.raises(fence.FenceUnavailableError):
            pr.quarantine(private.owner)
        supervisor.execute("ROLLBACK")
        pr.quarantine(private.owner)
        with pytest.raises(Exception) as caught:
            supervisor.execute(f"SELECT 1 FROM {private.schema}.ceremony_writer_fence FOR UPDATE")
        assert sqlstate_of(caught.value) == "42501"
        pr.audit(private.owner, quarantined=True)
    finally:
        supervisor.close()


def test_quarantine_audit_rejects_active_writer_even_without_grants(private):
    names = ", ".join(private.names.values())
    _sql(private.owner, f"REVOKE ALL ON ALL TABLES IN SCHEMA {private.schema} FROM {names}")
    _sql(private.owner, f"REVOKE ALL ON SCHEMA {private.schema} FROM {names}")
    with pytest.raises(pr.PrivateRolesError, match="active lease"):
        pr.audit(private.owner, quarantined=True)


def test_collision_never_authorizes_removing_existing_roles(private):
    with pytest.raises(fence.FenceError, match="DuplicateObject"):
        pr.install(private.owner)
    for receipt in (None, "sha256:" + "0" * 64):
        with pytest.raises(pr.PrivateRolesError, match="installation receipt"):
            pr.uninstall(private.owner, installation=receipt)
    pr.audit(private.owner)
    pr.uninstall(private.owner, installation=private.installation)
    pr.install(private.owner)
    with pytest.raises(pr.PrivateRolesError, match="installation receipt"):
        pr.uninstall(private.owner, installation=private.installation)
    pr.audit(private.owner)


def test_migration_is_atomic_and_its_rollback_keeps_the_data(db, request):  # noqa: F811
    names = pr.role_names(_sql(db.connect, "SELECT pg_catalog.current_schema()")[0][0])
    with pytest.raises(LiveCertHeadTamperError):  # The publication schema is not installed yet.
        pr.install(db.connect)
    assert _existing(db.connect, names) == []
    private = request.getfixturevalue("private")
    _mark(private, RESERVE)
    with pytest.raises(fence.FenceError, match="DuplicateObject"):
        pr.install(db.connect)
    pr.audit(db.connect)
    pr.uninstall(db.connect, installation=private.installation)
    assert _existing(db.connect, names) == []
    assert db.fence.install_schema() is False and private.head.install_schema() is False
    assert db.fence.reconcile_effect(db.ceremony, RESERVE).generation == 1
    pr.install(db.connect)
    pr.audit(db.connect)
    _mark(private, CREDENTIAL)


@contextmanager
def _restored(private):
    """Copy with its grants, in another database of the same server: the case the fence alone cannot detect."""
    psycopg, source = pg._require_pg_module(), pg._require_dsn(pg.DSN_ENV)
    with pg._disposable_database(source) as target:
        pg._run_pg_dump_and_restore(source_dsn=source, target_dsn=target, schema=private.schema,
                                    preserve_ownership=True)
        yield _sessions(lambda: pg._autocommit_connect(psycopg, target, private.schema), private.names)


def _custodian(private):
    pinned = dict(ceremony_digest=private.ceremony, checkpoint_digest=private.first)
    world = private_world(lambda contract: contract["subject"].update(pinned))
    world.subject.update(pinned)
    return world


def _readmission_refusals(private, copy, world):
    floor = fence.PostgresFence(copy.owner).status(private.ceremony).time_floor
    ahead = dict(instant_us=floor.instant_us + 1, lower_us=floor.lower_us)
    later = dict(at="2026-11-11T04:12:01Z")
    with pytest.raises(pr.PrivateRolesError, match="custodian reference"):
        _readmit(copy.owner, world, world.retained)
    with pytest.raises(pr.PrivateRolesError, match="older"):
        updated = successor(world.retained, time_floor=ahead)
        receipt = pr.snapshot_receipt(private.owner, world.subject, updated)
        _readmit(copy.owner, world, updated, receipt=receipt, **later)
    with pytest.raises(fence.FenceError):  # The supervisor cannot lift the quarantine.
        _readmit(copy.supervisor, world, successor(world.retained))
    pr.audit(copy.owner, quarantined=True)


@pytest.mark.parametrize("changed_side", ["source", "copy"])
def test_same_checkpoint_with_different_marks_blocks_readmission(private, changed_side):
    _mark(private, RESERVE)
    world = _custodian(private)
    with _restored(private) as copy:
        if changed_side == "source":
            _mark(private, CREDENTIAL)
        fence.PostgresFence(private.supervisor).revoke(private.ceremony, expected_generation=1)
        if changed_side == "copy":
            _mark(private, CREDENTIAL, connect=copy.executor)  # Restored lease revived the revoked writer.
        pr.quarantine(copy.owner)
        updated = successor(world.retained)
        receipt = pr.snapshot_receipt(private.owner, world.subject, updated)
        with pytest.raises(pr.PrivateRolesError, match="snapshot receipt"):
            _readmit(copy.owner, world, updated, receipt=receipt)
        pr.audit(copy.owner, quarantined=True)


def test_publication_after_backup_blocks_readmission(private):
    world = _custodian(private)
    with _restored(private) as copy:
        private.head.compare_and_set(heads._IDENT, expected_previous=None, build=lambda *_: heads._advance())
        fence.PostgresFence(private.supervisor).revoke(private.ceremony, expected_generation=1)
        pr.quarantine(copy.owner)
        updated = successor(world.retained)
        receipt = pr.snapshot_receipt(private.owner, world.subject, updated)
        with pytest.raises(pr.PrivateRolesError, match="snapshot receipt"):
            _readmit(copy.owner, world, updated, receipt=receipt)
        pr.audit(copy.owner, quarantined=True)


def test_restored_copy_stays_isolated_until_the_reference_is_refreshed(private):
    _mark(private, RESERVE)
    world = _custodian(private)
    with _restored(private) as copy:
        fence.PostgresFence(private.supervisor).revoke(private.ceremony, expected_generation=1)
        with pytest.raises(fence.FenceLostError):
            _mark(private, CREDENTIAL)
        with pytest.raises(fence.FenceError):
            pr.quarantine(copy.supervisor)
        with pytest.raises(pr.PrivateRolesError):
            _readmit(copy.owner, world, successor(world.retained))  # Not quarantined yet.
        pr.quarantine(copy.owner)
        for attempt in (lambda: _mark(private, DISPATCH, connect=copy.executor),
                        lambda: _replace(private, copy.supervisor)):
            with pytest.raises(fence.FenceError):
                attempt()
        _readmission_refusals(private, copy, world)
        updated = successor(world.retained)
        for receipt in (None, pr.snapshot_receipt(private.owner, world.subject, world.retained)):
            with pytest.raises(pr.PrivateRolesError, match="snapshot receipt"):
                _readmit(copy.owner, world, updated, receipt=receipt)
        receipt = pr.snapshot_receipt(private.owner, world.subject, updated)
        _readmit(copy.owner, world, updated, receipt=receipt)
        pr.audit(copy.owner)
        with pytest.raises(fence.FenceLostError):
            _mark(private, DISPATCH, connect=copy.executor)
        current = _replace(private, copy.supervisor)
        with pytest.raises(fence.FenceLostError):
            _mark(private, DISPATCH, connect=copy.executor)
        with pytest.raises(fence.FenceDuplicateEffectError):
            _mark(private, RESERVE, lease=current, connect=copy.executor)
        _mark(private, DISPATCH, lease=current, connect=copy.executor)
        _publication_denied(private, copy.executor, current)
    pr.audit(private.owner)  # The original database kept its own grants.
