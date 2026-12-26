"""NON-PRODUCTION. Rehearsal of the private database roles on a disposable PostgreSQL 18 test schema.

It applies ``private_contract.DATABASE_GRANTS``, verifies the effective privileges, isolates a restored copy and
removes the roles again. Every operation refuses a schema whose name is not the one of the disposable test fixture.
No role here can publish, and nothing here authorizes an effect. See ``PRIVATE_ROLES.md``.
"""
from __future__ import annotations

import re
from typing import Any, Final

from tools.readiness_ops import postgres_fence as fence, private_contract as pc
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore

_DISPOSABLE: Final[re.Pattern[str]] = re.compile(r"provider_test_([0-9a-f]{32})")
_ATTRIBUTES: Final[str] = "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
_TARGET: Final[str] = (
    "SELECT pg_catalog.current_setting('server_version_num')::int / 10000, "
    "pg_catalog.pg_get_userbyid(nspowner) = current_user FROM pg_catalog.pg_namespace WHERE nspname = %s")
_DEFINERS: Final[str] = (
    "SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
    "WHERE n.nspname = %s AND p.prosecdef")
# First column: any attribute, membership, ownership or CREATE right that would let the role leave its grants.
_ROLE: Final[str] = """
SELECT r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE r.oid IN (m.member, m.roleid))
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend d WHERE d.refclassid = 'pg_catalog.pg_authid'::regclass
               AND d.refobjid = r.oid AND d.deptype = 'o')
    OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
    OR pg_catalog.has_database_privilege(r.oid, pg_catalog.current_database()::text, 'CREATE'),
    pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_namespace n WHERE r.rolname = %s AND n.nspname = %s
"""
# Effective rights, so grants to PUBLIC and inherited ones count too.
_PRIVILEGES: Final[str] = """
SELECT c.relname::text, a.attname::text, p.verb, pg_catalog.has_column_privilege(r.oid, c.oid, a.attnum, p.verb)
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p(verb)
WHERE r.rolname = %s AND n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
UNION ALL
SELECT c.relname::text, '*', p.verb, pg_catalog.has_table_privilege(r.oid, c.oid, p.verb)
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER', 'MAINTAIN']) AS p(verb)
WHERE r.rolname = %s AND n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
"""


class PrivateRolesError(fence.FenceError):
    """The rehearsal refused the operation. Its transaction did not commit."""


def role_names(schema: str) -> dict[str, str]:
    """Role names of one disposable schema. PostgreSQL roles belong to the whole server, so they carry its suffix."""
    match = _DISPOSABLE.fullmatch(schema)
    if match is None:
        raise PrivateRolesError("private_roles: disposable test schema required")
    return {role: f"private_{role}_{match[1]}" for role in pc.DATABASE_GRANTS}


def grant_statements(schema: str) -> list[str]:
    """The contract as SQL, and nothing else."""
    statements = []
    for role, name in role_names(schema).items():
        statements.append(f"GRANT USAGE ON SCHEMA {schema} TO {name}")
        for table, verbs in pc.DATABASE_GRANTS[role].items():
            for verb, columns in verbs.items():
                scope = "" if columns == "*" else f" ({', '.join(columns)})"
                statements.append(f"GRANT {verb}{scope} ON {schema}.{table} TO {name}")
    return statements


def _target(cur: Any) -> str:
    """Only the owner of a disposable schema on the contract's PostgreSQL version may go on."""
    schema = fence._current_schema(cur)
    role_names(schema)
    cur.execute(_TARGET, (schema,))
    if cur.fetchone() != (pc.POLICY["environment"]["postgres_major"], True):
        raise PrivateRolesError("private_roles: schema owner on the contract PostgreSQL version required")
    return schema


def _verify(connect: fence.ConnectionFactory, cur: Any, schema: str) -> None:
    """Both installed schemas must keep every guard enabled."""
    fence._verify_schema(cur, schema)
    LiveCertHeadStore(connect, POSTGRESQL_HEAD_DIALECT)._verify_pg_schema(cur)


def _deviations(expected: dict[str, dict[str, Any]], rows: list[tuple[str, str, str, bool]]) -> list[str]:
    """Rights held without being expected, or expected without being held."""
    found = []
    for table, column, verb, held in rows:
        columns = expected.get(table, {}).get(verb, ())
        if held is not (columns == "*" or column in columns):
            found.append(f"{verb} {table}.{column}")
    return found


def _audit(cur: Any, schema: str, *, granted: bool) -> None:
    cur.execute(_DEFINERS, (schema,))
    if cur.fetchone() != (0,):
        raise PrivateRolesError("private_roles: SECURITY DEFINER function found")
    for role, name in role_names(schema).items():
        cur.execute(_ROLE, (name, schema))
        if cur.fetchone() != (False, granted):
            raise PrivateRolesError(f"private_roles: {role} is missing or not restricted")
        cur.execute(_PRIVILEGES, (name, schema, name, schema))
        found = _deviations(pc.DATABASE_GRANTS[role] if granted else {}, cur.fetchall())
        if found:
            raise PrivateRolesError(f"private_roles: {role} deviates on {found[0]}")


def _grant(cur: Any, schema: str) -> None:
    for statement in grant_statements(schema):
        cur.execute(statement)
    _audit(cur, schema, granted=True)


def _revoke(cur: Any, schema: str) -> None:
    names = ", ".join(role_names(schema).values())
    cur.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {names}")
    cur.execute(f"REVOKE ALL ON SCHEMA {schema} FROM {names}")


def install(connect: fence.ConnectionFactory) -> None:
    """Create both roles with the contract grants, or change nothing. Existing roles are refused, never adopted."""
    def work(cur: Any) -> None:
        schema = _target(cur)
        _verify(connect, cur, schema)
        for name in role_names(schema).values():
            cur.execute(f"CREATE ROLE {name} {_ATTRIBUTES}")
        _grant(cur, schema)

    fence._run_tx(connect, work)


def uninstall(connect: fence.ConnectionFactory) -> None:
    """Remove grants and roles, keeping every table and row. A role that still owns anything is refused."""
    def work(cur: Any) -> None:
        schema = _target(cur)
        _revoke(cur, schema)
        for name in role_names(schema).values():
            cur.execute(f"DROP ROLE {name}")

    fence._run_tx(connect, work)


def audit(connect: fence.ConnectionFactory, *, quarantined: bool = False) -> None:
    """Refuse any effective right beyond the contract, or any right at all while quarantined."""
    def work(cur: Any) -> None:
        schema = _target(cur)
        _verify(connect, cur, schema)
        _audit(cur, schema, granted=not quarantined)

    fence._run_tx(connect, work)


def quarantine(connect: fence.ConnectionFactory) -> None:
    """Isolate a restored copy: no role keeps any right and no restored lease stays active.

    A copy restored to the server that made it would otherwise bring back both grants and revoked leases.
    """
    def work(cur: Any) -> None:
        schema = _target(cur)
        _revoke(cur, schema)
        cur.execute("UPDATE ceremony_writer_fence SET lease_state = 'revoked' WHERE lease_state = 'active'")
        _audit(cur, schema, granted=False)

    fence._run_tx(connect, work)


def readmit(connect: fence.ConnectionFactory, contract: Any, reference: Any, retained: Any, subject: Any, *,
            at: str, uncertainty_ms: int) -> None:
    """Give a quarantined copy its grants back, after the custodian issued a new reference.

    ``reference`` must be the direct successor of ``retained``. The copy must hold only the ceremony of ``subject``,
    at its checkpoint and not behind the custodian's time floor. Every lease stays revoked until the supervisor
    replaces it.
    """
    contract, reference, retained, subject = map(pc._captured, (contract, reference, retained, subject))
    report = pc.assess(contract, reference, retained, subject, at=at, uncertainty_ms=uncertainty_ms)
    if report["preparation"] != "PASS" or reference["sequence"] != retained["sequence"] + 1:
        raise PrivateRolesError("private_roles: a refreshed and coherent custodian reference is required")
    ceremony, floor = subject["ceremony_digest"], reference["time_floor"]

    def work(cur: Any) -> None:
        schema = _target(cur)
        _verify(connect, cur, schema)
        _audit(cur, schema, granted=False)
        cur.execute("SELECT ceremony_digest FROM ceremony_writer_fence")
        if cur.fetchall() != [(ceremony,)]:
            raise PrivateRolesError("private_roles: the copy must hold exactly the contract ceremony")
        status = fence._read(cur, ceremony, lock=True)
        if status.lease_state != "revoked" or status.head_digest != subject["checkpoint_digest"]:
            raise PrivateRolesError("private_roles: the copy has an active lease or another checkpoint")
        if (status.time_floor.instant_us < floor["instant_us"]) or (status.time_floor.lower_us < floor["lower_us"]):
            raise PrivateRolesError("private_roles: the copy is older than the custodian reference")
        _grant(cur, schema)

    fence._run_tx(connect, work)
