"""NON-PRODUCTION. Rehearsal of the private database roles on a disposable PostgreSQL 18 test schema.

It applies ``private_contract.DATABASE_GRANTS``, verifies the effective privileges, isolates a restored copy and
removes the roles again. Every operation refuses a schema whose name is not the one of the disposable test fixture.
No role here can publish, and nothing here authorizes an effect. See ``PRIVATE_ROLES.md``.
"""
from __future__ import annotations

import re
from typing import Any, Final

from tools.readiness_ops import postgres_fence as fence, private_contract as pc
from tools.readiness_ops.ceremony_identity import _digest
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
    OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE WITH GRANT OPTION')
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
CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES', 'SELECT WITH GRANT OPTION',
                        'INSERT WITH GRANT OPTION', 'UPDATE WITH GRANT OPTION', 'REFERENCES WITH GRANT OPTION']) AS p(verb)
WHERE r.rolname = %s AND n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
UNION ALL
SELECT c.relname::text, '*', p.verb, pg_catalog.has_table_privilege(r.oid, c.oid, p.verb)
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER', 'MAINTAIN']) AS p(verb)
WHERE r.rolname = %s AND n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
"""


class PrivateRolesError(fence.FenceError):
    """A check failed. Post-containment audit failures do not undo containment."""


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
    if not granted:
        cur.execute("SELECT 1 FROM ceremony_writer_fence WHERE lease_state = 'active' LIMIT 1")
        if cur.fetchone() is not None:
            raise PrivateRolesError("private_roles: active lease in quarantine")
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


def _installation(cur: Any, schema: str) -> str:
    cur.execute("SELECT d.oid, n.oid, r.rolname::text, r.oid FROM pg_catalog.pg_database d "
                "CROSS JOIN pg_catalog.pg_namespace n CROSS JOIN pg_catalog.pg_roles r "
                "WHERE d.datname = current_database() AND n.nspname = %s AND r.rolname IN (%s, %s) "
                "ORDER BY r.rolname", (schema, *role_names(schema).values()))
    rows = cur.fetchall()
    if len(rows) != 2:
        raise PrivateRolesError("private_roles: missing installed roles")
    return _digest([list(row) for row in rows])


def install(connect: fence.ConnectionFactory) -> str:
    """Create both roles with the contract grants, or change nothing. Existing roles are refused, never adopted."""
    def work(cur: Any) -> str:
        schema = _target(cur)
        _verify(connect, cur, schema)
        for name in role_names(schema).values():
            cur.execute(f"CREATE ROLE {name} {_ATTRIBUTES}")
        _grant(cur, schema)
        return _installation(cur, schema)

    return fence._run_tx(connect, work)


def uninstall(connect: fence.ConnectionFactory, *, installation: str | None = None) -> None:
    """Remove grants and roles, keeping every table and row. A role that still owns anything is refused."""
    def work(cur: Any) -> None:
        schema = _target(cur)
        if type(installation) is not str or installation != _installation(cur, schema):
            raise PrivateRolesError("private_roles: installation receipt required")
        _verify(connect, cur, schema)
        _audit(cur, schema, granted=True)
        _revoke(cur, schema)
        for name in role_names(schema).values():
            cur.execute(f"DROP ROLE {name}")

    fence._run_tx(connect, work)


def audit(connect: fence.ConnectionFactory, *, quarantined: bool = False) -> None:
    """Check schema and relation grants. Quarantine also requires all leases revoked."""
    def work(cur: Any) -> None:
        schema = _target(cur)
        _verify(connect, cur, schema)
        _audit(cur, schema, granted=not quarantined)

    fence._run_tx(connect, work)


def quarantine(connect: fence.ConnectionFactory) -> None:
    """Contain a quiescent restored copy first, then audit separately.

    A copy restored to the server that made it would otherwise bring back both grants and revoked leases.
    """
    def work(cur: Any) -> None:
        schema = _target(cur)
        # Refuse busy copies before changing grants. No supervisor can queue a pre-authorized
        # replacement behind our row update while this table lock is held.
        cur.execute("LOCK TABLE ceremony_writer_fence IN ACCESS EXCLUSIVE MODE NOWAIT")
        _revoke(cur, schema)
        cur.execute("UPDATE ceremony_writer_fence SET lease_state = 'revoked' WHERE lease_state = 'active'")

    fence._run_tx(connect, work)
    audit(connect, quarantined=True)


def _snapshot(cur: Any, ceremony: str, reference_digest: str) -> str:
    cur.execute("LOCK TABLE ceremony_writer_fence, ceremony_writer_effect, live_certification_head, "
                "live_certification_head_history IN SHARE MODE NOWAIT")
    cur.execute("SELECT ceremony_digest, head_digest, generation, lease_state, lease_hash, floor_proof, "
                "floor_instant_us, floor_lower_us, floor_generation, floor_attestation "
                "FROM ceremony_writer_fence FOR UPDATE")
    rows = cur.fetchall()
    if len(rows) != 1 or rows[0][0] != ceremony or rows[0][3] != "revoked":
        raise PrivateRolesError("private_roles: expected one revoked ceremony")
    cur.execute('SELECT ceremony_digest, effect_id, generation, head_digest, payload_digest, lease_proof, tx_id::text '
                'FROM ceremony_writer_effect ORDER BY effect_id COLLATE "C"')
    effects = [list(row) for row in cur.fetchall()]
    cur.execute('SELECT * FROM live_certification_head ORDER BY head_identity_digest COLLATE "C"')
    heads = [list(row) for row in cur.fetchall()]
    cur.execute('SELECT * FROM live_certification_head_history ORDER BY head_identity_digest COLLATE "C", head_epoch')
    history = [list(row) for row in cur.fetchall()]
    return _digest(dict(schema="smart_ads/private_snapshot/v2", reference=reference_digest,
                        fence=list(rows[0]), effects=effects, heads=heads, history=history))


def snapshot_receipt(connect: fence.ConnectionFactory, subject: dict, reference: dict) -> str:
    """Custodian only. Capture on the isolated, revoked original, never on the restored copy."""
    ceremony, digest = subject["ceremony_digest"], _digest(reference)

    def work(cur: Any) -> str:
        schema = _target(cur)
        _verify(connect, cur, schema)
        return _snapshot(cur, ceremony, digest)

    return fence._run_tx(connect, work)


def readmit(connect: fence.ConnectionFactory, contract: Any, reference: Any, retained: Any, subject: Any, *,
            at: str, uncertainty_ms: int, receipt: str | None = None) -> None:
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
        if type(receipt) is not str or receipt != _snapshot(cur, ceremony, report["reference_digest"]):
            raise PrivateRolesError("private_roles: independent snapshot receipt mismatch")
        status = fence._read(cur, ceremony, lock=True)
        if status.lease_state != "revoked" or status.head_digest != subject["checkpoint_digest"]:
            raise PrivateRolesError("private_roles: the copy has an active lease or another checkpoint")
        if (status.time_floor.instant_us < floor["instant_us"]) or (status.time_floor.lower_us < floor["lower_us"]):
            raise PrivateRolesError("private_roles: the copy is older than the custodian reference")
        _grant(cur, schema)

    fence._run_tx(connect, work)
