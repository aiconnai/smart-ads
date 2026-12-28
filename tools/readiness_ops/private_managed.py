"""NON-PRODUCTION. Disposable PostgreSQL test adapter for preinstalled NOLOGIN publisher and separate broker."""
import time
from tools.readiness_ops.private_publication import payload_for
from tools.readiness_ops import postgres_fence as fence, private_contract as pc, private_roles
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.live_certification_db import LiveCertHeadStore, POSTGRESQL_HEAD_DIALECT

PUBLISHER_GRANTS = {"publication_permit": {"SELECT": "*"},
                    "live_certification_head": {"SELECT": "*", "INSERT": "*", "UPDATE": "*"},
                    "live_certification_head_history": {"SELECT": "*", "INSERT": "*"},
                    "ceremony_writer_fence": {"SELECT": "*", "UPDATE": ("floor_instant_us",)},
                    "ceremony_writer_effect": {"SELECT": "*", "INSERT": "*"}}
_BROKER_TARGET = ("SELECT pg_catalog.current_setting('server_version_num')::int / 10000, current_user::text, session_user::text, "
                  "pg_catalog.pg_get_userbyid(n.nspowner) <> current_user FROM pg_catalog.pg_namespace n WHERE n.nspname = %s")
_MANAGED_ROLE = ("SELECT r.rolcanlogin, r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.oid = n.nspowner "
                 "OR EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend d WHERE d.refclassid = 'pg_catalog.pg_authid'::regclass AND d.refobjid = r.oid AND d.deptype = 'o') "
                 "OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE') OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE WITH GRANT OPTION') "
                 "OR pg_catalog.has_database_privilege(r.oid, pg_catalog.current_database()::text, 'CREATE'), pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE') "
                 "FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_namespace n WHERE r.rolname = %s AND n.nspname = %s")
_MEMBERSHIP = ("SELECT count(m.roleid), COALESCE(bool_and(m.roleid = p.oid AND m.member = b.oid AND m.set_option AND NOT m.inherit_option AND NOT m.admin_option), TRUE) "
               "FROM pg_catalog.pg_roles p JOIN pg_catalog.pg_roles b ON b.rolname = %s LEFT JOIN pg_catalog.pg_auth_members m ON m.roleid IN (p.oid, b.oid) OR m.member IN (p.oid, b.oid) "
               "WHERE p.rolname = %s AND p.oid <> b.oid GROUP BY p.oid, b.oid")
_MANAGED_IDS = ("SELECT d.oid, n.oid, r.rolname::text, r.oid FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_namespace n CROSS JOIN pg_catalog.pg_roles r "
                "WHERE d.datname = pg_catalog.current_database() AND n.nspname = %s AND r.rolname IN (%s, %s) ORDER BY r.rolname")

class PrivateManagedError(private_roles.PrivateRolesError):
    """A managed-role audit, quarantine, or controlled broker-transition check failed."""

def role_names(schema):
    private_roles.role_names(schema)
    suffix = schema[-32:]
    return {key: f"private_{key}_{suffix}" for key in ("broker", "publisher")}


def _policy_snapshot(schema):
    role_names(schema)
    return ("SELECT jsonb_agg(jsonb_build_array(c.relname, p.polname, p.polcmd, p.polpermissive, "
            "p.polroles::text, p.polqual::text, p.polwithcheck::text) ORDER BY c.relname, p.polname)::text "
            "FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON p.polrelid=c.oid "
            "JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid "
            f"WHERE n.nspname='{schema}' AND c.relname IN ('live_certification_head','live_certification_head_history')")


def _policies(schema, publisher):
    """A publisher cannot mint its own permit, even after SET ROLE."""
    statements = [f"CREATE TABLE {schema}.publication_permit (tx xid8 PRIMARY KEY, receipt text UNIQUE NOT NULL, "
                  "ceremony text NOT NULL, effect text NOT NULL, payload text NOT NULL, identity_pin text NOT NULL, "
                  "result_pin text NOT NULL, fingerprint text NOT NULL, published text NOT NULL)"]
    for table in ("live_certification_head", "live_certification_head_history"):
        target = f"{schema}.{table}"
        check = (f"EXISTS (SELECT 1 FROM {schema}.publication_permit p JOIN {schema}.ceremony_writer_effect e "
                 "ON e.tx_id=p.tx AND e.ceremony_digest=p.ceremony AND e.effect_id=p.effect AND e.payload_digest=p.payload "
                 f"WHERE p.tx=pg_catalog.pg_current_xact_id() AND p.identity_pin={table}.head_identity_digest "
                 f"AND p.result_pin={table}.head_digest AND p.fingerprint={table}.certified_fingerprint_digest "
                 f"AND p.published={table}.published_at_utc)")
        statements.extend([f"ALTER TABLE {target} ENABLE ROW LEVEL SECURITY",
                           f"CREATE POLICY view_head ON {target} FOR SELECT USING (true)",
                           f"CREATE POLICY add_head ON {target} FOR INSERT TO {publisher} WITH CHECK ({check})"])
        if table == "live_certification_head":
            statements.append(f"CREATE POLICY advance_head ON {target} FOR UPDATE TO {publisher} USING (true) WITH CHECK ({check})")
    # Pin the owner-installed catalog in this disposable cluster, including both expression trees.
    statements.append(f"""DO $pin$ BEGIN
        EXECUTE 'COMMENT ON TABLE {schema}.publication_permit IS ' || quote_literal(({_policy_snapshot(schema)}));
        END $pin$""")
    return statements


def _permit(authority, cur, schema, grant, payload):
    cur.execute("SELECT pg_catalog.pg_current_xact_id()::text")
    tx = cur.fetchone()[0]

    def issue(other):
        if private_roles._target(other) != schema:
            raise PrivateManagedError("wrong issuing authority")
        other.execute(f"INSERT INTO {schema}.publication_permit VALUES (%s::xid8,%s,%s,%s,%s,%s,%s,%s,%s)",
                      (tx, grant.receipt_digest, payload["ceremony"], "publication:" + payload["admission"],
                       _digest(payload), payload["identity"], payload["result"]["content_digest"],
                       payload["fingerprint"], payload["published"]))
    fence._run_tx(authority, issue)


def migration(schema):
    """Only the disposable fixture owner applies this explicit one-time plan."""
    roles = role_names(schema)
    publisher, broker = roles["publisher"], roles["broker"]
    statements = [f"CREATE ROLE {publisher} {private_roles._ATTRIBUTES}",
                  f"CREATE ROLE {broker} {private_roles._ATTRIBUTES} NOINHERIT",
                  f"GRANT {publisher} TO {broker} WITH INHERIT FALSE, SET TRUE",
                  f"GRANT USAGE ON SCHEMA {schema} TO {publisher}"]
    statements.extend(_policies(schema, publisher))
    for table, verbs in PUBLISHER_GRANTS.items():
        for verb, columns in verbs.items():
            scope = "" if columns == "*" else " (" + ", ".join(columns) + ")"
            statements.append(f"GRANT {verb}{scope} ON {schema}.{table} TO {publisher}")
    return statements


def _installation(cur, schema, names):
    h1 = private_roles._installation(cur, schema)
    cur.execute(_MANAGED_IDS, (schema, names["publisher"], names["broker"]))
    if len(rows := cur.fetchall()) != 2:
        raise PrivateManagedError("private_managed: missing preinstalled publisher or broker role")
    return _digest(dict(schema="smart_ads/private_managed_installation/v1", h1=h1, roles=[list(r) for r in rows]))

def _audit_managed(cur, schema, names, *, granted):
    for label, expected in (("publisher", (False, False, granted)), ("broker", (False, False, False))):
        cur.execute(_MANAGED_ROLE, (names[label], schema))
        if cur.fetchone() != expected:
            raise PrivateManagedError(f"private_managed: {label} is missing or not restricted")
    cur.execute("SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid "
                "WHERE n.nspname=%s AND c.relname IN ('live_certification_head','live_certification_head_history') AND c.relrowsecurity", (schema,))
    if cur.fetchone() != (2,):
        raise PrivateManagedError("publication policies disabled")
    cur.execute(f"SELECT pg_catalog.obj_description(c.oid,'pg_class') = ({_policy_snapshot(schema)}) "
                "FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname=%s AND c.relname='publication_permit'", (schema,))
    if cur.fetchone() != (True,):
        raise PrivateManagedError("publication policies changed")
    cur.execute(_MEMBERSHIP, (names["broker"], names["publisher"]))
    if cur.fetchone() not in (((1, True),) if granted else ((0, True), (1, True))):
        raise PrivateManagedError("private_managed: publisher membership must be SET-only for broker")
    for label, expected in (("publisher", PUBLISHER_GRANTS if granted else {}), ("broker", {})):
        cur.execute(private_roles._PRIVILEGES, (names[label], schema, names[label], schema))
        rows = cur.fetchall()
        if found := (sorted(set(expected) - {r[0] for r in rows}) or private_roles._deviations(expected, rows)):
            raise PrivateManagedError(f"private_managed: {label} deviates on {found[0]}")

def _broker_target(cur):
    cur.execute("SELECT pg_catalog.current_setting('search_path')")
    raw = ((cur.fetchone() or ("",))[0] or "").strip()
    schema = raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw
    names = role_names(schema)
    cur.execute("SET LOCAL search_path TO pg_catalog, pg_temp")
    cur.execute(_BROKER_TARGET, (schema,))
    if cur.fetchone() != (pc.POLICY["environment"]["postgres_major"], names["broker"], names["broker"], True):
        raise PrivateManagedError("private_managed: separate non-owner broker on contract PostgreSQL required")
    return schema, names

def _switch_role(cur, target, session_user, schema=None):
    cur.execute(f"SET LOCAL ROLE {target}" if schema else "SET LOCAL ROLE NONE")
    if schema:
        cur.execute(f"SET LOCAL search_path TO {schema}, pg_temp")
    cur.execute("SELECT current_user::text, session_user::text")
    if cur.fetchone() != (target, session_user) or (schema and fence._current_schema(cur) != schema):
        raise PrivateManagedError("private_managed: controlled role transition failed")

def _audit_owner(connect, cur, *, granted):
    names = role_names(schema := private_roles._target(cur))
    private_roles._verify(connect, cur, schema)
    private_roles._audit(cur, schema, granted=granted)
    _audit_managed(cur, schema, names, granted=granted)
    return _installation(cur, schema, names)

def audit(connect, *, quarantined=False):
    """Audit H1 roles and preinstalled publisher and broker permissions."""
    fence._run_tx(connect, lambda cur: _audit_owner(connect, cur, granted=not quarantined))

def installation(connect, *, quarantined=False):
    """Audit preinstalled H1 and managed roles and return their bound installation digest."""
    return fence._run_tx(connect, lambda cur: _audit_owner(connect, cur, granted=not quarantined))

def _disable_login(cur, schema):
    broker = role_names(schema)["broker"]
    cur.execute(f"ALTER ROLE {broker} NOLOGIN")


def _drain(connect, schema):
    def busy(cur):
        cur.execute("SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usename=%s LIMIT 1", (role_names(schema)["broker"],))
        return cur.fetchone() is not None
    deadline = time.monotonic() + 3
    while fence._run_tx(connect, busy):
        if time.monotonic() >= deadline:
            raise PrivateManagedError("broker session still open")
        time.sleep(0.05)


def quarantine(connect):
    """Contain independently. No failed step rolls back a successful restriction."""
    schema = fence._run_tx(connect, private_roles._target)
    roles = ", ".join((*private_roles.role_names(schema).values(), *role_names(schema).values()))
    errors = []

    def restrict(work):
        def checked(cur):
            if private_roles._target(cur) != schema:
                raise PrivateManagedError("schema changed")
            return work(cur)
        try:
            fence._run_tx(connect, checked)
        except Exception:
            errors.append("incomplete")

    restrict(lambda cur: _disable_login(cur, schema))
    restrict(lambda cur: cur.execute(f"REVOKE ALL ON SCHEMA {schema} FROM {roles}"))
    try:
        _drain(connect, schema)
    except Exception:
        errors.append("sessions")
    restrict(lambda cur: cur.execute(f"UPDATE {schema}.ceremony_writer_fence SET lease_state='revoked' WHERE lease_state='active'"))
    restrict(lambda cur: cur.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {roles}"))
    def settle(cur):
        cur.execute(f"LOCK TABLE {schema}.ceremony_writer_fence IN SHARE ROW EXCLUSIVE MODE NOWAIT")
        cur.execute(f"UPDATE {schema}.ceremony_writer_fence SET lease_state='revoked' WHERE lease_state='active'")

    restrict(settle)
    audit(connect, quarantined=True)
    if errors:
        raise PrivateManagedError("containment incomplete")


def publish(connect, store, approval, clock, *, record, subject, challenge, lease, identity, head, expected_previous, installation, admission, authority=None, issue=None):
    """Burn first. Publish only via separate broker and controlled SET LOCAL ROLE to preinstalled publisher."""
    if (authority is None) == (issue is None) or not callable(issue if authority is None else authority):
        raise PrivateManagedError("exactly one permit channel required")
    clock, subject = pc._captured(clock), pc._captured(subject)
    if not challenge or record.subject_digest != _digest(subject) or subject["ceremony_digest"] != lease.ceremony_digest:
        raise ValueError("publication scope mismatch")
    proof = store.verify_bound_receipt(admission, clock, expected_kind="admission", expected_role="reviewer",
                                       expected_contract_digest=record.contract_digest, expected_subject_digest=record.subject_digest,
                                       expected_custody_record_digest=record.record_digest, require_current_head=True)
    if not store.is_receipt_consumed(receipt_digest=proof.receipt_digest):
        raise ValueError("admission not consumed")
    payload = dict(payload_for(lease, identity, head, expected_previous, installation),
                   admission=proof.receipt_digest, manifest=_digest(proof.payload))
    pin = dict(expected_kind="publication", expected_role="approver", expected_challenge=challenge, expected_contract_digest=record.contract_digest,
               expected_subject_digest=record.subject_digest, expected_custody_record_digest=record.record_digest, require_current_head=True, check_revocation_items=[_digest(payload), proof.receipt_digest, _digest(proof.payload),
               proof.payload["image"], proof.payload["composition"]])
    grant = store.verify_bound_receipt(approval, clock, reject_consumed=True, **pin)
    if _digest(grant.payload) != _digest(payload):
        raise ValueError("approval does not cover this publication")
    database = LiveCertHeadStore(connect, POSTGRESQL_HEAD_DIALECT)
    def write(cur):
        schema, names = _broker_target(cur)
        cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(%s, 0))", (schema,))
        if type(installation) is not str or _installation(cur, schema, names) != installation:
            raise ValueError("publication installation mismatch")
        private_roles._audit(cur, schema, granted=True)
        _audit_managed(cur, schema, names, granted=True)
        _switch_role(cur, names["publisher"], names["broker"], schema)
        private_roles._verify(connect, cur, schema)
        database._prepare_tx(cur, write=True, lock_key=identity.digest())
        store.consume_receipt(grant.envelope, clock, **pin)
        if issue is None:
            _permit(authority, cur, schema, grant, payload)
        else:
            cur.execute("SELECT pg_catalog.pg_current_xact_id()::text")
            issue(cur.fetchone()[0], schema, grant.receipt_digest, pc._captured(payload))
        fence.fence_effect(cur, lease, expected_head_digest=subject["checkpoint_digest"], effect_id="publication:" + proof.receipt_digest, payload_digest=_digest(payload))
        row = database._cas_in_cursor(cur, identity, expected_previous, lambda *_: head)
        cur.execute("SET CONSTRAINTS ALL IMMEDIATE")
        _switch_role(cur, names["broker"], names["broker"])
        return row
    return fence._run_tx(connect, write)
