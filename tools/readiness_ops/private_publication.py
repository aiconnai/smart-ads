"""NON-PRODUCTION. Synthetic, one-shot publication on the disposable PostgreSQL fixture only."""
from tools.readiness_ops.private_contract import _captured
from tools.readiness_ops import postgres_fence as fence, private_roles
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.live_certification_db import LiveCertHeadStore, POSTGRESQL_HEAD_DIALECT


def payload_for(lease, identity, head, expected_previous, installation):
    """Bind the entire CAS, without exposing the writer token."""
    return dict(installation=installation, ceremony=lease.ceremony_digest, generation=lease.generation, identity=identity.digest(),
                previous=expected_previous.to_dict() if expected_previous else None,
                result=head.head_locator.to_dict(), transition=head.transition_locator.to_dict(),
                certificate=head.certificate_locator.to_dict(), fingerprint=head.certified_fingerprint_digest,
                published=head.published_at_utc)


def _enter(cur, schema):
    # Disposable, validated provider_test_<hex> namespace. Never reuse an existing role.
    role = schema + "_publish"
    cur.execute(f"CREATE ROLE {role} NOLOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB")
    cur.execute(f"GRANT USAGE ON SCHEMA {schema} TO {role}")
    for table, rights in (("live_certification_head", "SELECT,INSERT,UPDATE"),
                          ("live_certification_head_history", "SELECT,INSERT"),
                          ("ceremony_writer_fence", "SELECT,UPDATE (floor_instant_us)"),
                          ("ceremony_writer_effect", "SELECT,INSERT")):
        cur.execute(f"GRANT {rights} ON {schema}.{table} TO {role}")
    cur.execute(f"SET LOCAL ROLE {role}")
    return role


def publish(connect, store, approval, clock, *, record, subject, challenge, lease, identity, head, expected_previous, installation):
    """Burn first. A failed or uncertain PG commit requires reconciliation, never automated retry."""
    clock, subject = _captured(clock), _captured(subject)
    if (not challenge or record.subject_digest != _digest(subject)
            or subject["ceremony_digest"] != lease.ceremony_digest):
        raise ValueError("publication scope mismatch")
    payload = payload_for(lease, identity, head, expected_previous, installation)
    pin = dict(expected_kind="publication", expected_role="approver", expected_challenge=challenge,
               expected_contract_digest=record.contract_digest, expected_subject_digest=record.subject_digest,
               expected_custody_record_digest=record.record_digest, require_current_head=True,
               check_revocation_items=[_digest(payload)])
    grant = store.verify_bound_receipt(approval, clock, reject_consumed=True, **pin)
    if _digest(grant.payload) != _digest(payload):
        raise ValueError("approval does not cover this publication")
    database = LiveCertHeadStore(connect, POSTGRESQL_HEAD_DIALECT)

    def write(cur):
        schema = private_roles._target(cur)
        cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(%s, 0))", (schema,))
        if private_roles._installation(cur, schema) != installation:
            raise ValueError("publication installation mismatch")
        private_roles._verify(connect, cur, schema)
        private_roles._audit(cur, schema, granted=True)
        database._prepare_tx(cur, write=True, lock_key=identity.digest())
        role = _enter(cur, schema)
        fence.fence_effect(cur, lease, expected_head_digest=subject["checkpoint_digest"],
                           effect_id="publication:" + grant.receipt_digest, payload_digest=_digest(payload))
        row = database._cas_in_cursor(cur, identity, expected_previous, lambda *_: head)
        cur.execute("SET CONSTRAINTS ALL IMMEDIATE")
        cur.execute("RESET ROLE")
        cur.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {role}")
        cur.execute(f"REVOKE ALL ON SCHEMA {schema} FROM {role}")
        cur.execute(f"DROP ROLE {role}")
        store.consume_receipt(grant.envelope, clock, **pin)
        return row

    return fence._run_tx(connect, write)
