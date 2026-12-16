-- live_certification_head/v1 protected current-head table (NON-PRODUCTION, effect_authorized: false).
-- Schema version 1. One row per (tenant, binding, scope, driver, canonical_query_digest) identity,
-- advanced only by linearizable epoch CAS (epoch N -> N + 1). Triggers reject epoch regression,
-- same-epoch forks, skipped epochs, non-genesis inserts, DELETE and TRUNCATE; history is append-only
-- and must chain epoch by epoch to the current head. The deferred constraint trigger
-- live_cert_head_history_match rejects, at COMMIT, any head row version without its exact history row,
-- so head and history advance one to one. Trigger functions pin search_path and resolve
-- sibling tables through TG_TABLE_SCHEMA so a hostile search_path cannot redirect them.

CREATE TABLE live_certification_head (
    head_identity_digest TEXT PRIMARY KEY CHECK (head_identity_digest ~ '^sha256:[0-9a-f]{64}$'),
    tenant_ref TEXT NOT NULL,
    binding_ref TEXT NOT NULL,
    resource_scope_ref TEXT NOT NULL,
    driver_id TEXT NOT NULL,
    canonical_query_digest TEXT NOT NULL CHECK (canonical_query_digest ~ '^sha256:[0-9a-f]{64}$'),
    head_epoch BIGINT NOT NULL CHECK (head_epoch >= 1),
    head_locator_json TEXT NOT NULL,
    head_digest TEXT NOT NULL CHECK (head_digest ~ '^sha256:[0-9a-f]{64}$'),
    transition_locator_json TEXT NOT NULL,
    certificate_locator_json TEXT NOT NULL,
    certified_fingerprint_digest TEXT NOT NULL CHECK (certified_fingerprint_digest ~ '^sha256:[0-9a-f]{64}$'),
    published_at_utc TEXT NOT NULL,
    row_digest TEXT NOT NULL CHECK (row_digest ~ '^sha256:[0-9a-f]{64}$')
);

CREATE TABLE live_certification_head_history (
    head_identity_digest TEXT NOT NULL REFERENCES live_certification_head(head_identity_digest),
    head_epoch BIGINT NOT NULL CHECK (head_epoch >= 1),
    head_digest TEXT NOT NULL UNIQUE,
    certified_fingerprint_digest TEXT NOT NULL,
    published_at_utc TEXT NOT NULL,
    row_digest TEXT NOT NULL,
    PRIMARY KEY (head_identity_digest, head_epoch)
);

CREATE FUNCTION live_cert_head_insert_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.head_epoch <> 1 THEN
        RAISE EXCEPTION 'live_cert_head_genesis_epoch_required' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION live_cert_head_cas_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.head_identity_digest IS DISTINCT FROM OLD.head_identity_digest
       OR NEW.tenant_ref IS DISTINCT FROM OLD.tenant_ref
       OR NEW.binding_ref IS DISTINCT FROM OLD.binding_ref
       OR NEW.resource_scope_ref IS DISTINCT FROM OLD.resource_scope_ref
       OR NEW.driver_id IS DISTINCT FROM OLD.driver_id
       OR NEW.canonical_query_digest IS DISTINCT FROM OLD.canonical_query_digest THEN
        RAISE EXCEPTION 'live_cert_head_identity_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.head_epoch <= OLD.head_epoch THEN
        RAISE EXCEPTION 'live_cert_head_epoch_regression_or_fork' USING ERRCODE = '23514';
    END IF;
    IF NEW.head_epoch <> OLD.head_epoch + 1 THEN
        RAISE EXCEPTION 'live_cert_head_epoch_skip' USING ERRCODE = '23514';
    END IF;
    IF NEW.head_digest = OLD.head_digest THEN
        RAISE EXCEPTION 'live_cert_head_epoch_regression_or_fork' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION live_cert_head_no_delete_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'live_cert_head_delete_forbidden' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION live_cert_history_append_only_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'live_cert_history_is_append_only' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION live_cert_history_chain_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    matches_head BOOLEAN;
    has_parent BOOLEAN;
BEGIN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.live_certification_head WHERE head_identity_digest = $1 AND head_epoch = $2 AND head_digest = $3 AND certified_fingerprint_digest = $4 AND published_at_utc = $5 AND row_digest = $6)', TG_TABLE_SCHEMA)
        INTO matches_head
        USING NEW.head_identity_digest, NEW.head_epoch, NEW.head_digest, NEW.certified_fingerprint_digest, NEW.published_at_utc, NEW.row_digest;
    IF NOT matches_head THEN
        RAISE EXCEPTION 'live_cert_history_chain_broken' USING ERRCODE = '23514';
    END IF;
    IF NEW.head_epoch > 1 THEN
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.live_certification_head_history WHERE head_identity_digest = $1 AND head_epoch = $2)', TG_TABLE_SCHEMA)
            INTO has_parent USING NEW.head_identity_digest, NEW.head_epoch - 1;
        IF NOT has_parent THEN
            RAISE EXCEPTION 'live_cert_history_chain_broken' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION live_cert_head_history_match_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    has_history BOOLEAN;
BEGIN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.live_certification_head_history WHERE head_identity_digest = $1 AND head_epoch = $2 AND head_digest = $3 AND certified_fingerprint_digest = $4 AND published_at_utc = $5 AND row_digest = $6)', TG_TABLE_SCHEMA)
        INTO has_history
        USING NEW.head_identity_digest, NEW.head_epoch, NEW.head_digest, NEW.certified_fingerprint_digest, NEW.published_at_utc, NEW.row_digest;
    IF NOT has_history THEN
        RAISE EXCEPTION 'live_cert_head_history_mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER live_cert_head_insert_guard
BEFORE INSERT ON live_certification_head
FOR EACH ROW EXECUTE FUNCTION live_cert_head_insert_guard_fn();

ALTER TABLE live_certification_head ENABLE ALWAYS TRIGGER live_cert_head_insert_guard;

CREATE TRIGGER live_cert_head_cas_guard
BEFORE UPDATE ON live_certification_head
FOR EACH ROW EXECUTE FUNCTION live_cert_head_cas_guard_fn();

ALTER TABLE live_certification_head ENABLE ALWAYS TRIGGER live_cert_head_cas_guard;

CREATE TRIGGER live_cert_head_no_delete
BEFORE DELETE ON live_certification_head
FOR EACH ROW EXECUTE FUNCTION live_cert_head_no_delete_fn();

ALTER TABLE live_certification_head ENABLE ALWAYS TRIGGER live_cert_head_no_delete;

CREATE TRIGGER live_cert_head_no_truncate
BEFORE TRUNCATE ON live_certification_head
FOR EACH STATEMENT EXECUTE FUNCTION live_cert_head_no_delete_fn();

ALTER TABLE live_certification_head ENABLE ALWAYS TRIGGER live_cert_head_no_truncate;

CREATE CONSTRAINT TRIGGER live_cert_head_history_match
AFTER INSERT OR UPDATE ON live_certification_head
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION live_cert_head_history_match_fn();

ALTER TABLE live_certification_head ENABLE ALWAYS TRIGGER live_cert_head_history_match;

CREATE TRIGGER live_cert_history_chain
BEFORE INSERT ON live_certification_head_history
FOR EACH ROW EXECUTE FUNCTION live_cert_history_chain_fn();

ALTER TABLE live_certification_head_history ENABLE ALWAYS TRIGGER live_cert_history_chain;

CREATE TRIGGER live_cert_history_no_update
BEFORE UPDATE ON live_certification_head_history
FOR EACH ROW EXECUTE FUNCTION live_cert_history_append_only_fn();

ALTER TABLE live_certification_head_history ENABLE ALWAYS TRIGGER live_cert_history_no_update;

CREATE TRIGGER live_cert_history_no_delete
BEFORE DELETE ON live_certification_head_history
FOR EACH ROW EXECUTE FUNCTION live_cert_history_append_only_fn();

ALTER TABLE live_certification_head_history ENABLE ALWAYS TRIGGER live_cert_history_no_delete;

CREATE TRIGGER live_cert_history_no_truncate
BEFORE TRUNCATE ON live_certification_head_history
FOR EACH STATEMENT EXECUTE FUNCTION live_cert_history_append_only_fn();

ALTER TABLE live_certification_head_history ENABLE ALWAYS TRIGGER live_cert_history_no_truncate;
