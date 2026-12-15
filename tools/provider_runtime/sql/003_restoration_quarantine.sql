CREATE TABLE restoration_quarantine (
    quarantine_id TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('active', 'lifted')),
    restored_point_us BIGINT NOT NULL CHECK (restored_point_us >= 0),
    lost_window_end_us BIGINT NOT NULL CHECK (lost_window_end_us >= restored_point_us),
    reason_code TEXT NOT NULL,
    reconciliation_digest TEXT,
    reconciliation_json BYTEA,
    CHECK (
        (state = 'active' AND reconciliation_digest IS NULL AND reconciliation_json IS NULL)
        OR (state = 'lifted' AND reconciliation_digest IS NOT NULL AND reconciliation_json IS NOT NULL)
    )
);

CREATE UNIQUE INDEX one_active_restoration_quarantine
    ON restoration_quarantine (state)
    WHERE state = 'active';

CREATE TABLE quarantined_nonce (
    nonce TEXT PRIMARY KEY,
    quarantine_id TEXT NOT NULL REFERENCES restoration_quarantine (quarantine_id),
    authorization_digest TEXT,
    source TEXT NOT NULL CHECK (source IN ('export_diff', 'reconciliation'))
);

CREATE FUNCTION restoration_quarantine_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF OLD.state <> 'active' THEN
        RAISE EXCEPTION 'quarantine_terminal_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.quarantine_id IS DISTINCT FROM OLD.quarantine_id
       OR NEW.restored_point_us IS DISTINCT FROM OLD.restored_point_us
       OR NEW.reason_code IS DISTINCT FROM OLD.reason_code THEN
        RAISE EXCEPTION 'quarantine_identity_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.lost_window_end_us < OLD.lost_window_end_us THEN
        RAISE EXCEPTION 'quarantine_window_regression' USING ERRCODE = '23514';
    END IF;
    IF NEW.state <> 'lifted' THEN
        RAISE EXCEPTION 'quarantine_invalid_transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION restoration_quarantine_no_delete_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'restoration_quarantine_append_only' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION quarantined_nonce_append_only_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND OLD.authorization_digest IS NULL
       AND NEW.authorization_digest IS NOT NULL
       AND NEW.nonce IS NOT DISTINCT FROM OLD.nonce
       AND NEW.quarantine_id IS NOT DISTINCT FROM OLD.quarantine_id
       AND NEW.source IS NOT DISTINCT FROM OLD.source THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'quarantined_nonce_is_append_only' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION reservation_quarantine_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    has_active BOOLEAN;
    is_quarantined BOOLEAN;
BEGIN
    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.restoration_quarantine WHERE state = ''active'')',
        TG_TABLE_SCHEMA
    ) INTO has_active;
    IF has_active THEN
        RAISE EXCEPTION 'restoration_quarantine_active' USING ERRCODE = '23514';
    END IF;
    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.quarantined_nonce WHERE nonce = $1 OR authorization_digest = $2)',
        TG_TABLE_SCHEMA
    ) INTO is_quarantined
    USING NEW.nonce, NEW.authorization_digest;
    IF is_quarantined THEN
        RAISE EXCEPTION 'nonce_quarantined' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION reservation_update_quarantine_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    has_active BOOLEAN;
    is_quarantined BOOLEAN;
BEGIN
    IF NEW.state = 'in_doubt' AND NEW.phase = OLD.phase THEN
        RETURN NEW;
    END IF;
    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.restoration_quarantine WHERE state = ''active'')',
        TG_TABLE_SCHEMA
    ) INTO has_active;
    IF has_active THEN
        RAISE EXCEPTION 'restoration_quarantine_active' USING ERRCODE = '23514';
    END IF;
    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.quarantined_nonce WHERE nonce = $1 OR authorization_digest = $2 OR nonce = $3 OR authorization_digest = $4)',
        TG_TABLE_SCHEMA
    ) INTO is_quarantined
    USING NEW.nonce, NEW.authorization_digest, OLD.nonce, OLD.authorization_digest;
    IF is_quarantined THEN
        RAISE EXCEPTION 'nonce_quarantined' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION consumption_quarantine_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    has_active BOOLEAN;
    is_quarantined BOOLEAN;
BEGIN
    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.restoration_quarantine WHERE state = ''active'')',
        TG_TABLE_SCHEMA
    ) INTO has_active;
    IF has_active THEN
        RAISE EXCEPTION 'restoration_quarantine_active' USING ERRCODE = '23514';
    END IF;
    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.quarantined_nonce WHERE nonce = $1 OR authorization_digest = $2)',
        TG_TABLE_SCHEMA
    ) INTO is_quarantined
    USING NEW.nonce, NEW.authorization_digest;
    IF is_quarantined THEN
        RAISE EXCEPTION 'nonce_quarantined' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER restoration_quarantine_guard
BEFORE UPDATE ON restoration_quarantine
FOR EACH ROW EXECUTE FUNCTION restoration_quarantine_guard_fn();

ALTER TABLE restoration_quarantine ENABLE ALWAYS TRIGGER restoration_quarantine_guard;

CREATE TRIGGER restoration_quarantine_no_delete
BEFORE DELETE ON restoration_quarantine
FOR EACH ROW EXECUTE FUNCTION restoration_quarantine_no_delete_fn();

ALTER TABLE restoration_quarantine ENABLE ALWAYS TRIGGER restoration_quarantine_no_delete;

CREATE TRIGGER restoration_quarantine_no_truncate
BEFORE TRUNCATE ON restoration_quarantine
FOR EACH STATEMENT EXECUTE FUNCTION restoration_quarantine_no_delete_fn();

ALTER TABLE restoration_quarantine ENABLE ALWAYS TRIGGER restoration_quarantine_no_truncate;

CREATE TRIGGER quarantined_nonce_append_only
BEFORE UPDATE ON quarantined_nonce
FOR EACH ROW EXECUTE FUNCTION quarantined_nonce_append_only_fn();

ALTER TABLE quarantined_nonce ENABLE ALWAYS TRIGGER quarantined_nonce_append_only;

CREATE TRIGGER quarantined_nonce_no_delete
BEFORE DELETE ON quarantined_nonce
FOR EACH ROW EXECUTE FUNCTION quarantined_nonce_append_only_fn();

ALTER TABLE quarantined_nonce ENABLE ALWAYS TRIGGER quarantined_nonce_no_delete;

CREATE TRIGGER quarantined_nonce_no_truncate
BEFORE TRUNCATE ON quarantined_nonce
FOR EACH STATEMENT EXECUTE FUNCTION quarantined_nonce_append_only_fn();

ALTER TABLE quarantined_nonce ENABLE ALWAYS TRIGGER quarantined_nonce_no_truncate;

CREATE TRIGGER reservation_quarantine_guard
BEFORE INSERT ON reservation
FOR EACH ROW EXECUTE FUNCTION reservation_quarantine_guard_fn();

ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_quarantine_guard;

CREATE TRIGGER reservation_update_quarantine_guard
BEFORE UPDATE ON reservation
FOR EACH ROW EXECUTE FUNCTION reservation_update_quarantine_guard_fn();

ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_update_quarantine_guard;

CREATE TRIGGER consumption_quarantine_guard
BEFORE INSERT ON consumption
FOR EACH ROW EXECUTE FUNCTION consumption_quarantine_guard_fn();

ALTER TABLE consumption ENABLE ALWAYS TRIGGER consumption_quarantine_guard;

INSERT INTO reservation_schema_migrations (version) VALUES (20261214);
