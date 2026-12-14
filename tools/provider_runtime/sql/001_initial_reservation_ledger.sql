CREATE TABLE reservation_schema_migrations (
    version BIGINT PRIMARY KEY
);

CREATE TABLE reservation (
    authorization_digest TEXT NOT NULL,
    nonce TEXT NOT NULL,
    reservation_digest TEXT NOT NULL UNIQUE,
    reservation_json BYTEA NOT NULL,
    authorization_json BYTEA NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'consumed', 'in_doubt')),
    phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 3),
    in_doubt_reason TEXT CHECK (
        in_doubt_reason IN (
            'pre_dispatch_freshness_failure',
            'pre_mutation_conflict_or_drift',
            'ambiguous_external_effect'
        )
    ),
    failure_code TEXT,
    response_digest TEXT,
    authority_epoch BIGINT NOT NULL,
    authority_digest TEXT NOT NULL,
    selection_digest TEXT NOT NULL,
    fingerprint_digest TEXT NOT NULL,
    clock_lower_us BIGINT NOT NULL,
    clock_now_us BIGINT NOT NULL,
    PRIMARY KEY (authorization_digest, nonce),
    UNIQUE (nonce),
    CHECK ((state = 'in_doubt') = (in_doubt_reason IS NOT NULL))
);

CREATE TABLE consumption (
    authorization_digest TEXT NOT NULL,
    nonce TEXT NOT NULL,
    execution_digest TEXT NOT NULL,
    execution_json BYTEA NOT NULL,
    consumption_digest TEXT NOT NULL,
    consumption_json BYTEA NOT NULL,
    PRIMARY KEY (authorization_digest, nonce),
    FOREIGN KEY (authorization_digest, nonce) REFERENCES reservation (authorization_digest, nonce)
);

CREATE FUNCTION reservation_guard_fn()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    has_consumption BOOLEAN;
BEGIN
    IF OLD.state <> 'reserved' THEN
        RAISE EXCEPTION 'reservation_terminal_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.authorization_digest IS DISTINCT FROM OLD.authorization_digest
       OR NEW.nonce IS DISTINCT FROM OLD.nonce
       OR NEW.reservation_digest IS DISTINCT FROM OLD.reservation_digest
       OR NEW.reservation_json IS DISTINCT FROM OLD.reservation_json
       OR NEW.authorization_json IS DISTINCT FROM OLD.authorization_json
       OR NEW.authority_digest IS DISTINCT FROM OLD.authority_digest
       OR NEW.selection_digest IS DISTINCT FROM OLD.selection_digest
       OR NEW.authority_epoch IS DISTINCT FROM OLD.authority_epoch
       OR NEW.clock_lower_us IS DISTINCT FROM OLD.clock_lower_us
       OR NEW.clock_now_us IS DISTINCT FROM OLD.clock_now_us
       OR NEW.fingerprint_digest IS DISTINCT FROM OLD.fingerprint_digest THEN
        RAISE EXCEPTION 'reservation_identity_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.phase > OLD.phase + 1 THEN
        RAISE EXCEPTION 'reservation_phase_skip' USING ERRCODE = '23514';
    END IF;
    IF NEW.phase < OLD.phase THEN
        RAISE EXCEPTION 'reservation_phase_regression' USING ERRCODE = '23514';
    END IF;
    IF NEW.state = 'consumed' THEN
        IF OLD.phase <> 3 THEN
            RAISE EXCEPTION 'consumed_requires_phase_3_and_consumption_row' USING ERRCODE = '23514';
        END IF;
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.consumption c WHERE c.authorization_digest = $1 AND c.nonce = $2)',
            TG_TABLE_SCHEMA
        )
        INTO has_consumption
        USING NEW.authorization_digest, NEW.nonce;
        IF NOT has_consumption THEN
            RAISE EXCEPTION 'consumed_requires_phase_3_and_consumption_row' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION reservation_no_delete_fn()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'reservation_rows_are_never_deleted' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION consumption_append_only_fn()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'consumption_is_append_only' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER reservation_guard
BEFORE UPDATE ON reservation
FOR EACH ROW EXECUTE FUNCTION reservation_guard_fn();

ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_guard;

CREATE TRIGGER reservation_no_delete
BEFORE DELETE ON reservation
FOR EACH ROW EXECUTE FUNCTION reservation_no_delete_fn();

ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_no_delete;

CREATE TRIGGER reservation_no_truncate
BEFORE TRUNCATE ON reservation
FOR EACH STATEMENT EXECUTE FUNCTION reservation_no_delete_fn();

ALTER TABLE reservation ENABLE ALWAYS TRIGGER reservation_no_truncate;

CREATE TRIGGER consumption_append_only
BEFORE UPDATE ON consumption
FOR EACH ROW EXECUTE FUNCTION consumption_append_only_fn();

ALTER TABLE consumption ENABLE ALWAYS TRIGGER consumption_append_only;

CREATE TRIGGER consumption_no_delete
BEFORE DELETE ON consumption
FOR EACH ROW EXECUTE FUNCTION consumption_append_only_fn();

ALTER TABLE consumption ENABLE ALWAYS TRIGGER consumption_no_delete;

CREATE TRIGGER consumption_no_truncate
BEFORE TRUNCATE ON consumption
FOR EACH STATEMENT EXECUTE FUNCTION consumption_append_only_fn();

ALTER TABLE consumption ENABLE ALWAYS TRIGGER consumption_no_truncate;

INSERT INTO reservation_schema_migrations (version) VALUES (20260101);
