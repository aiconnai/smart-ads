CREATE TABLE ledger_event (
    event_seq BIGINT PRIMARY KEY CHECK (event_seq >= 1),
    runtime_kind TEXT NOT NULL CHECK (runtime_kind IN ('d4', 'catalog', 'provider', 'quarantine')),
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'd4_floor_cas',
            'catalog_cut_committed',
            'catalog_publication_pinned',
            'catalog_snapshot_published',
            'reservation_created',
            'reservation_claimed',
            'reservation_dispatch_started',
            'reservation_response_received',
            'reservation_consumed',
            'reservation_in_doubt',
            'quarantine_entered',
            'quarantine_lifted'
        )
    ),
    entity_ref TEXT NOT NULL,
    nonce TEXT,
    recorded_at_utc TEXT NOT NULL,
    prev_event_digest TEXT,
    event_digest TEXT NOT NULL UNIQUE,
    CHECK ((event_seq = 1) = (prev_event_digest IS NULL))
);

CREATE FUNCTION ledger_event_chain_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    last_seq BIGINT;
    last_digest TEXT;
BEGIN
    EXECUTE format(
        'SELECT event_seq, event_digest FROM %I.ledger_event ORDER BY event_seq DESC LIMIT 1',
        TG_TABLE_SCHEMA
    ) INTO last_seq, last_digest;
    IF last_seq IS NULL THEN
        IF NEW.event_seq <> 1 OR NEW.prev_event_digest IS NOT NULL THEN
            RAISE EXCEPTION 'ledger_event_invalid_genesis' USING ERRCODE = '23514';
        END IF;
    ELSE
        IF NEW.event_seq <> last_seq + 1 OR NEW.prev_event_digest IS DISTINCT FROM last_digest THEN
            RAISE EXCEPTION 'ledger_event_broken_chain' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION ledger_event_append_only_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'ledger_event_is_append_only' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER ledger_event_chain_guard
BEFORE INSERT ON ledger_event
FOR EACH ROW EXECUTE FUNCTION ledger_event_chain_guard_fn();

ALTER TABLE ledger_event ENABLE ALWAYS TRIGGER ledger_event_chain_guard;

CREATE TRIGGER ledger_event_append_only
BEFORE UPDATE ON ledger_event
FOR EACH ROW EXECUTE FUNCTION ledger_event_append_only_fn();

ALTER TABLE ledger_event ENABLE ALWAYS TRIGGER ledger_event_append_only;

CREATE TRIGGER ledger_event_no_delete
BEFORE DELETE ON ledger_event
FOR EACH ROW EXECUTE FUNCTION ledger_event_append_only_fn();

ALTER TABLE ledger_event ENABLE ALWAYS TRIGGER ledger_event_no_delete;

CREATE TRIGGER ledger_event_no_truncate
BEFORE TRUNCATE ON ledger_event
FOR EACH STATEMENT EXECUTE FUNCTION ledger_event_append_only_fn();

ALTER TABLE ledger_event ENABLE ALWAYS TRIGGER ledger_event_no_truncate;
