ALTER TABLE reservation
    ADD COLUMN dispatch_now_us BIGINT,
    ADD COLUMN dispatch_lower_us BIGINT;

CREATE FUNCTION dispatch_clock_guard_fn()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF (
        NEW.dispatch_now_us IS DISTINCT FROM OLD.dispatch_now_us
        OR NEW.dispatch_lower_us IS DISTINCT FROM OLD.dispatch_lower_us
    ) AND NOT (OLD.phase = 2 AND NEW.phase = 3) THEN
        RAISE EXCEPTION 'dispatch_clock_immutable' USING ERRCODE = '23514';
    END IF;
    IF ((OLD.phase = 2 AND NEW.phase = 3) OR NEW.state = 'consumed') AND (
        NEW.dispatch_now_us IS NULL
        OR NEW.dispatch_lower_us IS NULL
        OR NEW.dispatch_now_us < OLD.clock_now_us
        OR NEW.dispatch_lower_us < OLD.clock_lower_us
        OR NEW.dispatch_lower_us > NEW.dispatch_now_us
    ) THEN
        RAISE EXCEPTION 'invalid_dispatch_clock' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER dispatch_clock_guard
BEFORE UPDATE ON reservation
FOR EACH ROW EXECUTE FUNCTION dispatch_clock_guard_fn();

ALTER TABLE reservation ENABLE ALWAYS TRIGGER dispatch_clock_guard;

INSERT INTO reservation_schema_migrations (version) VALUES (20261212);
