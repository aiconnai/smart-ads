CREATE TABLE served_snapshot_pointer (
    cell_ref TEXT PRIMARY KEY,
    served_epoch BIGINT NOT NULL CHECK (served_epoch >= 1),
    snapshot_locator_json TEXT NOT NULL,
    snapshot_digest TEXT NOT NULL,
    registry_locator_json TEXT NOT NULL,
    registry_digest TEXT NOT NULL,
    inventories_json TEXT NOT NULL,
    inventories_digest TEXT NOT NULL,
    pointer_version BIGINT NOT NULL CHECK (pointer_version >= 1),
    pointer_digest TEXT NOT NULL,
    promoted_at_utc TEXT NOT NULL
);

CREATE TABLE served_snapshot_history (
    cell_ref TEXT NOT NULL REFERENCES served_snapshot_pointer(cell_ref),
    served_epoch BIGINT NOT NULL CHECK (served_epoch >= 1),
    snapshot_digest TEXT NOT NULL,
    registry_digest TEXT NOT NULL,
    inventories_digest TEXT NOT NULL,
    pointer_version BIGINT NOT NULL CHECK (pointer_version >= 1),
    pointer_digest TEXT NOT NULL,
    promoted_at_utc TEXT NOT NULL,
    PRIMARY KEY (cell_ref, served_epoch),
    UNIQUE (cell_ref, pointer_version)
);

CREATE FUNCTION served_pointer_monotonic_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.cell_ref IS DISTINCT FROM OLD.cell_ref THEN
        RAISE EXCEPTION 'served_pointer_cell_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.served_epoch <= OLD.served_epoch THEN
        RAISE EXCEPTION 'served_pointer_epoch_non_monotonic' USING ERRCODE = '23514';
    END IF;
    IF NEW.pointer_version <> OLD.pointer_version + 1 THEN
        RAISE EXCEPTION 'served_pointer_version_drift' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION served_pointer_no_delete_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'served_pointer_delete_forbidden' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION served_history_append_only_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'served_history_is_append_only' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER served_pointer_monotonic_guard
BEFORE UPDATE ON served_snapshot_pointer
FOR EACH ROW EXECUTE FUNCTION served_pointer_monotonic_guard_fn();

ALTER TABLE served_snapshot_pointer ENABLE ALWAYS TRIGGER served_pointer_monotonic_guard;

CREATE TRIGGER served_pointer_no_delete
BEFORE DELETE ON served_snapshot_pointer
FOR EACH ROW EXECUTE FUNCTION served_pointer_no_delete_fn();

ALTER TABLE served_snapshot_pointer ENABLE ALWAYS TRIGGER served_pointer_no_delete;

CREATE TRIGGER served_pointer_no_truncate
BEFORE TRUNCATE ON served_snapshot_pointer
FOR EACH STATEMENT EXECUTE FUNCTION served_pointer_no_delete_fn();

ALTER TABLE served_snapshot_pointer ENABLE ALWAYS TRIGGER served_pointer_no_truncate;

CREATE TRIGGER served_history_no_update
BEFORE UPDATE ON served_snapshot_history
FOR EACH ROW EXECUTE FUNCTION served_history_append_only_fn();

ALTER TABLE served_snapshot_history ENABLE ALWAYS TRIGGER served_history_no_update;

CREATE TRIGGER served_history_no_delete
BEFORE DELETE ON served_snapshot_history
FOR EACH ROW EXECUTE FUNCTION served_history_append_only_fn();

ALTER TABLE served_snapshot_history ENABLE ALWAYS TRIGGER served_history_no_delete;

CREATE TRIGGER served_history_no_truncate
BEFORE TRUNCATE ON served_snapshot_history
FOR EACH STATEMENT EXECUTE FUNCTION served_history_append_only_fn();

ALTER TABLE served_snapshot_history ENABLE ALWAYS TRIGGER served_history_no_truncate;
