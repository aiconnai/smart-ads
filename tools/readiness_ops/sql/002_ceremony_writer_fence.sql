-- Ceremony writer fence (NON-PRODUCTION, effect_authorized: false). Schema version 2, adds the time floor.
-- Version 1 is refused as a partial schema. There is no in-place upgrade.
-- One permanent row per ceremony holds the checkpoint head, the writer generation, the hash of the only
-- valid lease token and the time floor. The floor starts at the first head, never decreases, and records the
-- generation, the lease and the signed clock attestation that last moved it. A lease is also bound to the start instant of the PostgreSQL server that granted it, so a
-- server restart, a promoted standby or a restored copy invalidates it until an explicit replacement.
-- Every effect is recorded once per ceremony, in the transaction that produces it. Destination tables carrying
-- ceremony_fence_destination_fn accept a row only inside a transaction that recorded an effect of the same ceremony.
-- Trigger functions pin search_path and resolve sibling tables through an explicit schema.

CREATE TABLE ceremony_writer_fence (
    ceremony_digest TEXT PRIMARY KEY CHECK (ceremony_digest ~ '^sha256:[0-9a-f]{64}$'),
    release_digest TEXT NOT NULL CHECK (release_digest ~ '^sha256:[0-9a-f]{64}$'),
    head_digest TEXT NOT NULL CHECK (head_digest ~ '^sha256:[0-9a-f]{64}$'),
    head_json TEXT NOT NULL,
    head_sequence BIGINT NOT NULL CHECK (head_sequence >= 1),
    generation BIGINT NOT NULL CHECK (generation >= 1),
    lease_hash TEXT NOT NULL UNIQUE CHECK (lease_hash ~ '^sha256:[0-9a-f]{64}$'),
    lease_state TEXT NOT NULL CHECK (lease_state IN ('active', 'revoked')),
    authority TEXT NOT NULL,
    floor_instant_us BIGINT NOT NULL,
    floor_lower_us BIGINT NOT NULL CHECK (floor_lower_us <= floor_instant_us),
    floor_generation BIGINT NOT NULL CHECK (floor_generation BETWEEN 1 AND generation),
    floor_attestation TEXT,
    floor_proof TEXT NOT NULL CHECK (floor_proof ~ '^sha256:[0-9a-f]{64}$')
);

CREATE TABLE ceremony_writer_effect (
    ceremony_digest TEXT NOT NULL REFERENCES ceremony_writer_fence (ceremony_digest),
    effect_id TEXT NOT NULL CHECK (effect_id ~ '^[a-z0-9][a-z0-9:_.-]{0,127}$'),
    generation BIGINT NOT NULL CHECK (generation >= 1),
    head_digest TEXT NOT NULL CHECK (head_digest ~ '^sha256:[0-9a-f]{64}$'),
    payload_digest TEXT NOT NULL CHECK (payload_digest ~ '^sha256:[0-9a-f]{64}$'),
    lease_proof TEXT NOT NULL,
    tx_id xid8 NOT NULL,
    PRIMARY KEY (ceremony_digest, effect_id)
);

CREATE INDEX ceremony_writer_effect_tx ON ceremony_writer_effect (tx_id);

CREATE FUNCTION ceremony_fence_insert_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.generation <> 1 OR NEW.head_sequence <> 1 OR NEW.lease_state <> 'active'
       OR NEW.authority IS DISTINCT FROM extract(epoch FROM pg_postmaster_start_time())::text THEN
        RAISE EXCEPTION 'ceremony_fence_genesis_required' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION ceremony_fence_update_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    head_changed BOOLEAN;
BEGIN
    head_changed := (NEW.head_digest, NEW.head_json, NEW.head_sequence)
        IS DISTINCT FROM (OLD.head_digest, OLD.head_json, OLD.head_sequence);
    IF NEW.ceremony_digest <> OLD.ceremony_digest OR NEW.release_digest <> OLD.release_digest THEN
        RAISE EXCEPTION 'ceremony_fence_identity_immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.generation = OLD.generation THEN
        IF NEW.lease_hash <> OLD.lease_hash OR NEW.authority <> OLD.authority
           OR (OLD.lease_state = 'revoked' AND NEW.lease_state <> 'revoked') THEN
            RAISE EXCEPTION 'ceremony_fence_generation_required' USING ERRCODE = '23514';
        END IF;
        IF head_changed AND (NEW.lease_state <> 'active' OR NEW.head_sequence <> OLD.head_sequence + 1
                             OR NEW.head_digest = OLD.head_digest) THEN
            RAISE EXCEPTION 'ceremony_fence_head_regression' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.generation <> OLD.generation + 1 OR head_changed OR NEW.lease_state <> 'active'
       OR NEW.lease_hash = OLD.lease_hash
       OR NEW.authority IS DISTINCT FROM extract(epoch FROM pg_postmaster_start_time())::text THEN
        RAISE EXCEPTION 'ceremony_fence_invalid_replacement' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- The writer presents the lease token in floor_proof. Only its hash is stored, as for effects. A replacement,
-- a revocation or a new head leaves every floor column untouched.
CREATE FUNCTION ceremony_fence_floor_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    proof TEXT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.floor_generation <> 1 OR NEW.floor_attestation IS NOT NULL OR NEW.floor_proof <> NEW.lease_hash
           OR NEW.floor_instant_us IS DISTINCT FROM (NEW.head_json::jsonb ->> 'instant_us')::bigint
           OR NEW.floor_lower_us IS DISTINCT FROM (NEW.head_json::jsonb ->> 'lower_us')::bigint THEN
            RAISE EXCEPTION 'ceremony_fence_floor_genesis_required' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.floor_instant_us, NEW.floor_lower_us, NEW.floor_generation, NEW.floor_attestation, NEW.floor_proof)
       IS NOT DISTINCT FROM
       (OLD.floor_instant_us, OLD.floor_lower_us, OLD.floor_generation, OLD.floor_attestation, OLD.floor_proof) THEN
        RETURN NEW;
    END IF;
    proof := 'sha256:' || encode(sha256(convert_to(NEW.floor_proof, 'UTF8')), 'hex');
    IF proof IS DISTINCT FROM OLD.lease_hash OR NEW.generation <> OLD.generation
       OR OLD.lease_state <> 'active' OR NEW.lease_state <> 'active'
       OR OLD.authority IS DISTINCT FROM extract(epoch FROM pg_postmaster_start_time())::text THEN
        RAISE EXCEPTION 'ceremony_fence_lease_lost' USING ERRCODE = '23514';
    END IF;
    IF NEW.floor_generation IS DISTINCT FROM NEW.generation OR NEW.floor_attestation IS NULL
       OR NEW.head_digest <> OLD.head_digest
       OR NEW.floor_instant_us < OLD.floor_instant_us OR NEW.floor_lower_us < OLD.floor_lower_us
       OR NEW.floor_instant_us < (OLD.head_json::jsonb ->> 'instant_us')::bigint
       OR NEW.floor_lower_us < (OLD.head_json::jsonb ->> 'lower_us')::bigint THEN
        RAISE EXCEPTION 'ceremony_fence_floor_regression' USING ERRCODE = '23514';
    END IF;
    NEW.floor_proof := proof;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION ceremony_fence_forbidden_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'ceremony_fence_history_is_permanent' USING ERRCODE = '23514';
END;
$$ LANGUAGE plpgsql;

-- The caller presents the lease token in lease_proof. Only its hash is stored. The row lock lasts until the
-- transaction ends, so no replacement or revocation can commit between this check and the destination writes.
CREATE FUNCTION ceremony_fence_effect_guard_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    held BOOLEAN;
    proof TEXT;
BEGIN
    proof := 'sha256:' || encode(sha256(convert_to(NEW.lease_proof, 'UTF8')), 'hex');
    EXECUTE format('SELECT true FROM %I.ceremony_writer_fence WHERE ceremony_digest = $1 AND generation = $2 AND head_digest = $3 AND lease_hash = $4 AND lease_state = ''active'' AND authority = extract(epoch FROM pg_postmaster_start_time())::text FOR UPDATE', TG_TABLE_SCHEMA)
        INTO held USING NEW.ceremony_digest, NEW.generation, NEW.head_digest, proof;
    IF held IS NOT TRUE THEN
        RAISE EXCEPTION 'ceremony_fence_lease_lost' USING ERRCODE = '23514';
    END IF;
    NEW.lease_proof := proof;
    NEW.tx_id := pg_current_xact_id();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Attached to destination tables by PostgresFence.protect_destination. TG_ARGV[0] is the fence schema.
CREATE FUNCTION ceremony_fence_destination_fn()
RETURNS TRIGGER
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    held BOOLEAN;
    target TEXT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        target := to_jsonb(NEW) ->> 'ceremony_digest';
    ELSE
        target := to_jsonb(OLD) ->> 'ceremony_digest';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF (to_jsonb(NEW) ->> 'ceremony_digest') IS DISTINCT FROM target THEN
            RAISE EXCEPTION 'ceremony_fence_destination_moved' USING ERRCODE = '23514';
        END IF;
    END IF;
    EXECUTE format('SELECT true FROM %1$I.ceremony_writer_effect e JOIN %1$I.ceremony_writer_fence f ON f.ceremony_digest = e.ceremony_digest AND f.generation = e.generation WHERE e.ceremony_digest = $1 AND e.tx_id = pg_current_xact_id() AND f.lease_state = ''active'' AND f.authority = extract(epoch FROM pg_postmaster_start_time())::text LIMIT 1', TG_ARGV[0])
        INTO held USING target;
    IF held IS NOT TRUE THEN
        RAISE EXCEPTION 'ceremony_fence_destination_unfenced' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER ceremony_fence_insert_guard
BEFORE INSERT ON ceremony_writer_fence
FOR EACH ROW EXECUTE FUNCTION ceremony_fence_insert_guard_fn();

ALTER TABLE ceremony_writer_fence ENABLE ALWAYS TRIGGER ceremony_fence_insert_guard;

CREATE TRIGGER ceremony_fence_update_guard
BEFORE UPDATE ON ceremony_writer_fence
FOR EACH ROW EXECUTE FUNCTION ceremony_fence_update_guard_fn();

ALTER TABLE ceremony_writer_fence ENABLE ALWAYS TRIGGER ceremony_fence_update_guard;

CREATE TRIGGER ceremony_fence_floor_guard
BEFORE INSERT OR UPDATE ON ceremony_writer_fence
FOR EACH ROW EXECUTE FUNCTION ceremony_fence_floor_guard_fn();

ALTER TABLE ceremony_writer_fence ENABLE ALWAYS TRIGGER ceremony_fence_floor_guard;

CREATE TRIGGER ceremony_fence_no_delete
BEFORE DELETE ON ceremony_writer_fence
FOR EACH ROW EXECUTE FUNCTION ceremony_fence_forbidden_fn();

ALTER TABLE ceremony_writer_fence ENABLE ALWAYS TRIGGER ceremony_fence_no_delete;

CREATE TRIGGER ceremony_fence_no_truncate
BEFORE TRUNCATE ON ceremony_writer_fence
FOR EACH STATEMENT EXECUTE FUNCTION ceremony_fence_forbidden_fn();

ALTER TABLE ceremony_writer_fence ENABLE ALWAYS TRIGGER ceremony_fence_no_truncate;

CREATE TRIGGER ceremony_fence_effect_guard
BEFORE INSERT ON ceremony_writer_effect
FOR EACH ROW EXECUTE FUNCTION ceremony_fence_effect_guard_fn();

ALTER TABLE ceremony_writer_effect ENABLE ALWAYS TRIGGER ceremony_fence_effect_guard;

CREATE TRIGGER ceremony_fence_effect_no_rewrite
BEFORE UPDATE OR DELETE ON ceremony_writer_effect
FOR EACH ROW EXECUTE FUNCTION ceremony_fence_forbidden_fn();

ALTER TABLE ceremony_writer_effect ENABLE ALWAYS TRIGGER ceremony_fence_effect_no_rewrite;

CREATE TRIGGER ceremony_fence_effect_no_truncate
BEFORE TRUNCATE ON ceremony_writer_effect
FOR EACH STATEMENT EXECUTE FUNCTION ceremony_fence_forbidden_fn();

ALTER TABLE ceremony_writer_effect ENABLE ALWAYS TRIGGER ceremony_fence_effect_no_truncate;
