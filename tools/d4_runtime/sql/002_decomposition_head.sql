-- smart_ads D4 ProtectedRuntime: Stage-5 decomposition-head CAS. NON-PRODUCTION until accepted.
-- PostgreSQL 16+ (validated target: 18). Plain SQL: no extensions, no vendor features.
-- Apply once, as a superuser (or a role that can SET ROLE smart_ads_d4_owner), AFTER 001_schema.sql:
--   psql -X -1 -v ON_ERROR_STOP=1 -d <database> -f sql/002_decomposition_head.sql
-- Incremental: it adds objects on top of 001 and changes no column, so the row shape read by
-- observe_state() is unchanged. Like 001 it is deliberately NOT idempotent: a second run fails on
-- the first CREATE and, applied with -1 (single transaction), leaves nothing half-applied.
--
-- Security model (additive to 001)
--   * smart_ads_d4_runtime may additionally EXECUTE lock_state() and cas_decomposition_head().
--   * lock_state() returns the same row as observe_state() but takes FOR UPDATE, so the Stage-5
--     verification callbacks and the authenticated clock run while no other writer can commit
--     and competing Stage-5 CAS calls queue instead of deadlocking on a SHARE -> UPDATE upgrade.
--   * cas_decomposition_head() is the sole way to move the Stage-5 head: one row-locked CAS that
--     checks the full old floor, the live key-state head locator AND the old Stage-5 head/epoch,
--     then advances the head by exactly one epoch and bumps the floor version.
--   * An extra ENABLE ALWAYS trigger rejects Stage-5 rollback, same-epoch fork and epoch gaps.
--     Row DELETE and TRUNCATE stay rejected (SAD08) by the ENABLE ALWAYS triggers of 001.

SET ROLE smart_ads_d4_owner;

ALTER TABLE smart_ads_d4.installation
  ADD CONSTRAINT installation_decomposition_locator_type CHECK (
    decomposition_head_locator IS NULL
    OR (decomposition_head_locator::jsonb ->> 'artifact_type')
       IS NOT DISTINCT FROM 'smart_ads/decomposition_manifest_head/v1');

CREATE FUNCTION smart_ads_d4.decomposition_head_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $dguard$
BEGIN
  IF NEW.decomposition_floor_epoch < OLD.decomposition_floor_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition head rollback' USING ERRCODE = 'SAD09';
  END IF;
  IF NEW.decomposition_floor_epoch = OLD.decomposition_floor_epoch
     AND NEW.decomposition_head_locator IS DISTINCT FROM OLD.decomposition_head_locator THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition head same-epoch fork' USING ERRCODE = 'SAD10';
  END IF;
  IF NEW.decomposition_floor_epoch > OLD.decomposition_floor_epoch + 1 THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition head epoch gap' USING ERRCODE = 'SAD11';
  END IF;
  RETURN NEW;
END
$dguard$;

CREATE TRIGGER installation_decomposition_guard_row
  BEFORE UPDATE ON smart_ads_d4.installation
  FOR EACH ROW EXECUTE FUNCTION smart_ads_d4.decomposition_head_guard();
ALTER TABLE smart_ads_d4.installation ENABLE ALWAYS TRIGGER installation_decomposition_guard_row;

-- ---------------------------------------------------------------------------------------------
-- Runtime role API (Stage-5 additions)
-- ---------------------------------------------------------------------------------------------

-- Same row as observe_state(), but FOR UPDATE: held until the caller's transaction ends.
CREATE FUNCTION smart_ads_d4.lock_state(p_installation_authority text, p_cell_id text)
RETURNS SETOF smart_ads_d4.installation
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $lock$
BEGIN
  RETURN QUERY
    SELECT i.*
      FROM smart_ads_d4.installation AS i
     WHERE i.installation_authority = p_installation_authority
       AND i.cell_id = p_cell_id
       FOR UPDATE OF i;
END
$lock$;

-- Atomic Stage-5 compare-and-swap. Order of the checks, all under the row lock:
--   1. SAD05 unknown installation or register mismatch (a NULL register is a mismatch);
--   2. SAD11 for a new epoch that is not old + 1, and SAD09 for a new epoch below the stored one;
--   3. false (writes nothing) when the full old floor (epoch, head digest, version), the live head
--      locator, the old Stage-5 head locator OR the old Stage-5 epoch differs. The loser of a race
--      for the same next epoch lands here: stale state is an ordinary conflict, not a fork;
--   4. SAD10 for a same-epoch fork. Steps 2 and 3 already exclude it; it is kept as a backstop and
--      the guard trigger enforces it for every other writer;
--   5. SAD08 when p_clock_lower is NULL, precedes the stored watermark, or is not a real UTC second
--      written as YYYY-MM-DDTHH:MM:SSZ. The table only checks the shape, and a stored impossible
--      date (2027-02-30) would make every later clock read fail.
-- On success the floor keeps its epoch and digest, its version advances by one, and p_clock_lower
-- becomes the stored watermark.
CREATE FUNCTION smart_ads_d4.cas_decomposition_head(
  p_installation_authority text, p_cell_id text,
  p_decomposition_head_register text, p_checkpoint_register text, p_head_register text,
  p_old_floor_epoch bigint, p_old_floor_head_digest text, p_old_floor_version text,
  p_expected_head_locator text,
  p_old_decomposition_head_locator text, p_old_decomposition_floor_epoch bigint,
  p_new_decomposition_head_locator text, p_new_decomposition_floor_epoch bigint,
  p_clock_lower text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $dcas$
DECLARE
  r smart_ads_d4.installation%ROWTYPE;
  clock_valid boolean;
BEGIN
  SELECT * INTO r
    FROM smart_ads_d4.installation AS i
   WHERE i.installation_authority = p_installation_authority AND i.cell_id = p_cell_id
     FOR UPDATE OF i;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'smart_ads_d4: installation not found' USING ERRCODE = 'SAD05';
  END IF;
  IF r.decomposition_head_register IS DISTINCT FROM p_decomposition_head_register
     OR r.checkpoint_register IS DISTINCT FROM p_checkpoint_register
     OR r.head_register IS DISTINCT FROM p_head_register THEN
    RAISE EXCEPTION 'smart_ads_d4: register mismatch' USING ERRCODE = 'SAD05';
  END IF;
  IF p_new_decomposition_head_locator IS NULL OR p_old_decomposition_floor_epoch IS NULL
     OR p_new_decomposition_floor_epoch IS DISTINCT FROM p_old_decomposition_floor_epoch + 1 THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition head epoch gap' USING ERRCODE = 'SAD11';
  END IF;
  IF p_new_decomposition_floor_epoch < r.decomposition_floor_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition head rollback' USING ERRCODE = 'SAD09';
  END IF;
  IF p_old_floor_epoch IS DISTINCT FROM r.floor_epoch
     OR p_old_floor_head_digest IS DISTINCT FROM r.floor_head_digest
     OR p_old_floor_version IS DISTINCT FROM ('v:' || r.floor_seq::text)
     OR p_expected_head_locator IS DISTINCT FROM r.key_head_locator
     OR p_old_decomposition_head_locator IS DISTINCT FROM r.decomposition_head_locator
     OR p_old_decomposition_floor_epoch IS DISTINCT FROM r.decomposition_floor_epoch THEN
    RETURN false;
  END IF;
  IF p_new_decomposition_floor_epoch = r.decomposition_floor_epoch
     AND p_new_decomposition_head_locator IS DISTINCT FROM r.decomposition_head_locator THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition head same-epoch fork' USING ERRCODE = 'SAD10';
  END IF;
  IF p_clock_lower IS NULL OR (r.last_clock_lower_utc IS NOT NULL
     AND (p_clock_lower COLLATE "C") < (r.last_clock_lower_utc COLLATE "C")) THEN
    RAISE EXCEPTION 'smart_ads_d4: clock watermark regression' USING ERRCODE = 'SAD08';
  END IF;
  BEGIN
    -- The round trip also rejects values that the cast normalizes, such as 24:00:00 or :60.
    clock_valid := p_clock_lower ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
      AND to_char(p_clock_lower::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') = p_clock_lower;
  EXCEPTION WHEN OTHERS THEN
    clock_valid := false;
  END;
  IF clock_valid IS NOT TRUE THEN
    RAISE EXCEPTION 'smart_ads_d4: invalid clock watermark' USING ERRCODE = 'SAD08';
  END IF;
  UPDATE smart_ads_d4.installation AS u
     SET decomposition_head_locator = p_new_decomposition_head_locator,
         decomposition_floor_epoch = p_new_decomposition_floor_epoch,
         floor_seq = r.floor_seq + 1,
         last_clock_lower_utc = p_clock_lower
   WHERE u.installation_authority = p_installation_authority AND u.cell_id = p_cell_id;
  RETURN true;
END
$dcas$;

-- ---------------------------------------------------------------------------------------------
-- Privileges: functions are executable by PUBLIC by default, so revoke first.
-- ---------------------------------------------------------------------------------------------
REVOKE ALL ON FUNCTION smart_ads_d4.decomposition_head_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION smart_ads_d4.lock_state(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION smart_ads_d4.cas_decomposition_head(
  text, text, text, text, text, bigint, text, text, text, text, bigint, text, bigint, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION smart_ads_d4.lock_state(text, text) TO smart_ads_d4_runtime;
GRANT EXECUTE ON FUNCTION smart_ads_d4.cas_decomposition_head(
  text, text, text, text, text, bigint, text, text, text, text, bigint, text, bigint, text)
  TO smart_ads_d4_runtime;

RESET ROLE;
