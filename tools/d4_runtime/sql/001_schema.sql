-- smart_ads D4 ProtectedRuntime: schema, guards and functions. NON-PRODUCTION until accepted.
-- PostgreSQL 16+ (validated target: 18). Plain SQL: no extensions, no vendor features.
-- Apply once, as a superuser (or a role that can SET ROLE smart_ads_d4_owner), AFTER 000_roles.sql:
--   psql -X -1 -v ON_ERROR_STOP=1 -d <database> -f sql/001_schema.sql
-- The script is deliberately NOT idempotent: it fails if the schema already exists.
--
-- Security model
--   * smart_ads_d4_owner owns every object. The restricted runtime role has NO table privilege at all.
--   * smart_ads_d4_runtime may only EXECUTE observe_state() and cas_floor().
--   * cas_floor() is the sole way the runtime role can change anything: one row-locked compare-and-swap
--     that checks the full old floor (epoch, digest, version) AND the live head locator, then advances.
--   * observe_state() takes a row SHARE lock that is held until the caller's transaction ends, so the
--     authenticated clock can be sampled while no floor/head change can commit.
--   * Triggers (ENABLE ALWAYS) reject deletes, truncates, identity/config changes and any regression,
--     even from a buggy administrative function.

CREATE SCHEMA smart_ads_d4 AUTHORIZATION smart_ads_d4_owner;
COMMENT ON SCHEMA smart_ads_d4 IS 'smart_ads D4 protected runtime (non-production)';
REVOKE ALL ON SCHEMA smart_ads_d4 FROM PUBLIC;
GRANT USAGE ON SCHEMA smart_ads_d4 TO smart_ads_d4_runtime, smart_ads_d4_admin;

SET ROLE smart_ads_d4_owner;

CREATE TABLE smart_ads_d4.installation (
  installation_authority       text    NOT NULL,
  cell_id                      text    NOT NULL,
  head_register                text    NOT NULL,
  checkpoint_register          text    NOT NULL,
  decomposition_head_register  text    NOT NULL,
  allow_synthetic_dispositions boolean NOT NULL DEFAULT false,
  config_bytes                 bytea   NOT NULL,
  config_digest                text    NOT NULL,
  key_head_locator             text    NOT NULL,   -- RFC 8785 canonical JSON of the head locator
  key_head_digest              text    NOT NULL,
  key_head_epoch               bigint  NOT NULL,
  checkpoint_locator           text    NOT NULL,   -- RFC 8785 canonical JSON of the checkpoint locator
  floor_epoch                  bigint  NOT NULL,
  floor_head_digest            text,
  floor_seq                    bigint  NOT NULL,   -- floor version is 'v:' || floor_seq
  decomposition_head_locator   text,
  decomposition_floor_epoch    bigint  NOT NULL DEFAULT 0,
  last_clock_lower_utc         text,               -- YYYY-MM-DDTHH:MM:SSZ, fixed width
  CONSTRAINT installation_pk PRIMARY KEY (installation_authority, cell_id),
  CONSTRAINT installation_identity_nonblank CHECK (
    length(btrim(installation_authority)) > 0 AND length(btrim(cell_id)) > 0
    AND length(btrim(head_register)) > 0 AND length(btrim(checkpoint_register)) > 0
    AND length(btrim(decomposition_head_register)) > 0),
  CONSTRAINT installation_registers_distinct CHECK (
    head_register <> checkpoint_register AND head_register <> decomposition_head_register
    AND checkpoint_register <> decomposition_head_register),
  CONSTRAINT installation_config_digest CHECK (
    config_digest = 'sha256:' || encode(sha256(config_bytes), 'hex')),
  CONSTRAINT installation_digest_shape CHECK (
    key_head_digest ~ '^sha256:[0-9a-f]{64}$'
    AND (floor_head_digest IS NULL OR floor_head_digest ~ '^sha256:[0-9a-f]{64}$')),
  CONSTRAINT installation_head_locator_digest CHECK (
    (key_head_locator::jsonb ->> 'content_digest') IS NOT DISTINCT FROM key_head_digest),
  CONSTRAINT installation_epoch_range CHECK (
    key_head_epoch BETWEEN 1 AND 9007199254740991
    AND floor_epoch BETWEEN 0 AND 9007199254740991
    AND floor_seq BETWEEN 1 AND 9007199254740991
    AND decomposition_floor_epoch BETWEEN 0 AND 9007199254740991),
  CONSTRAINT installation_floor_shape CHECK ((floor_epoch = 0) = (floor_head_digest IS NULL)),
  CONSTRAINT installation_no_fork CHECK (floor_epoch <> key_head_epoch OR floor_head_digest = key_head_digest),
  CONSTRAINT installation_floor_not_above_head CHECK (floor_epoch <= key_head_epoch),
  CONSTRAINT installation_decomposition_shape CHECK (
    (decomposition_head_locator IS NULL) = (decomposition_floor_epoch = 0)),
  CONSTRAINT installation_clock_shape CHECK (
    last_clock_lower_utc IS NULL
    OR last_clock_lower_utc ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$')
);
COMMENT ON TABLE smart_ads_d4.installation IS 'One row per installation: pinned config, live key-state head, anti-rollback floor';

CREATE FUNCTION smart_ads_d4.installation_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $guard$
BEGIN
  IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
    RAISE EXCEPTION 'smart_ads_d4: installation rows are never deleted or truncated'
      USING ERRCODE = 'SAD08';
  END IF;
  IF (NEW.installation_authority, NEW.cell_id, NEW.head_register, NEW.checkpoint_register,
      NEW.decomposition_head_register, NEW.allow_synthetic_dispositions, NEW.config_bytes,
      NEW.config_digest)
     IS DISTINCT FROM
     (OLD.installation_authority, OLD.cell_id, OLD.head_register, OLD.checkpoint_register,
      OLD.decomposition_head_register, OLD.allow_synthetic_dispositions, OLD.config_bytes,
      OLD.config_digest) THEN
    RAISE EXCEPTION 'smart_ads_d4: installation identity and configuration are immutable'
      USING ERRCODE = 'SAD08';
  END IF;
  IF NEW.floor_epoch < OLD.floor_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: floor rollback' USING ERRCODE = 'SAD01';
  END IF;
  IF NEW.floor_epoch = OLD.floor_epoch AND NEW.floor_head_digest IS DISTINCT FROM OLD.floor_head_digest THEN
    RAISE EXCEPTION 'smart_ads_d4: floor same-epoch fork' USING ERRCODE = 'SAD02';
  END IF;
  IF NEW.floor_seq < OLD.floor_seq THEN
    RAISE EXCEPTION 'smart_ads_d4: floor version regression' USING ERRCODE = 'SAD08';
  END IF;
  IF NEW.key_head_epoch < OLD.key_head_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: key-state head rollback' USING ERRCODE = 'SAD06';
  END IF;
  IF NEW.key_head_epoch = OLD.key_head_epoch AND NEW.key_head_locator <> OLD.key_head_locator THEN
    RAISE EXCEPTION 'smart_ads_d4: key-state head same-epoch fork' USING ERRCODE = 'SAD07';
  END IF;
  IF NEW.decomposition_floor_epoch < OLD.decomposition_floor_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: decomposition floor rollback' USING ERRCODE = 'SAD08';
  END IF;
  IF OLD.last_clock_lower_utc IS NOT NULL AND (
       NEW.last_clock_lower_utc IS NULL
       OR (NEW.last_clock_lower_utc COLLATE "C") < (OLD.last_clock_lower_utc COLLATE "C")) THEN
    RAISE EXCEPTION 'smart_ads_d4: clock watermark regression' USING ERRCODE = 'SAD08';
  END IF;
  RETURN NEW;
END
$guard$;

CREATE TRIGGER installation_guard_row
  BEFORE UPDATE OR DELETE ON smart_ads_d4.installation
  FOR EACH ROW EXECUTE FUNCTION smart_ads_d4.installation_guard();
CREATE TRIGGER installation_guard_truncate
  BEFORE TRUNCATE ON smart_ads_d4.installation
  FOR EACH STATEMENT EXECUTE FUNCTION smart_ads_d4.installation_guard();
ALTER TABLE smart_ads_d4.installation ENABLE ALWAYS TRIGGER installation_guard_row;
ALTER TABLE smart_ads_d4.installation ENABLE ALWAYS TRIGGER installation_guard_truncate;
REVOKE ALL ON TABLE smart_ads_d4.installation FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Runtime role API (the only two functions smart_ads_d4_runtime may execute)
-- ---------------------------------------------------------------------------------------------

-- Coherent observation. The FOR SHARE row lock lives until the caller's transaction ends:
-- sample the authenticated clock BEFORE committing and no cas_floor()/publish_key_state()
-- can commit in between.
CREATE FUNCTION smart_ads_d4.observe_state(p_installation_authority text, p_cell_id text)
RETURNS SETOF smart_ads_d4.installation
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $observe$
BEGIN
  RETURN QUERY
    SELECT i.*
      FROM smart_ads_d4.installation AS i
     WHERE i.installation_authority = p_installation_authority
       AND i.cell_id = p_cell_id
       FOR SHARE OF i;
END
$observe$;

-- Atomic floor compare-and-swap. Returns false (writes nothing) when the full old floor
-- (epoch, head digest, version) OR the live head locator differs. Raises SAD01/SAD02 for
-- rollback or same-epoch fork BEFORE the comparison, and SAD03/SAD04 for a new floor that
-- does not match the authoritative head. p_clock_lower only raises the stored watermark.
CREATE FUNCTION smart_ads_d4.cas_floor(
  p_installation_authority text, p_cell_id text,
  p_checkpoint_register text, p_head_register text,
  p_old_epoch bigint, p_old_head_digest text, p_old_version text,
  p_new_epoch bigint, p_new_head_digest text,
  p_expected_head_locator text, p_clock_lower text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $cas$
DECLARE
  r smart_ads_d4.installation%ROWTYPE;
BEGIN
  SELECT * INTO r
    FROM smart_ads_d4.installation AS i
   WHERE i.installation_authority = p_installation_authority AND i.cell_id = p_cell_id
     FOR UPDATE OF i;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'smart_ads_d4: installation not found' USING ERRCODE = 'SAD05';
  END IF;
  IF r.checkpoint_register <> p_checkpoint_register OR r.head_register <> p_head_register THEN
    RAISE EXCEPTION 'smart_ads_d4: register mismatch' USING ERRCODE = 'SAD05';
  END IF;
  IF p_new_epoch < r.floor_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: floor rollback' USING ERRCODE = 'SAD01';
  END IF;
  IF p_new_epoch = r.floor_epoch AND r.floor_head_digest IS NOT NULL
     AND p_new_head_digest IS DISTINCT FROM r.floor_head_digest THEN
    RAISE EXCEPTION 'smart_ads_d4: floor same-epoch fork' USING ERRCODE = 'SAD02';
  END IF;
  IF p_old_epoch IS DISTINCT FROM r.floor_epoch
     OR p_old_head_digest IS DISTINCT FROM r.floor_head_digest
     OR p_old_version IS DISTINCT FROM ('v:' || r.floor_seq::text)
     OR p_expected_head_locator IS DISTINCT FROM r.key_head_locator THEN
    RETURN false;
  END IF;
  IF p_new_epoch > 0 AND p_new_head_digest IS DISTINCT FROM r.key_head_digest THEN
    RAISE EXCEPTION 'smart_ads_d4: new floor digest differs from head' USING ERRCODE = 'SAD03';
  END IF;
  IF p_new_epoch <> r.key_head_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: new floor epoch differs from head epoch' USING ERRCODE = 'SAD04';
  END IF;
  UPDATE smart_ads_d4.installation AS u
     SET floor_epoch = p_new_epoch,
         floor_head_digest = p_new_head_digest,
         floor_seq = r.floor_seq + 1,
         last_clock_lower_utc = greatest(
           u.last_clock_lower_utc COLLATE "C", p_clock_lower COLLATE "C")
   WHERE u.installation_authority = p_installation_authority AND u.cell_id = p_cell_id;
  RETURN true;
END
$cas$;

-- ---------------------------------------------------------------------------------------------
-- Administrative API (smart_ads_d4_admin only; never used by the runtime adapter)
-- Chain/signature verification is the caller's duty: these functions only enforce monotonicity.
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION smart_ads_d4.install_installation(
  p_installation_authority text, p_cell_id text, p_head_register text,
  p_checkpoint_register text, p_decomposition_head_register text,
  p_allow_synthetic_dispositions boolean, p_config_bytes bytea, p_config_digest text,
  p_key_head_locator text, p_key_head_digest text, p_key_head_epoch bigint,
  p_checkpoint_locator text, p_floor_epoch bigint, p_floor_head_digest text,
  p_last_clock_lower text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $install$
BEGIN
  INSERT INTO smart_ads_d4.installation (
    installation_authority, cell_id, head_register, checkpoint_register,
    decomposition_head_register, allow_synthetic_dispositions, config_bytes, config_digest,
    key_head_locator, key_head_digest, key_head_epoch, checkpoint_locator,
    floor_epoch, floor_head_digest, floor_seq, last_clock_lower_utc)
  VALUES (
    p_installation_authority, p_cell_id, p_head_register, p_checkpoint_register,
    p_decomposition_head_register, p_allow_synthetic_dispositions, p_config_bytes, p_config_digest,
    p_key_head_locator, p_key_head_digest, p_key_head_epoch, p_checkpoint_locator,
    p_floor_epoch, p_floor_head_digest, 1, p_last_clock_lower);
END
$install$;

-- Publishes a newer key-state head and checkpoint and sets the floor to it (mirrors the local
-- advance_d4_key_state). Compare-and-swap on the current head locator; returns false on mismatch.
CREATE FUNCTION smart_ads_d4.publish_key_state(
  p_installation_authority text, p_cell_id text, p_expected_head_locator text,
  p_new_head_locator text, p_new_head_digest text, p_new_head_epoch bigint,
  p_new_checkpoint_locator text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $publish$
DECLARE
  r smart_ads_d4.installation%ROWTYPE;
BEGIN
  SELECT * INTO r
    FROM smart_ads_d4.installation AS i
   WHERE i.installation_authority = p_installation_authority AND i.cell_id = p_cell_id
     FOR UPDATE OF i;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'smart_ads_d4: installation not found' USING ERRCODE = 'SAD05';
  END IF;
  IF p_expected_head_locator IS DISTINCT FROM r.key_head_locator THEN
    RETURN false;
  END IF;
  IF p_new_head_epoch < r.key_head_epoch THEN
    RAISE EXCEPTION 'smart_ads_d4: key-state head rollback' USING ERRCODE = 'SAD06';
  END IF;
  IF p_new_head_epoch = r.key_head_epoch AND p_new_head_locator <> r.key_head_locator THEN
    RAISE EXCEPTION 'smart_ads_d4: key-state head same-epoch fork' USING ERRCODE = 'SAD07';
  END IF;
  UPDATE smart_ads_d4.installation AS u
     SET key_head_locator = p_new_head_locator,
         key_head_digest = p_new_head_digest,
         key_head_epoch = p_new_head_epoch,
         checkpoint_locator = p_new_checkpoint_locator,
         floor_epoch = p_new_head_epoch,
         floor_head_digest = p_new_head_digest,
         floor_seq = r.floor_seq + 1
   WHERE u.installation_authority = p_installation_authority AND u.cell_id = p_cell_id;
  RETURN true;
END
$publish$;

-- ---------------------------------------------------------------------------------------------
-- Privileges: functions are executable by PUBLIC by default, so revoke first.
-- ---------------------------------------------------------------------------------------------
REVOKE ALL ON FUNCTION smart_ads_d4.installation_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION smart_ads_d4.observe_state(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION smart_ads_d4.cas_floor(
  text, text, text, text, bigint, text, text, bigint, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION smart_ads_d4.install_installation(
  text, text, text, text, text, boolean, bytea, text, text, text, bigint, text, bigint, text, text)
  FROM PUBLIC;
REVOKE ALL ON FUNCTION smart_ads_d4.publish_key_state(
  text, text, text, text, text, bigint, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION smart_ads_d4.observe_state(text, text) TO smart_ads_d4_runtime;
GRANT EXECUTE ON FUNCTION smart_ads_d4.cas_floor(
  text, text, text, text, bigint, text, text, bigint, text, text, text) TO smart_ads_d4_runtime;
GRANT EXECUTE ON FUNCTION smart_ads_d4.install_installation(
  text, text, text, text, text, boolean, bytea, text, text, text, bigint, text, bigint, text, text)
  TO smart_ads_d4_admin;
GRANT EXECUTE ON FUNCTION smart_ads_d4.publish_key_state(
  text, text, text, text, text, bigint, text) TO smart_ads_d4_admin;

RESET ROLE;
