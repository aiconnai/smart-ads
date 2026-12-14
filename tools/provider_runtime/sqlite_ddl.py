"""SQLite DDL statements for ``ReservationLedger`` v1, v2, and v3 schemas (NON-PRODUCTION)."""
from __future__ import annotations

from typing import Final

SQLITE_CORE_STMTS: Final[tuple[str, ...]] = (
    """CREATE TABLE IF NOT EXISTS reservation (
  authorization_digest TEXT NOT NULL,
  nonce TEXT NOT NULL,
  reservation_digest TEXT NOT NULL UNIQUE,
  reservation_json BLOB NOT NULL,
  authorization_json BLOB NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reserved','consumed','in_doubt')),
  phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 3),
  in_doubt_reason TEXT CHECK (in_doubt_reason IN
    ('pre_dispatch_freshness_failure','pre_mutation_conflict_or_drift','ambiguous_external_effect')),
  failure_code TEXT,
  response_digest TEXT,
  authority_epoch INTEGER NOT NULL,
  authority_digest TEXT NOT NULL,
  selection_digest TEXT NOT NULL,
  fingerprint_digest TEXT NOT NULL,
  clock_lower_us INTEGER NOT NULL,
  clock_now_us INTEGER NOT NULL,
  PRIMARY KEY (authorization_digest, nonce),
  UNIQUE (nonce),
  CHECK ((state = 'in_doubt') = (in_doubt_reason IS NOT NULL))
)""",
    """CREATE TABLE IF NOT EXISTS consumption (
  authorization_digest TEXT NOT NULL,
  nonce TEXT NOT NULL,
  execution_digest TEXT NOT NULL,
  execution_json BLOB NOT NULL,
  consumption_digest TEXT NOT NULL,
  consumption_json BLOB NOT NULL,
  PRIMARY KEY (authorization_digest, nonce),
  FOREIGN KEY (authorization_digest, nonce) REFERENCES reservation (authorization_digest, nonce)
)""",
    """CREATE TRIGGER IF NOT EXISTS reservation_guard BEFORE UPDATE ON reservation
BEGIN
  SELECT RAISE(ABORT, 'reservation_terminal_immutable') WHERE OLD.state <> 'reserved';
  SELECT RAISE(ABORT, 'reservation_identity_immutable') WHERE
    NEW.authorization_digest <> OLD.authorization_digest OR NEW.nonce <> OLD.nonce
    OR NEW.reservation_digest <> OLD.reservation_digest
    OR NEW.reservation_json <> OLD.reservation_json
    OR NEW.authorization_json <> OLD.authorization_json
    OR NEW.authority_digest <> OLD.authority_digest OR NEW.selection_digest <> OLD.selection_digest
    OR NEW.authority_epoch <> OLD.authority_epoch OR NEW.clock_lower_us <> OLD.clock_lower_us
    OR NEW.clock_now_us <> OLD.clock_now_us
    OR NEW.fingerprint_digest <> OLD.fingerprint_digest;
  SELECT RAISE(ABORT, 'reservation_phase_skip') WHERE NEW.phase > OLD.phase + 1;
  SELECT RAISE(ABORT, 'reservation_phase_regression') WHERE NEW.phase < OLD.phase;
  SELECT RAISE(ABORT, 'consumed_requires_phase_3_and_consumption_row') WHERE NEW.state = 'consumed'
    AND (OLD.phase <> 3 OR NOT EXISTS (SELECT 1 FROM consumption c
      WHERE c.authorization_digest = NEW.authorization_digest AND c.nonce = NEW.nonce));
END""",
    "CREATE TRIGGER IF NOT EXISTS reservation_no_delete BEFORE DELETE ON reservation\n"
    "BEGIN SELECT RAISE(ABORT, 'reservation_rows_are_never_deleted'); END",
    "CREATE TRIGGER IF NOT EXISTS consumption_append_only BEFORE UPDATE ON consumption\n"
    "BEGIN SELECT RAISE(ABORT, 'consumption_is_append_only'); END",
    "CREATE TRIGGER IF NOT EXISTS consumption_no_delete BEFORE DELETE ON consumption\n"
    "BEGIN SELECT RAISE(ABORT, 'consumption_is_append_only'); END",
)
SQLITE_SCHEMA: Final[str] = ";\n".join(SQLITE_CORE_STMTS) + ";\n"

SQLITE_CLOCK_DDL: Final[tuple[str, ...]] = (
    "ALTER TABLE reservation ADD COLUMN dispatch_now_us INTEGER",
    "ALTER TABLE reservation ADD COLUMN dispatch_lower_us INTEGER",
    """CREATE TRIGGER dispatch_clock_guard BEFORE UPDATE ON reservation
    BEGIN
      SELECT RAISE(ABORT, 'dispatch_clock_immutable') WHERE
        (NEW.dispatch_now_us IS NOT OLD.dispatch_now_us OR NEW.dispatch_lower_us IS NOT OLD.dispatch_lower_us)
        AND NOT (OLD.phase = 2 AND NEW.phase = 3);
      SELECT RAISE(ABORT, 'invalid_dispatch_clock') WHERE
        ((OLD.phase = 2 AND NEW.phase = 3) OR NEW.state = 'consumed') AND
        (typeof(NEW.dispatch_now_us) <> 'integer' OR typeof(NEW.dispatch_lower_us) <> 'integer'
         OR NEW.dispatch_now_us < OLD.clock_now_us OR NEW.dispatch_lower_us < OLD.clock_lower_us
         OR NEW.dispatch_lower_us > NEW.dispatch_now_us);
    END""",
)

SQLITE_QUARANTINE_DDL: Final[tuple[str, ...]] = (
    """CREATE TABLE restoration_quarantine (
  quarantine_id TEXT PRIMARY KEY NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('active', 'lifted')),
  restored_point_us INTEGER NOT NULL CHECK (restored_point_us >= 0),
  lost_window_end_us INTEGER NOT NULL CHECK (lost_window_end_us >= restored_point_us),
  reason_code TEXT NOT NULL,
  reconciliation_digest TEXT,
  reconciliation_json BLOB,
  CHECK (
    (state = 'active' AND reconciliation_digest IS NULL AND reconciliation_json IS NULL)
    OR (state = 'lifted' AND reconciliation_digest IS NOT NULL AND reconciliation_json IS NOT NULL)
  )
)""",
    "CREATE UNIQUE INDEX one_active_restoration_quarantine ON restoration_quarantine (state) WHERE state = 'active'",
    """CREATE TABLE quarantined_nonce (
  nonce TEXT PRIMARY KEY NOT NULL,
  quarantine_id TEXT NOT NULL REFERENCES restoration_quarantine (quarantine_id),
  authorization_digest TEXT,
  source TEXT NOT NULL CHECK (source IN ('export_diff', 'reconciliation'))
)""",
    """CREATE TRIGGER restoration_quarantine_guard BEFORE UPDATE ON restoration_quarantine
BEGIN
  SELECT RAISE(ABORT, 'quarantine_terminal_immutable') WHERE OLD.state <> 'active';
  SELECT RAISE(ABORT, 'quarantine_identity_immutable') WHERE
    NEW.quarantine_id IS NOT OLD.quarantine_id OR NEW.restored_point_us IS NOT OLD.restored_point_us
    OR NEW.reason_code IS NOT OLD.reason_code;
  SELECT RAISE(ABORT, 'quarantine_window_regression') WHERE NEW.lost_window_end_us < OLD.lost_window_end_us;
  SELECT RAISE(ABORT, 'quarantine_invalid_transition') WHERE NEW.state <> 'lifted';
END""",
    "CREATE TRIGGER restoration_quarantine_no_delete BEFORE DELETE ON restoration_quarantine\n"
    "BEGIN SELECT RAISE(ABORT, 'restoration_quarantine_append_only'); END",
    """CREATE TRIGGER quarantined_nonce_append_only BEFORE UPDATE ON quarantined_nonce
BEGIN
  SELECT RAISE(ABORT, 'quarantined_nonce_is_append_only') WHERE NOT (
    OLD.authorization_digest IS NULL
    AND NEW.authorization_digest IS NOT NULL
    AND NEW.nonce IS OLD.nonce
    AND NEW.quarantine_id IS OLD.quarantine_id
    AND NEW.source IS OLD.source
  );
END""",
    "CREATE TRIGGER quarantined_nonce_no_delete BEFORE DELETE ON quarantined_nonce\n"
    "BEGIN SELECT RAISE(ABORT, 'quarantined_nonce_is_append_only'); END",
    """CREATE TRIGGER reservation_quarantine_guard BEFORE INSERT ON reservation
BEGIN
  SELECT RAISE(ABORT, 'restoration_quarantine_active') WHERE EXISTS (
    SELECT 1 FROM restoration_quarantine WHERE state = 'active'
  );
  SELECT RAISE(ABORT, 'nonce_quarantined') WHERE EXISTS (
    SELECT 1 FROM quarantined_nonce WHERE nonce = NEW.nonce OR authorization_digest = NEW.authorization_digest
  );
END""",
    """CREATE TRIGGER reservation_update_quarantine_guard BEFORE UPDATE ON reservation
BEGIN
  SELECT RAISE(ABORT, 'restoration_quarantine_active') WHERE
    NOT (NEW.state = 'in_doubt' AND NEW.phase = OLD.phase)
    AND EXISTS (SELECT 1 FROM restoration_quarantine WHERE state = 'active');
  SELECT RAISE(ABORT, 'nonce_quarantined') WHERE
    NOT (NEW.state = 'in_doubt' AND NEW.phase = OLD.phase)
    AND EXISTS (
      SELECT 1 FROM quarantined_nonce
      WHERE nonce = NEW.nonce OR authorization_digest = NEW.authorization_digest
         OR nonce = OLD.nonce OR authorization_digest = OLD.authorization_digest
    );
END""",
    """CREATE TRIGGER consumption_quarantine_guard BEFORE INSERT ON consumption
BEGIN
  SELECT RAISE(ABORT, 'restoration_quarantine_active') WHERE EXISTS (
    SELECT 1 FROM restoration_quarantine WHERE state = 'active'
  );
  SELECT RAISE(ABORT, 'nonce_quarantined') WHERE EXISTS (
    SELECT 1 FROM quarantined_nonce WHERE nonce = NEW.nonce OR authorization_digest = NEW.authorization_digest
  );
END""",
)

__all__ = ["SQLITE_CLOCK_DDL", "SQLITE_CORE_STMTS", "SQLITE_QUARANTINE_DDL", "SQLITE_SCHEMA"]
