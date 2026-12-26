"""NON-PRODUCTION. Independent synthetic custody storage."""
from __future__ import annotations
from tools.readiness_ops.private_custody_auth import (
    ACTIONS, ASSESSMENT_REPORT_SCHEMA, Any, CLOCK_SAMPLE_DOMAIN, CLOCK_SAMPLE_SCHEMA,
    CUSTODY_RECORD_DOMAIN, CUSTODY_RECORD_SCHEMA, Callable, ClosedValidationError, ConnectionFactory,
    CustodyClockError, CustodyConflictError, CustodyRecord, CustodyReplayError, CustodyRevokedError,
    CustodyRollbackError, CustodySignatureError, CustodyTamperError, CustodyTerminalStateError,
    DEFAULT_CLOCK_MAX_AGE_SECONDS, DENIED_AUTHORITY, FINAL_STATE, Final, HMAC_ALGORITHM,
    MAXIMUM_AGE_SECONDS, MAXIMUM_CLOCK_UNCERTAINTY_MS, MAX_JCS_SAFE_INT, MIN_SYNTHETIC_KEY_BYTES,
    Mapping, Path, PinnedKey, PrivateCustodyError, RECEIPT_DOMAIN, RECEIPT_SCHEMA, SCHEMA_VERSION,
    Sequence, SyntheticKeyring, TERMINAL_STATES, VerifiedClockSample, VerifiedReceipt, _CUSTODY_ID_RE,
    _GUARD_MARKERS, _HIST_MATCH_COLS, _KEY_ID_RE, _NONCE_RE, _REPLAY_TABLES, _REVOKED_ITEM_RE,
    _ROW_MAC_DOMAIN, _SHA_RE, _SQLITE_PRAGMAS, _check_reason, _check_window_fresh, _const_eq, _digest,
    _hmac_sha256, _match, _parse_us, _require_keyring, _sqlite3, _strict_object, _utc_timestamp,
    _verify_receipt_core, canonicalize_jcs, coerce_nofollow_path_str, datetime, hashlib,
    issue_clock_sample, issue_receipt, loads_strict_json, private_contract, sign_envelope, threading,
    validate_dir_nofollow, verify_clock_sample, verify_custody_record, verify_envelope,
)

def verify_receipt(
    receipt: Any, keyring: SyntheticKeyring, *, clock_sample: Mapping[str, Any], expected_kind: str | None = None,
    expected_role: str | None = None, expected_key_id: str | None = None, expected_custody_id: str | None = None,
    expected_contract_digest: str | None = None, expected_subject_digest: str | None = None,
    expected_custody_record_digest: str | None = None, min_custody_sequence: int | None = None,
    expected_challenge: str | None = None, custody_store: PrivateCustodyStore | None = None,
    require_current_head: bool = False, allow_non_open: bool = False, consume_nonce: bool = False,
    reject_consumed: bool = False, burn_clock_sample: bool = False,
    check_revocation_items: Sequence[str] = (), revoked_keys: Sequence[str] = (),
) -> VerifiedReceipt:
    """Verify HMAC signature, closed schema, bindings, authenticated time, and optional SQLite custody."""
    if custody_store is not None:
        if (type(custody_store) is not PrivateCustodyStore or custody_store._keyring != keyring
                or (expected_custody_id is not None and custody_store.custody_id != expected_custody_id)):
            raise PrivateCustodyError("custody: custody_store must be PrivateCustodyStore or None")
        return custody_store.verify_bound_receipt(
            receipt, clock_sample, expected_kind=expected_kind, expected_role=expected_role, expected_key_id=expected_key_id,
            expected_contract_digest=expected_contract_digest, expected_subject_digest=expected_subject_digest,
            expected_custody_record_digest=expected_custody_record_digest, min_custody_sequence=min_custody_sequence,
            expected_challenge=expected_challenge, require_current_head=require_current_head, allow_non_open=allow_non_open,
            consume_nonce=consume_nonce, reject_consumed=reject_consumed, burn_clock_sample=burn_clock_sample,
            check_revocation_items=check_revocation_items, extra_revoked_keys=revoked_keys,
        )
    return _verify_receipt_core(
        receipt, keyring, clock_sample, expected_kind=expected_kind, expected_role=expected_role, expected_key_id=expected_key_id,
        expected_custody_id=expected_custody_id, expected_contract_digest=expected_contract_digest,
        expected_subject_digest=expected_subject_digest, expected_custody_record_digest=expected_custody_record_digest,
        min_custody_sequence=min_custody_sequence, expected_challenge=expected_challenge, revoked_keys=revoked_keys,
    )[0]


_S = "CHECK (length({c}) = 71 AND substr({c}, 1, 7) = 'sha256:')"
_M = "CHECK (length({c}) = 76 AND substr({c}, 1, 12) = 'hmac-sha256:')"
_APPEND_ONLY: Final[tuple[tuple[str, str], ...]] = (
    ("custody_meta", "custody_meta_immutable"), ("custody_history", "custody_history_append_only"),
    ("custody_revocation", "custody_revocation_append_only"), ("custody_clock_sample", "custody_clock_sample_append_only"),
    ("custody_receipt_nonce", "custody_receipt_nonce_append_only"), ("custody_revoked_key", "custody_revoked_key_append_only"),
)
_SQLITE_DDL_STMTS: Final[tuple[str, ...]] = (
    f"CREATE TABLE custody_meta (id INTEGER PRIMARY KEY CHECK (id = 1), custody_id TEXT NOT NULL, schema_version INTEGER NOT NULL CHECK (schema_version = 1), custodian_key_id TEXT NOT NULL, custodian_key_pin TEXT NOT NULL {_S.format(c='custodian_key_pin')}, meta_mac TEXT NOT NULL {_M.format(c='meta_mac')}) STRICT",
    f"CREATE TABLE custody_head (contract_digest TEXT PRIMARY KEY {_S.format(c='contract_digest')}, subject_digest TEXT NOT NULL {_S.format(c='subject_digest')}, contract_json TEXT NOT NULL, sequence INTEGER NOT NULL CHECK (sequence >= 1), state TEXT NOT NULL CHECK (state IN ('open', 'stopped', 'terminated')), reference_digest TEXT NOT NULL {_S.format(c='reference_digest')}, record_digest TEXT NOT NULL {_S.format(c='record_digest')}, floor_instant_us INTEGER NOT NULL, floor_lower_us INTEGER NOT NULL CHECK (floor_lower_us <= floor_instant_us), issued_at_us INTEGER NOT NULL, valid_until_us INTEGER NOT NULL CHECK (valid_until_us > issued_at_us), revoked_count INTEGER NOT NULL CHECK (revoked_count >= 0), record_json TEXT NOT NULL, row_mac TEXT NOT NULL {_M.format(c='row_mac')}, FOREIGN KEY ({_HIST_MATCH_COLS}) REFERENCES custody_history ({_HIST_MATCH_COLS}) DEFERRABLE INITIALLY DEFERRED) STRICT",
    f"CREATE TABLE custody_history (contract_digest TEXT NOT NULL REFERENCES custody_head(contract_digest), sequence INTEGER NOT NULL CHECK (sequence >= 1), predecessor_reference_digest TEXT, predecessor_record_digest TEXT, reference_digest TEXT NOT NULL UNIQUE {_S.format(c='reference_digest')}, record_digest TEXT NOT NULL UNIQUE {_S.format(c='record_digest')}, state TEXT NOT NULL CHECK (state IN ('open', 'stopped', 'terminated')), floor_instant_us INTEGER NOT NULL, floor_lower_us INTEGER NOT NULL CHECK (floor_lower_us <= floor_instant_us), clock_sample_digest TEXT NOT NULL {_S.format(c='clock_sample_digest')}, record_json TEXT NOT NULL, row_mac TEXT NOT NULL {_M.format(c='row_mac')}, PRIMARY KEY (contract_digest, sequence), UNIQUE ({_HIST_MATCH_COLS}), CHECK ((sequence = 1 AND predecessor_reference_digest IS NULL AND predecessor_record_digest IS NULL) OR (sequence > 1 AND predecessor_reference_digest IS NOT NULL AND predecessor_record_digest IS NOT NULL))) STRICT",
    f"CREATE TABLE custody_revocation (contract_digest TEXT NOT NULL REFERENCES custody_head(contract_digest), revoked_item TEXT NOT NULL, first_sequence INTEGER NOT NULL CHECK (first_sequence >= 1), clock_sample_digest TEXT NOT NULL {_S.format(c='clock_sample_digest')}, row_mac TEXT NOT NULL {_M.format(c='row_mac')}, PRIMARY KEY (contract_digest, revoked_item)) STRICT",
    f"CREATE TABLE custody_clock_sample (sample_id TEXT PRIMARY KEY, sample_digest TEXT NOT NULL UNIQUE {_S.format(c='sample_digest')}, challenge TEXT UNIQUE, at_us INTEGER NOT NULL, lower_us INTEGER NOT NULL CHECK (lower_us <= at_us), key_id TEXT NOT NULL, sample_json TEXT NOT NULL, row_mac TEXT NOT NULL {_M.format(c='row_mac')}) STRICT",
    f"CREATE TABLE custody_receipt_nonce (receipt_digest TEXT PRIMARY KEY {_S.format(c='receipt_digest')}, receipt_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, receipt_kind TEXT NOT NULL, contract_digest TEXT NOT NULL REFERENCES custody_head(contract_digest), custody_sequence INTEGER NOT NULL CHECK (custody_sequence >= 1), custody_record_digest TEXT NOT NULL {_S.format(c='custody_record_digest')}, clock_sample_digest TEXT NOT NULL {_S.format(c='clock_sample_digest')}, receipt_json TEXT NOT NULL, row_mac TEXT NOT NULL {_M.format(c='row_mac')}) STRICT",
    f"CREATE TABLE custody_revoked_key (key_id TEXT PRIMARY KEY, revoked_at_us INTEGER NOT NULL, clock_sample_digest TEXT NOT NULL {_S.format(c='clock_sample_digest')}, reason TEXT NOT NULL, row_mac TEXT NOT NULL {_M.format(c='row_mac')}) STRICT",
    "CREATE TRIGGER custody_head_insert_guard BEFORE INSERT ON custody_head FOR EACH ROW BEGIN SELECT RAISE(ABORT, 'custody_head_genesis_required') WHERE NEW.sequence <> 1 OR NEW.state <> 'open'; SELECT RAISE(ABORT, 'custody_head_replace_forbidden') WHERE EXISTS (SELECT 1 FROM custody_history WHERE contract_digest = NEW.contract_digest) OR EXISTS (SELECT 1 FROM custody_head WHERE contract_digest = NEW.contract_digest); END",
    "CREATE TRIGGER custody_head_update_guard BEFORE UPDATE ON custody_head FOR EACH ROW WHEN NEW.contract_digest IS NOT OLD.contract_digest OR NEW.subject_digest IS NOT OLD.subject_digest OR NEW.contract_json IS NOT OLD.contract_json OR OLD.state = 'terminated' OR NOT ((OLD.state = 'open' AND NEW.state IN ('open', 'stopped', 'terminated')) OR (OLD.state = 'stopped' AND NEW.state = 'terminated')) OR NEW.sequence <> OLD.sequence + 1 OR NEW.reference_digest = OLD.reference_digest OR NEW.record_digest = OLD.record_digest OR NEW.floor_instant_us < OLD.floor_instant_us OR NEW.floor_lower_us < OLD.floor_lower_us OR NEW.issued_at_us < OLD.issued_at_us OR NEW.revoked_count < OLD.revoked_count OR NOT EXISTS (SELECT 1 FROM custody_history h WHERE h.contract_digest = OLD.contract_digest AND h.sequence = OLD.sequence) BEGIN SELECT RAISE(ABORT, 'custody_head_transition_forbidden'); END",
    "CREATE TRIGGER custody_head_no_delete BEFORE DELETE ON custody_head FOR EACH ROW BEGIN SELECT RAISE(ABORT, 'custody_head_delete_forbidden'); END",
    "CREATE TRIGGER custody_history_chain_guard BEFORE INSERT ON custody_history FOR EACH ROW WHEN NOT EXISTS (SELECT 1 FROM custody_head c WHERE c.contract_digest = NEW.contract_digest AND c.sequence = NEW.sequence AND c.reference_digest = NEW.reference_digest AND c.record_digest = NEW.record_digest AND c.state = NEW.state AND c.floor_instant_us = NEW.floor_instant_us AND c.floor_lower_us = NEW.floor_lower_us AND c.row_mac = NEW.row_mac) OR EXISTS (SELECT 1 FROM custody_history d WHERE d.reference_digest = NEW.reference_digest OR d.record_digest = NEW.record_digest OR (d.contract_digest = NEW.contract_digest AND d.sequence = NEW.sequence)) OR (NEW.sequence > 1 AND NOT EXISTS (SELECT 1 FROM custody_history p WHERE p.contract_digest = NEW.contract_digest AND p.sequence = NEW.sequence - 1 AND p.reference_digest = NEW.predecessor_reference_digest AND p.record_digest = NEW.predecessor_record_digest)) BEGIN SELECT RAISE(ABORT, 'custody_history_chain_broken'); END",
    *(f"CREATE TRIGGER {t}_no_{op.lower()} BEFORE {op} ON {t} FOR EACH ROW BEGIN SELECT RAISE(ABORT, '{m}'); END" for t, m in _APPEND_ONLY for op in ("UPDATE", "DELETE")),
)


def _norm_sql(text: str) -> str:
    return " ".join(text.split()).rstrip("; ")


_EXPECTED_SQLITE_OBJECTS: Final[dict[str, str]] = {stmt.split()[2]: _norm_sql(stmt) for stmt in _SQLITE_DDL_STMTS}


def _mac(key: PinnedKey, custody_id: str, tag: str, *values: Any) -> str:
    raw = hashlib.sha256(canonicalize_jcs([custody_id, tag, list(values)])).digest()
    return f"{HMAC_ALGORITHM}:" + _hmac_sha256(key.secret, _ROW_MAC_DOMAIN + raw).hex()


def _entry_mac(key: PinnedKey, rec: CustodyRecord) -> str:
    ref = rec.reference
    return _mac(key, rec.custody_id, "custody_entry", rec.contract_digest, rec.subject_digest, rec.sequence,
                ref["predecessor"], rec.predecessor_record_digest, rec.reference_digest, rec.record_digest, rec.state,
                rec.time_floor["instant_us"], rec.time_floor["lower_us"], _parse_us(ref["issued_at_utc"], label="i"),
                _parse_us(ref["valid_until_utc"], label="u"), len(rec.revoked), rec.clock_sample_digest)


def _contract_used_items(contract: Mapping[str, Any]) -> set[str]:
    used = {_digest(contract), contract["subject"]["ceremony_digest"], *contract["principals"].values(),
            contract["subject"]["checkpoint_digest"], contract["subject"]["scope_digest"]}
    for entry in contract["transports"].values():
        used.update((entry["descriptor_digest"], entry["credential_ref"]))
    return used


def _resolve_sqlite_path(path: Path | str) -> Path:
    raw = coerce_nofollow_path_str(path, label="custody.path")
    if raw == ":memory:" or raw.startswith("file:") or raw.endswith("/"):
        raise PrivateCustodyError("custody: persistent local SQLite file path required")
    target = Path(raw)
    if target.name in ("", ".", ".."):
        raise PrivateCustodyError("custody: invalid SQLite file name")
    resolved = validate_dir_nofollow(target.parent, label="custody.parent") / target.name
    if resolved.is_symlink():
        raise PrivateCustodyError("custody: symlink SQLite path is forbidden")
    try:
        mode = resolved.lstat().st_mode
    except FileNotFoundError:
        return resolved
    if (mode & 0o170000) != 0o100000:
        raise PrivateCustodyError("custody: SQLite target must be a regular file")
    return resolved


def _quiet(action: Callable[[], Any]) -> None:
    try:
        action()
    except Exception:  # noqa: BLE001
        pass


class PrivateCustodyStore:
    """Independent persistent SQLite custody for H1 ``private_contract`` references (NON-PRODUCTION)."""

    def __init__(
        self, path: Path | str | None = None, *, connect: ConnectionFactory | None = None,
        keyring: SyntheticKeyring, custodian_key_id: str, custody_id: str | None = None,
    ) -> None:
        if (path is None) == (connect is None):
            raise PrivateCustodyError("custody: supply either path or connect")
        self._keyring = _require_keyring(keyring)
        self._custodian = self._keyring.get(custodian_key_id, expected_role="custodian")
        if not self._keyring.keys_for_role("clock"):
            raise CustodySignatureError("custody: keyring must pin at least one clock key")
        if custody_id is not None:
            _match(_CUSTODY_ID_RE, custody_id, err=PrivateCustodyError, label="custody_id")
        self._file_mode = path is not None
        if path is not None:
            resolved = _resolve_sqlite_path(path)
            self._connect: ConnectionFactory = lambda: _sqlite3.connect(str(resolved), timeout=30.0, isolation_level=None)
        else:
            if not callable(connect):
                raise PrivateCustodyError("custody: connect must be callable")
            self._connect = connect
        self._lock = threading.Lock()
        self._custody_id = self._tx(write=True, fn=lambda cur: self._init_or_verify_cur(cur, custody_id))

    @property
    def custody_id(self) -> str:
        return self._custody_id

    def __repr__(self) -> str:
        return f"PrivateCustodyStore(custody_id={self._custody_id!r}, custodian_key_id={self._custodian.key_id!r})"

    def _configure_conn(self, cur: Any) -> None:
        if self._file_mode:
            mode = cur.execute("PRAGMA journal_mode").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                cur.execute("PRAGMA journal_mode = WAL").fetchone()
            cur.execute("PRAGMA synchronous = FULL")
        for pragma in _SQLITE_PRAGMAS:
            cur.execute(f"PRAGMA {pragma} = ON")
            row = cur.execute(f"PRAGMA {pragma}").fetchone()
            if row is None or row[0] != 1:
                raise CustodyTamperError(f"custody: sqlite connection cannot enforce {pragma}")

    def _raise_redacted(self, exc: BaseException) -> None:
        msg = str(exc).lower()
        if any(m in msg for m in _GUARD_MARKERS):
            raise CustodyTamperError("custody: database guard blocked invalid mutation") from None
        if "unique constraint" in msg:
            if any(tbl in msg for tbl in _REPLAY_TABLES):
                raise CustodyReplayError("custody: duplicate clock sample or receipt nonce") from None
            raise CustodyConflictError("custody: concurrent modification conflict") from None
        raise PrivateCustodyError(f"custody: storage operation failed ({type(exc).__name__})") from None

    def _tx(self, *, write: bool, fn: Callable[[Any], Any]) -> Any:
        with self._lock:
            try:
                conn = self._connect()
            except Exception as exc:  # noqa: BLE001 - redact paths/driver text
                raise PrivateCustodyError(f"custody: connection failed ({type(exc).__name__})") from None
            try:
                cur = conn.cursor()
                try:
                    self._configure_conn(cur)
                    cur.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    try:
                        out = fn(cur)
                        cur.execute("COMMIT")
                        return out
                    except BaseException:
                        _quiet(lambda: cur.execute("ROLLBACK"))
                        raise
                finally:
                    _quiet(cur.close)
            except PrivateCustodyError:
                raise
            except Exception as exc:  # noqa: BLE001
                self._raise_redacted(exc)
            finally:
                _quiet(conn.close)

    def _verify_schema_and_meta(self, cur: Any, expected_id: str | None) -> str:
        rows = cur.execute("SELECT name, sql FROM sqlite_master WHERE type IN ('table','trigger','index') AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'").fetchall()
        if {r[0]: _norm_sql(r[1]) for r in rows} != _EXPECTED_SQLITE_OBJECTS:
            raise CustodyTamperError("custody: partial or tampered sqlite schema")
        mrows = cur.execute("SELECT id, custody_id, schema_version, custodian_key_id, custodian_key_pin, meta_mac FROM custody_meta").fetchall()
        if len(mrows) != 1:
            raise CustodyTamperError("custody: missing or duplicated metadata")
        rid, cid, ver, kid, pin, mac = mrows[0]
        if rid != 1 or ver != SCHEMA_VERSION or _CUSTODY_ID_RE.fullmatch(str(cid)) is None:
            raise CustodyTamperError("custody: tampered metadata fields")
        if expected_id is not None and cid != expected_id:
            raise CustodyConflictError("custody: custody_id disagrees with existing database")
        if kid != self._custodian.key_id or not _const_eq(pin.encode("ascii"), self._custodian.pin_digest.encode("ascii")):
            raise CustodySignatureError("custody: externally pinned custodian key does not match database")
        if not _const_eq(mac.encode("ascii"), _mac(self._custodian, cid, "custody_meta", 1, cid, SCHEMA_VERSION, kid, pin).encode("ascii")):
            raise CustodyTamperError("custody: metadata MAC verification failed")
        return cid

    def _init_or_verify_cur(self, cur: Any, requested_id: str | None) -> str:
        if not cur.execute("SELECT 1 FROM sqlite_master WHERE type IN ('table','trigger','index') AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'").fetchone():
            for stmt in _SQLITE_DDL_STMTS:
                cur.execute(stmt)
            cid = f"custody:synthetic-{self._custodian.pin_digest[7:23]}" if requested_id is None else requested_id
            mac = _mac(self._custodian, cid, "custody_meta", 1, cid, SCHEMA_VERSION, self._custodian.key_id, self._custodian.pin_digest)
            cur.execute("INSERT INTO custody_meta VALUES (1, ?, ?, ?, ?, ?)", (cid, SCHEMA_VERSION, self._custodian.key_id, self._custodian.pin_digest, mac))
            return self._verify_schema_and_meta(cur, cid)
        return self._verify_schema_and_meta(cur, requested_id)

    def _guard_cur(self, cur: Any) -> frozenset[str]:
        self._verify_schema_and_meta(cur, self._custody_id)
        out = []
        for kid, at_us, clk_dig, reason, mac in cur.execute("SELECT * FROM custody_revoked_key").fetchall():
            expected = _mac(self._custodian, self._custody_id, "custody_revoked_key", kid, at_us, clk_dig, reason)
            if _KEY_ID_RE.fullmatch(str(kid)) is None or not _const_eq(str(mac).encode("ascii"), expected.encode("ascii")):
                raise CustodyTamperError("custody: revoked key table failed MAC verification")
            out.append(kid)
        return frozenset(out)

    def _verify_history_row(self, row: tuple[Any, ...], prev: CustodyRecord | None, seq: int) -> CustodyRecord:
        cdig, rseq, pred_ref, pred_rec, rdig, rec_dig, state, f_inst, f_low, clk_dig, text, mac = row
        try:
            rec = verify_custody_record(loads_strict_json(text.encode("utf-8")), self._keyring, expected_custody_id=self._custody_id,
                                        expected_contract_digest=cdig, expected_key_id=self._custodian.key_id)
        except PrivateCustodyError:
            raise CustodyTamperError("custody: stored custody record failed HMAC verification") from None
        if canonicalize_jcs(rec.envelope).decode("utf-8") != text or (rseq, pred_ref, pred_rec, rdig, rec_dig, state, f_inst, f_low, clk_dig) != (
            seq, rec.reference["predecessor"], rec.predecessor_record_digest, rec.reference_digest, rec.record_digest,
            rec.state, rec.time_floor["instant_us"], rec.time_floor["lower_us"], rec.clock_sample_digest,
        ) or not _const_eq(mac.encode("ascii"), _entry_mac(self._custodian, rec).encode("ascii")):
            raise CustodyTamperError("custody: history row columns or MAC tampered")
        if prev is not None and (
            pred_ref != prev.reference_digest or pred_rec != prev.record_digest or not (set(prev.revoked) <= set(rec.revoked))
            or private_contract.STATES.index(prev.state) > private_contract.STATES.index(rec.state)
            or f_inst < prev.time_floor["instant_us"] or f_low < prev.time_floor["lower_us"]
            or _parse_us(rec.reference["issued_at_utc"], label="i") < _parse_us(prev.reference["issued_at_utc"], label="i")
        ):
            raise CustodyTamperError("custody: stored history chain invariant violated")
        return rec

    def _read_chain_cur(self, cur: Any, cdig: str) -> tuple[dict[str, Any] | None, tuple[CustodyRecord, ...]]:
        head_row = cur.execute("SELECT * FROM custody_head WHERE contract_digest = ?", (cdig,)).fetchone()
        hist_rows = cur.execute("SELECT * FROM custody_history WHERE contract_digest = ? ORDER BY sequence ASC", (cdig,)).fetchall()
        rev_rows = cur.execute("SELECT revoked_item, first_sequence, clock_sample_digest, row_mac FROM custody_revocation WHERE contract_digest = ?", (cdig,)).fetchall()
        if head_row is None:
            if hist_rows or rev_rows:
                raise CustodyTamperError("custody: orphan history or revocation rows without head")
            return None, ()
        if not hist_rows:
            raise CustodyTamperError("custody: head exists without history")
        chain: list[CustodyRecord] = []
        for idx, row in enumerate(hist_rows, start=1):
            chain.append(self._verify_history_row(tuple(row), chain[-1] if chain else None, idx))
        tail = chain[-1]
        contract = _strict_object(loads_strict_json(head_row[2].encode("utf-8")), err=CustodyTamperError, label="contract")
        if canonicalize_jcs(contract).decode("utf-8") != head_row[2] or _digest(contract) != cdig or _digest(contract["subject"]) != head_row[1]:
            raise CustodyTamperError("custody: stored contract_json or subject_digest tampered")
        expected_head = (
            tail.contract_digest, tail.subject_digest, head_row[2], tail.sequence, tail.state, tail.reference_digest,
            tail.record_digest, tail.time_floor["instant_us"], tail.time_floor["lower_us"],
            _parse_us(tail.reference["issued_at_utc"], label="i"), _parse_us(tail.reference["valid_until_utc"], label="u"),
            len(tail.revoked), canonicalize_jcs(tail.envelope).decode("utf-8"), _entry_mac(self._custodian, tail),
        )
        if tuple(head_row) != expected_head:
            raise CustodyTamperError("custody: head row diverges from verified history tail")
        seen = set()
        for item, fseq, clk_dig, mac in rev_rows:
            if not (1 <= fseq <= tail.sequence) or not _const_eq(mac.encode("ascii"), _mac(self._custodian, self._custody_id, "custody_revocation", cdig, item, fseq, clk_dig).encode("ascii")):
                raise CustodyTamperError("custody: revocation row failed MAC verification")
            seen.add(item)
        if seen != set(tail.revoked):
            raise CustodyTamperError("custody: revocation table diverges from custody head")
        return contract, tuple(chain)

    def _clock_is_burned_cur(self, cur: Any, clock: VerifiedClockSample) -> bool:
        return (cur.execute("SELECT 1 FROM custody_clock_sample WHERE sample_id = ? OR sample_digest = ?", (clock.sample_id, clock.sample_digest)).fetchone() is not None
                or (clock.challenge is not None and cur.execute("SELECT 1 FROM custody_clock_sample WHERE challenge = ?", (clock.challenge,)).fetchone() is not None))

    def _burn_clock_cur(self, cur: Any, clock: VerifiedClockSample) -> None:
        if self._clock_is_burned_cur(cur, clock):
            raise CustodyReplayError("custody: clock sample or challenge already consumed")
        mac = _mac(self._custodian, self._custody_id, "custody_clock_sample", clock.sample_id, clock.sample_digest, clock.challenge, clock.at_us, clock.lower_us, clock.key_id)
        cur.execute("INSERT INTO custody_clock_sample VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            clock.sample_id, clock.sample_digest, clock.challenge, clock.at_us, clock.lower_us, clock.key_id,
            canonicalize_jcs(clock.envelope).decode("utf-8"), mac,
        ))

    def _sign_record(self, *, cdig: str, sdig: str, pred_rec: str | None, ref: dict[str, Any], clock: VerifiedClockSample, reason: str) -> CustodyRecord:
        signed = sign_envelope({
            "$schema": CUSTODY_RECORD_SCHEMA, "custody_id": self._custody_id, "contract_digest": cdig, "subject_digest": sdig,
            "sequence": ref["sequence"], "predecessor_record_digest": pred_rec, "reference_digest": _digest(ref),
            "reference": ref, "clock_sample_digest": clock.sample_digest, "recorded_at_utc": clock.at,
            "recorded_uncertainty_ms": clock.uncertainty_ms, "reason": reason,
        }, self._keyring, key_id=self._custodian.key_id, role="custodian", domain=CUSTODY_RECORD_DOMAIN)
        return verify_custody_record(signed, self._keyring, expected_custody_id=self._custody_id,
                                     expected_contract_digest=cdig, expected_key_id=self._custodian.key_id)

    def verify_schema(self) -> None:
        """Fail closed unless every SQLite table, trigger, and custodian metadata pin verifies."""
        self._tx(write=False, fn=self._guard_cur)

    def verify_integrity(self, contract_digest: str | None = None) -> None:
        """Audit schema, metadata, revoked keys, clock samples, receipts, and contract history chains."""
        if contract_digest is not None:
            _match(_SHA_RE, contract_digest, err=PrivateCustodyError, label="contract_digest")

        def work(cur: Any) -> None:
            self._guard_cur(cur)
            targets = [contract_digest] if contract_digest is not None else [r[0] for r in cur.execute(
                "SELECT contract_digest FROM custody_head UNION SELECT contract_digest FROM custody_history UNION SELECT contract_digest FROM custody_revocation ORDER BY 1"
            ).fetchall()]
            for cdig in targets:
                self._read_chain_cur(cur, cdig)
            for sid, sdig, ch, at_us, low_us, kid, text, mac in cur.execute("SELECT * FROM custody_clock_sample").fetchall():
                if not _const_eq(mac.encode("ascii"), _mac(self._custodian, self._custody_id, "custody_clock_sample", sid, sdig, ch, at_us, low_us, kid).encode("ascii")) or _digest(loads_strict_json(text.encode("utf-8"))) != sdig:
                    raise CustodyTamperError("custody: clock sample table tampered")
            for rdig, rid, nonce, kind, cdig, seq, crdig, clk_dig, text, mac in cur.execute("SELECT * FROM custody_receipt_nonce").fetchall():
                if (not _const_eq(mac.encode("ascii"), _mac(self._custodian, self._custody_id, "custody_receipt_nonce", rdig, rid, nonce, kind, cdig, seq, crdig, clk_dig).encode("ascii"))
                        or _digest(loads_strict_json(text.encode("utf-8"))) != rdig
                        or cur.execute("SELECT 1 FROM custody_head WHERE contract_digest = ?", (cdig,)).fetchone() is None):
                    raise CustodyTamperError("custody: receipt nonce table tampered")

        self._tx(write=False, fn=work)

    def enroll(
        self, contract: Mapping[str, Any], subject: Mapping[str, Any], clock_sample: Mapping[str, Any], *,
        valid_until_utc: str, expected_challenge: str | None = None, reason: str = "initial_enrollment",
    ) -> CustodyRecord:
        """Enroll an H1 private contract once at sequence 1 in state ``open``."""
        checked_reason = _check_reason(reason)
        contract_doc, subject_doc = _strict_object(contract, label="contract"), _strict_object(subject, label="subject")
        cdig, sdig = _digest(contract_doc), _digest(subject_doc)
        clock = verify_clock_sample(clock_sample, self._keyring, expected_challenge=expected_challenge)
        ref = {"$schema": private_contract.REFERENCE, "contract_digest": cdig, "sequence": 1, "predecessor": None,
               "state": "open", "time_floor": {"instant_us": clock.at_us, "lower_us": clock.lower_us},
               "revoked": [], "issued_at_utc": _utc_timestamp(clock.lower_us), "valid_until_utc": valid_until_utc}
        h1 = private_contract.assess(contract_doc, ref, ref, subject_doc, at=clock.at, uncertainty_ms=clock.uncertainty_ms)
        if h1["preparation"] != "PASS":
            if "EXPIRED" in (h1["checks"].get("clock"), h1["checks"].get("reference")):
                raise CustodyClockError("custody: contract or initial reference validity window expired")
            raise PrivateCustodyError("custody: H1 private_contract preparation checks failed")
        rec = self._sign_record(cdig=cdig, sdig=sdig, pred_rec=None, ref=ref, clock=clock, reason=checked_reason)
        return self._tx(write=True, fn=lambda cur: self._enroll_cur(cur, contract_doc, rec, clock))

    def _enroll_cur(self, cur: Any, contract_doc: dict[str, Any], rec: CustodyRecord, clock: VerifiedClockSample) -> CustodyRecord:
        if clock.key_id in self._guard_cur(cur):
            raise CustodyRevokedError("custody: clock signer key is revoked")
        if cur.execute("SELECT 1 FROM custody_head WHERE contract_digest = ?", (rec.contract_digest,)).fetchone() is not None:
            raise CustodyConflictError("custody: contract already enrolled")
        rec_text, mac = canonicalize_jcs(rec.envelope).decode("utf-8"), _entry_mac(self._custodian, rec)
        cur.execute("INSERT INTO custody_head VALUES (?, ?, ?, 1, 'open', ?, ?, ?, ?, ?, ?, 0, ?, ?)", (
            rec.contract_digest, rec.subject_digest, canonicalize_jcs(contract_doc).decode("utf-8"), rec.reference_digest,
            rec.record_digest, rec.time_floor["instant_us"], rec.time_floor["lower_us"],
            _parse_us(rec.reference["issued_at_utc"], label="i"), _parse_us(rec.reference["valid_until_utc"], label="u"), rec_text, mac,
        ))
        cur.execute("INSERT INTO custody_history VALUES (?, 1, NULL, NULL, ?, ?, 'open', ?, ?, ?, ?, ?)", (
            rec.contract_digest, rec.reference_digest, rec.record_digest, rec.time_floor["instant_us"],
            rec.time_floor["lower_us"], rec.clock_sample_digest, rec_text, mac,
        ))
        self._burn_clock_cur(cur, clock)
        if self._read_chain_cur(cur, rec.contract_digest)[1][-1] != rec:
            raise CustodyTamperError("custody: enrolled record readback mismatch")
        return rec

    def _validate_items(self, items: Sequence[str]) -> tuple[str, ...]:
        if isinstance(items, (str, bytes)) or not isinstance(items, Sequence):
            raise PrivateCustodyError("custody: revocation items must be a sequence")
        return tuple(_match(_REVOKED_ITEM_RE, item, err=PrivateCustodyError, label="revoked_item") for item in items)

    def advance(
        self, contract_digest: str, clock_sample: Mapping[str, Any], *, expected_sequence: int,
        expected_reference_digest: str, valid_until_utc: str | None = None, add_revoked: Sequence[str] = (),
        state: str | None = None, expected_challenge: str | None = None, reason: str = "advance",
    ) -> CustodyRecord:
        """Linearizable CAS sequence advance ``N -> N + 1`` preserving monotone revocations, state, and clock floor."""
        cdig = _match(_SHA_RE, contract_digest, err=PrivateCustodyError, label="contract_digest")
        if type(expected_sequence) is not int or expected_sequence < 1:
            raise PrivateCustodyError("custody: expected_sequence must be positive int")
        exp_ref = _match(_SHA_RE, expected_reference_digest, err=PrivateCustodyError, label="expected_reference_digest")
        if state is not None and state not in private_contract.STATES:
            raise PrivateCustodyError("custody: invalid target state")
        checked_rev, checked_reason = self._validate_items(add_revoked), _check_reason(reason)
        clock = verify_clock_sample(clock_sample, self._keyring, expected_challenge=expected_challenge)
        return self._tx(write=True, fn=lambda cur: self._advance_cur(cur, cdig, clock, expected_sequence, exp_ref, valid_until_utc, checked_rev, state, checked_reason))

    def _next_reference(
        self, tail: CustodyRecord, clock: VerifiedClockSample, valid_until_utc: str | None,
        add_revoked: tuple[str, ...], target_state: str | None,
    ) -> tuple[dict[str, Any], tuple[str, ...]]:
        if tail.state == FINAL_STATE:
            raise CustodyTerminalStateError("custody: terminated contract is permanently frozen")
        next_state = tail.state if target_state is None else target_state
        if not ((tail.state == "open" and next_state in ("open", "stopped", "terminated")) or (tail.state == "stopped" and next_state == "terminated")):
            raise CustodyTerminalStateError("custody: state transition forbidden from terminal state")
        if clock.at_us < tail.time_floor["instant_us"] or clock.lower_us < tail.time_floor["lower_us"] or clock.lower_us < _parse_us(tail.reference["issued_at_utc"], label="i"):
            raise CustodyClockError("custody: authenticated clock regressed below durable time floor")
        issued_us = clock.lower_us
        if valid_until_utc is not None:
            if _parse_us(valid_until_utc, label="valid_until_utc") <= issued_us:
                raise CustodyClockError("custody: valid_until_utc must follow issued_at_utc")
            until_str = valid_until_utc
        else:
            prev_u = tail.reference["valid_until_utc"]
            until_str = prev_u if _parse_us(prev_u, label="u") > issued_us else _utc_timestamp(issued_us + 1_000_000)
        existing = set(tail.revoked)
        ref = {"$schema": private_contract.REFERENCE, "contract_digest": tail.contract_digest, "sequence": tail.sequence + 1,
               "predecessor": tail.reference_digest, "state": next_state, "time_floor": {"instant_us": clock.at_us, "lower_us": clock.lower_us},
               "revoked": sorted(existing | set(add_revoked)), "issued_at_utc": _utc_timestamp(issued_us), "valid_until_utc": until_str}
        private_contract._valid_reference(ref)
        return ref, tuple(sorted(set(add_revoked) - existing))

    def _advance_cur(
        self, cur: Any, cdig: str, clock: VerifiedClockSample, expected_seq: int, expected_ref: str,
        valid_until_utc: str | None, add_revoked: tuple[str, ...], state: str | None, reason: str,
    ) -> CustodyRecord:
        if clock.key_id in self._guard_cur(cur):
            raise CustodyRevokedError("custody: clock signer key is revoked")
        _, chain = self._read_chain_cur(cur, cdig)
        if not chain:
            raise CustodyConflictError("custody: contract is not enrolled")
        tail = chain[-1]
        if expected_seq < tail.sequence:
            raise CustodyRollbackError("custody: expected_sequence is behind durable head")
        if expected_seq > tail.sequence or expected_ref != tail.reference_digest:
            raise CustodyConflictError("custody: expected sequence or reference_digest mismatch")
        ref, added_rev = self._next_reference(tail, clock, valid_until_utc, add_revoked, state)
        rec = self._sign_record(cdig=cdig, sdig=tail.subject_digest, pred_rec=tail.record_digest, ref=ref, clock=clock, reason=reason)
        rec_text, mac = canonicalize_jcs(rec.envelope).decode("utf-8"), _entry_mac(self._custodian, rec)
        cur.execute(
            "UPDATE custody_head SET sequence=?, state=?, reference_digest=?, record_digest=?, floor_instant_us=?, "
            "floor_lower_us=?, issued_at_us=?, valid_until_us=?, revoked_count=?, record_json=?, row_mac=? "
            "WHERE contract_digest=? AND sequence=? AND reference_digest=?",
            (rec.sequence, rec.state, rec.reference_digest, rec.record_digest, rec.time_floor["instant_us"],
             rec.time_floor["lower_us"], _parse_us(ref["issued_at_utc"], label="i"), _parse_us(ref["valid_until_utc"], label="u"),
             len(rec.revoked), rec_text, mac, cdig, tail.sequence, tail.reference_digest),
        )
        if cur.rowcount != 1:
            raise CustodyConflictError("custody: concurrent modification lost CAS")
        cur.execute("INSERT INTO custody_history VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            cdig, rec.sequence, tail.reference_digest, tail.record_digest, rec.reference_digest, rec.record_digest,
            rec.state, rec.time_floor["instant_us"], rec.time_floor["lower_us"], rec.clock_sample_digest, rec_text, mac,
        ))
        for item in added_rev:
            cur.execute("INSERT INTO custody_revocation VALUES (?, ?, ?, ?, ?)", (
                cdig, item, rec.sequence, clock.sample_digest, _mac(self._custodian, self._custody_id, "custody_revocation", cdig, item, rec.sequence, clock.sample_digest),
            ))
        self._burn_clock_cur(cur, clock)
        if self._read_chain_cur(cur, cdig)[1][-1] != rec:
            raise CustodyTamperError("custody: advanced record readback mismatch")
        return rec

    def refresh(self, contract_digest: str, clock_sample: Mapping[str, Any], *, expected_sequence: int,
                expected_reference_digest: str, valid_until_utc: str, expected_challenge: str | None = None, reason: str = "refresh") -> CustodyRecord:
        clock = verify_clock_sample(clock_sample, self._keyring, expected_challenge=expected_challenge)
        _check_window_fresh(_utc_timestamp(clock.lower_us), valid_until_utc, clock)
        return self.advance(contract_digest, clock_sample, expected_sequence=expected_sequence, expected_reference_digest=expected_reference_digest,
                            valid_until_utc=valid_until_utc, state="open", expected_challenge=expected_challenge, reason=reason)

    def revoke(self, contract_digest: str, items: Sequence[str], clock_sample: Mapping[str, Any], *, expected_sequence: int,
               expected_reference_digest: str, valid_until_utc: str | None = None, expected_challenge: str | None = None, reason: str = "revocation") -> CustodyRecord:
        checked = self._validate_items(items)
        if not checked:
            raise PrivateCustodyError("custody: revoke requires at least one item")
        return self.advance(contract_digest, clock_sample, expected_sequence=expected_sequence, expected_reference_digest=expected_reference_digest,
                            valid_until_utc=valid_until_utc, add_revoked=checked, expected_challenge=expected_challenge, reason=reason)

    def stop(self, contract_digest: str, clock_sample: Mapping[str, Any], *, expected_sequence: int, expected_reference_digest: str,
             add_revoked: Sequence[str] = (), expected_challenge: str | None = None, reason: str = "stop") -> CustodyRecord:
        return self.advance(contract_digest, clock_sample, expected_sequence=expected_sequence, expected_reference_digest=expected_reference_digest,
                            add_revoked=add_revoked, state="stopped", expected_challenge=expected_challenge, reason=reason)

    def terminate(self, contract_digest: str, clock_sample: Mapping[str, Any], *, expected_sequence: int, expected_reference_digest: str,
                  add_revoked: Sequence[str] = (), expected_challenge: str | None = None, reason: str = "terminate") -> CustodyRecord:
        return self.advance(contract_digest, clock_sample, expected_sequence=expected_sequence, expected_reference_digest=expected_reference_digest,
                            add_revoked=add_revoked, state="terminated", expected_challenge=expected_challenge, reason=reason)

    def revoke_key(self, key_id: str, clock_sample: Mapping[str, Any], *, expected_challenge: str | None = None, reason: str = "key_revocation") -> dict[str, Any]:
        """Durably revoke a synthetic HMAC key (clock or B/C/D role key)."""
        kid = _match(_KEY_ID_RE, key_id, err=CustodySignatureError, label="key_id")
        if kid == self._custodian.key_id:
            raise CustodyConflictError("custody: cannot revoke active store custodian key")
        checked_reason = _check_reason(reason)
        clock = verify_clock_sample(clock_sample, self._keyring, expected_challenge=expected_challenge)

        def work(cur: Any) -> dict[str, Any]:
            revoked = self._guard_cur(cur)
            if clock.key_id in revoked:
                raise CustodyRevokedError("custody: clock signer key is revoked")
            if kid in revoked:
                raise CustodyConflictError("custody: synthetic key already revoked")
            mac = _mac(self._custodian, self._custody_id, "custody_revoked_key", kid, clock.at_us, clock.sample_digest, checked_reason)
            cur.execute("INSERT INTO custody_revoked_key VALUES (?, ?, ?, ?, ?)", (kid, clock.at_us, clock.sample_digest, checked_reason, mac))
            self._burn_clock_cur(cur, clock)
            return {"key_id": kid, "revoked_at_us": clock.at_us, "clock_sample_digest": clock.sample_digest}

        return self._tx(write=True, fn=work)

    def read_head(self, contract_digest: str) -> CustodyRecord | None:
        cdig = _match(_SHA_RE, contract_digest, err=PrivateCustodyError, label="contract_digest")
        return self._tx(write=False, fn=lambda cur: (self._guard_cur(cur), self._read_chain_cur(cur, cdig)[1])[1][-1:] or [None])[0]

    def read_history(self, contract_digest: str) -> tuple[CustodyRecord, ...]:
        cdig = _match(_SHA_RE, contract_digest, err=PrivateCustodyError, label="contract_digest")
        return self._tx(write=False, fn=lambda cur: (self._guard_cur(cur), self._read_chain_cur(cur, cdig)[1])[1])

    def revoked_keys(self) -> frozenset[str]:
        return self._tx(write=False, fn=self._guard_cur)

    def verify_pin(self, pinned_record: Mapping[str, Any]) -> CustodyRecord:
        """Verify an externally pinned custody record against durable SQLite (anti-DB-rollback)."""
        def work(cur: Any) -> CustodyRecord:
            revoked = self._guard_cur(cur)
            pin = verify_custody_record(pinned_record, self._keyring, expected_custody_id=self._custody_id,
                                        expected_key_id=self._custodian.key_id, revoked_keys=tuple(revoked))
            _, chain = self._read_chain_cur(cur, pin.contract_digest)
            if not chain or chain[-1].sequence < pin.sequence or chain[pin.sequence - 1].record_digest != pin.record_digest:
                raise CustodyRollbackError("custody: database rolled back or forked from externally pinned record")
            return chain[-1]

        return self._tx(write=False, fn=work)

    def _report(self, checks: dict[str, str], extras: dict[str, Any]) -> dict[str, Any]:
        blockers = [k for k, v in checks.items() if v != "PASS"]
        return {"schema": ASSESSMENT_REPORT_SCHEMA, "scope": "offline_private_custody", "custody_id": self._custody_id,
                "checks": checks, "preparation": "BLOCKED" if blockers else "PASS", "blockers": blockers,
                "next_actions": {k: ACTIONS[k] for k in blockers}, "status": "BLOCKED", "operational": "BLOCKED",
                **DENIED_AUTHORITY, **extras}

    def assess(
        self, contract: Any, subject: Any, clock_sample: Any, *, presented_reference: Any = None,
        presented_record: Any = None, pinned_record: Any = None, expected_challenge: str | None = None,
        require_fresh_clock: bool = False, issue_assessment_receipt: bool = False,
        receipt_nonce: str | None = None, receipt_valid_until_utc: str | None = None,
    ) -> dict[str, Any]:
        """Verify H1 ``private_contract`` against durable SQLite custody and an authenticated clock sample."""
        checks = dict.fromkeys(("authenticated_clock", "custody", *private_contract.ACTIONS), "NOT_EVALUATED")
        extras: dict[str, Any] = {}
        try:
            state = self._assess_tx(contract, subject, clock_sample, presented_reference, presented_record,
                                    pinned_record, expected_challenge, require_fresh_clock, checks, extras)
        except CustodyTamperError:
            checks["custody"] = "TAMPERED"
            return self._report(checks, extras)
        except PrivateCustodyError:
            checks["custody"] = "BLOCKED" if checks["custody"] == "NOT_EVALUATED" else checks["custody"]
            return self._report(checks, extras)
        if state is not None and issue_assessment_receipt and all(v == "PASS" for v in checks.values()):
            retained, clock = state
            try:
                if extras.get("reference_digest") != retained.reference_digest:
                    raise CustodyConflictError("custody: uncommitted reference cannot anchor assessment receipt")
                extras["receipt"] = issue_receipt(
                    self._keyring, key_id=self._custodian.key_id, role="custodian", receipt_kind="custody_assessment",
                    custody_record=retained.envelope, clock_sample=clock.envelope, nonce=receipt_nonce or "",
                    valid_until_utc=receipt_valid_until_utc or "",
                    payload={"preparation": "PASS", "contract_digest": retained.contract_digest,
                             "reference_digest": retained.reference_digest, "record_digest": retained.record_digest, "sequence": retained.sequence},
                )
            except PrivateCustodyError:
                checks["custody"] = "BLOCKED"
        return self._report(checks, extras)

    def _assess_tx(
        self, contract: Any, subject: Any, clock_sample: Any, presented_ref: Any, presented_rec: Any,
        pinned_rec: Any, expected_challenge: str | None, require_fresh_clock: bool, checks: dict[str, str], extras: dict[str, Any],
    ) -> tuple[CustodyRecord, VerifiedClockSample] | None:
        def work(cur: Any) -> tuple[frozenset[str], VerifiedClockSample | None, tuple[CustodyRecord, ...], str | None]:
            revoked = self._guard_cur(cur)
            if clock_sample is None:
                checks["authenticated_clock"] = "MISSING"
                return revoked, None, (), None
            try:
                clock = verify_clock_sample(clock_sample, self._keyring, expected_challenge=expected_challenge, revoked_keys=tuple(revoked))
            except CustodyRevokedError:
                checks["authenticated_clock"] = "REVOKED"
                return revoked, None, (), None
            except PrivateCustodyError:
                checks["authenticated_clock"] = "BLOCKED"
                return revoked, None, (), None
            if (expected_challenge is not None or require_fresh_clock) and self._clock_is_burned_cur(cur, clock):
                checks["authenticated_clock"] = "REPLAY"
                return revoked, None, (), None
            checks["authenticated_clock"] = "PASS"
            extras.update(at=clock.at, uncertainty_ms=clock.uncertainty_ms, clock_sample_digest=clock.sample_digest)
            try:
                cdig = _digest(_strict_object(contract)) if isinstance(contract, Mapping) else None
            except PrivateCustodyError:
                cdig = None
            return revoked, clock, self._read_chain_cur(cur, cdig)[1] if cdig is not None else (), cdig

        revoked, clock, chain, cdig = self._tx(write=False, fn=work)
        if clock is None:
            return None
        return self._assess_h1(chain, cdig, pinned_rec, presented_ref, presented_rec, revoked, checks, extras, contract, subject, clock)

    def _assess_h1(
        self, chain: tuple[CustodyRecord, ...], cdig: str | None, pinned_rec: Any, presented_ref: Any, presented_rec: Any,
        revoked: frozenset[str], checks: dict[str, str], extras: dict[str, Any], contract: Any, subject: Any, clock: VerifiedClockSample,
    ) -> tuple[CustodyRecord, VerifiedClockSample] | None:
        if pinned_rec is not None:
            try:
                pin = verify_custody_record(pinned_rec, self._keyring, expected_custody_id=self._custody_id,
                                            expected_contract_digest=cdig, expected_key_id=self._custodian.key_id, revoked_keys=tuple(revoked))
            except PrivateCustodyError:
                checks["custody"] = "BLOCKED"
                return None
            if not chain or chain[-1].sequence < pin.sequence or chain[pin.sequence - 1].record_digest != pin.record_digest:
                checks["custody"] = "ROLLBACK"
                return None
        if not chain:
            checks["custody"] = "MISSING"
            checks.update(private_contract.assess(contract, None, None, subject, at=clock.at, uncertainty_ms=clock.uncertainty_ms)["checks"])
            return None
        retained = chain[-1]
        if presented_ref is not None and presented_rec is not None:
            checks["custody"] = "BLOCKED"
            return None
        if presented_rec is not None:
            try:
                current_ref = verify_custody_record(
                    presented_rec, self._keyring, expected_custody_id=self._custody_id,
                    expected_contract_digest=retained.contract_digest, expected_key_id=self._custodian.key_id, revoked_keys=tuple(revoked),
                ).reference
            except PrivateCustodyError:
                checks["custody"] = "BLOCKED"
                return None
        else:
            current_ref = retained.reference if presented_ref is None else presented_ref
        h1 = private_contract.assess(contract, current_ref, retained.reference, subject, at=clock.at, uncertainty_ms=clock.uncertainty_ms)
        checks.update(h1["checks"], custody="PASS")
        extras.update(sequence=retained.sequence, retained_reference_digest=retained.reference_digest, retained_record_digest=retained.record_digest)
        if "retain_digest" in h1:
            extras["retain_digest"] = h1["retain_digest"]
        if not h1["blockers"]:
            extras.update(contract_digest=h1["contract_digest"], reference_digest=h1["reference_digest"], record_digest=retained.record_digest)
        return retained, clock

    def issue_bound_receipt(
        self, contract_digest: str, clock_sample: Mapping[str, Any], *, key_id: str, role: str, receipt_kind: str,
        nonce: str, valid_until_utc: str, payload: Mapping[str, Any], receipt_id: str | None = None, allow_non_open: bool = False,
    ) -> dict[str, Any]:
        """Issue an authenticated receipt bound to the verified durable head of ``contract_digest``."""
        cdig = _match(_SHA_RE, contract_digest, err=PrivateCustodyError, label="contract_digest")

        def work(cur: Any) -> dict:
            revoked = self._guard_cur(cur)
            contract, chain = self._read_chain_cur(cur, cdig)
            if not chain:
                raise CustodyConflictError("custody: contract is not enrolled")
            head = chain[-1]
            if _contract_used_items(contract) & set(head.revoked):
                raise CustodyRevokedError("custody: revoked reference")
            clock = verify_clock_sample(clock_sample, self._keyring, revoked_keys=tuple(revoked))
            _check_window_fresh(contract["issued_at_utc"], contract["valid_until_utc"], clock)
            _check_window_fresh(head.reference["issued_at_utc"], head.reference["valid_until_utc"], clock)
            return issue_receipt(self._keyring, key_id=key_id, role=role, receipt_kind=receipt_kind, custody_record=head.envelope,
                             clock_sample=clock_sample, nonce=nonce, valid_until_utc=valid_until_utc, payload=payload,
                             receipt_id=receipt_id, allow_non_open=allow_non_open, revoked_keys=tuple(revoked))

        return self._tx(write=True, fn=work)

    def verify_bound_receipt(
        self, receipt: Any, clock_sample: Mapping[str, Any], *, expected_kind: str | None = None,
        expected_role: str | None = None, expected_key_id: str | None = None, expected_contract_digest: str | None = None,
        expected_subject_digest: str | None = None, expected_custody_record_digest: str | None = None,
        min_custody_sequence: int | None = None, expected_challenge: str | None = None, require_current_head: bool = False,
        allow_non_open: bool = False, consume_nonce: bool = False, reject_consumed: bool = False,
        burn_clock_sample: bool = False, check_revocation_items: Sequence[str] = (), extra_revoked_keys: Sequence[str] = (),
    ) -> VerifiedReceipt:
        """Verify a receipt against keyring, authenticated clock, durable custody, and optional single-use burn."""
        if any(type(f) is not bool for f in (require_current_head, allow_non_open, consume_nonce, reject_consumed, burn_clock_sample)):
            raise PrivateCustodyError("custody: boolean flags required")
        extra_items = self._validate_items(check_revocation_items)

        def work(cur: Any) -> VerifiedReceipt:
            revoked = tuple(self._guard_cur(cur) | set(extra_revoked_keys))
            parsed, clock = _verify_receipt_core(
                receipt, self._keyring, clock_sample, expected_kind=expected_kind, expected_role=expected_role,
                expected_key_id=expected_key_id, expected_custody_id=self._custody_id, expected_contract_digest=expected_contract_digest,
                expected_subject_digest=expected_subject_digest, expected_custody_record_digest=expected_custody_record_digest,
                min_custody_sequence=min_custody_sequence, expected_challenge=expected_challenge, revoked_keys=revoked,
            )
            return self._check_and_burn_receipt(
                cur, parsed, clock, require_current_head=require_current_head or consume_nonce, allow_non_open=allow_non_open,
                consume_nonce=consume_nonce, reject_consumed=reject_consumed,
                burn_clock=burn_clock_sample or consume_nonce,
                has_challenge=expected_challenge is not None, extra_items=extra_items,
            )

        return self._tx(write=consume_nonce or burn_clock_sample, fn=work)

    def _check_and_burn_receipt(
        self, cur: Any, parsed: VerifiedReceipt, clock: VerifiedClockSample, *, require_current_head: bool,
        allow_non_open: bool, consume_nonce: bool, reject_consumed: bool, burn_clock: bool,
        has_challenge: bool, extra_items: tuple[str, ...],
    ) -> VerifiedReceipt:
        contract, chain = self._read_chain_cur(cur, parsed.contract_digest)
        if contract is None or not chain:
            raise CustodyConflictError("custody: receipt references an unenrolled contract")
        head = chain[-1]
        if parsed.custody_sequence > head.sequence:
            raise CustodyConflictError("custody: receipt sequence exceeds durable head")
        if require_current_head and parsed.custody_sequence < head.sequence:
            raise CustodyRollbackError("custody: receipt bound to stale custody sequence")
        anchored = chain[parsed.custody_sequence - 1]
        if (anchored.record_digest, anchored.reference_digest, anchored.subject_digest) != (parsed.custody_record_digest, parsed.reference_digest, parsed.subject_digest):
            raise CustodyConflictError("custody: receipt does not match verified custody history")
        if clock.at_us < head.time_floor["instant_us"] or clock.lower_us < head.time_floor["lower_us"]:
            raise CustodyClockError("custody: clock sample below durable custody time floor")
        if head.state != "open" and not allow_non_open:
            raise CustodyTerminalStateError("custody: contract is in terminal stopped/terminated state")
        if (_contract_used_items(contract) | {parsed.receipt_digest, parsed.custody_record_digest, parsed.reference_digest, *extra_items}) & set(head.revoked):
            raise CustodyRevokedError("custody: receipt or contract subject is durably revoked")
        _check_window_fresh(contract["issued_at_utc"], contract["valid_until_utc"], clock)
        _check_window_fresh(head.reference["issued_at_utc"], head.reference["valid_until_utc"], clock)
        if (consume_nonce or reject_consumed) and cur.execute(
            "SELECT 1 FROM custody_receipt_nonce WHERE receipt_digest = ? OR receipt_id = ? OR nonce = ?",
            (parsed.receipt_digest, parsed.receipt_id, parsed.nonce),
        ).fetchone() is not None:
            raise CustodyReplayError("custody: receipt or nonce already consumed")
        if (has_challenge or burn_clock) and self._clock_is_burned_cur(cur, clock):
            raise CustodyReplayError("custody: clock challenge already consumed")
        if consume_nonce:
            mac = _mac(self._custodian, self._custody_id, "custody_receipt_nonce", parsed.receipt_digest, parsed.receipt_id, parsed.nonce,
                       parsed.receipt_kind, parsed.contract_digest, parsed.custody_sequence, parsed.custody_record_digest, clock.sample_digest)
            cur.execute("INSERT INTO custody_receipt_nonce VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                parsed.receipt_digest, parsed.receipt_id, parsed.nonce, parsed.receipt_kind, parsed.contract_digest,
                parsed.custody_sequence, parsed.custody_record_digest, clock.sample_digest, canonicalize_jcs(parsed.envelope).decode("utf-8"), mac,
            ))
        if burn_clock:
            self._burn_clock_cur(cur, clock)
        return parsed

    def consume_receipt(self, receipt: Any, clock_sample: Mapping[str, Any], **kwargs: Any) -> VerifiedReceipt:
        """Verify and durably burn one single-use authenticated receipt."""
        return self.verify_bound_receipt(receipt, clock_sample, consume_nonce=True, **kwargs)

    def is_receipt_consumed(self, *, receipt_digest: str | None = None, nonce: str | None = None) -> bool:
        """Check whether a receipt digest or nonce has already been durably burned."""
        if (receipt_digest is None) == (nonce is None):
            raise PrivateCustodyError("custody: supply either receipt_digest or nonce")
        key = _match(_SHA_RE, receipt_digest, err=PrivateCustodyError, label="receipt_digest") if receipt_digest is not None else _match(_NONCE_RE, nonce, err=PrivateCustodyError, label="nonce")
        col = "receipt_digest" if receipt_digest is not None else "nonce"
        return bool(self._tx(write=False, fn=lambda cur: (
            self._guard_cur(cur),
            cur.execute(f"SELECT 1 FROM custody_receipt_nonce WHERE {col} = ?", (key,)).fetchone() is not None,  # noqa: S608
        )[1]))
