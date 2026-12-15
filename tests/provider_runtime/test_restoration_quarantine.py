"""Restoration quarantine (`R-04` / ADR-0002 §3.7) tests across SQLite and PostgreSQL 18."""
from __future__ import annotations

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from tests.provider_runtime._fakes import (
    FakeCredentials,
    FakeTransportFactory,
    ScriptedAuthority,
    ScriptedClock,
    ScriptedSelection,
    StaticAuthorizations,
    StaticBundles,
)
from tests.provider_runtime._support import ProviderBackendSpec, exec_raw, is_db_integrity_error, open_ledger
from tests.provider_runtime._world import HEAD0, T_EXEC, T_FIN, T_RES, build_world, make_authorization, make_bundle, make_clock, us
from tools.provider_runtime import (
    LiveProviderExecutor,
    LiveReservationService,
    ReservationLedger,
    RestorationQuarantineError,
    SignedReconciliation,
    execute_live_call,
)
from tools.provider_runtime.ports import (
    LedgerIntegrityError,
    RecoveryBlockedError,
    ReservationRefusedError,
)
from tools.provider_runtime.reservation_ledger import ReservationKey

_T_RESTORE = us("2026-11-11T15:00:00Z")
_LOST_END = us("2026-11-11T15:00:05Z")
_SIG_DIGEST = "sha256:" + "7" * 64


class _BoolVerifier:
    def __init__(self, result: bool = True, *, boom: bool = False) -> None:
        self._result = result
        self._boom = boom

    def verify_reconciliation(self, reconciliation: SignedReconciliation) -> bool:
        if self._boom:
            raise RuntimeError("verifier_secret_boom")
        return self._result


def _make_reconciliation(
    *,
    quarantine_id: str = "q-001",
    restored_point_us: int = _T_RESTORE,
    lost_window_end_us: int = _LOST_END,
    export_complete: bool = False,
    quarantined_nonces: tuple[str, ...] = (),
    superseded_refs: tuple[str, ...] = (),
) -> SignedReconciliation:
    return SignedReconciliation(
        reconciliation_id=f"rec-{quarantine_id}",
        quarantine_id=quarantine_id,
        restored_point_us=restored_point_us,
        lost_window_end_us=lost_window_end_us,
        export_complete=export_complete,
        external_export_digest="sha256:" + "8" * 64 if export_complete else None,
        quarantined_nonces=quarantined_nonces,
        superseded_reservation_refs=superseded_refs,
        approving_principal_ref="principal:ops-lead",
        reconciled_at_utc="2026-11-11T15:00:08Z",
        signature_digest=_SIG_DIGEST,
    )


def _service_and_executor(
    ledger: ReservationLedger,
    *,
    nonce: str,
    issued: str,
    valid_until: str = "2026-11-11T15:30:00Z",
):
    bundle, gate3 = make_bundle("operational_read")
    auth = make_authorization(bundle, "operational", nonce=nonce, issued=issued, valid_until=valid_until)
    clock = ScriptedClock(make_clock(T_RES), make_clock(T_EXEC), make_clock(T_FIN))
    bundles = StaticBundles(bundle)
    selection = ScriptedSelection(gate3)
    authority = ScriptedAuthority(HEAD0)
    svc = LiveReservationService(
        ledger=ledger, bundles=bundles, authorizations=StaticAuthorizations(operational=auth),
        clock_port=clock, selection_port=selection, authority_port=authority,
    )
    exe = LiveProviderExecutor(
        ledger=ledger, bundles=bundles, clock_port=clock, selection_port=selection, authority_port=authority,
        credential_port=FakeCredentials(), transport_factory=FakeTransportFactory(batch=build_world_batch()),
    )
    return bundle, auth, svc, exe


def build_world_batch():
    from tests.unit import test_application_and_ports as _app  # noqa: PLC0415

    return _app._make_default_live_batch()


def test_active_quarantine_blocks_reserves_requires_exclusive_lock_and_triggers_enforce_append_only(
    backend_spec: ProviderBackendSpec,
) -> None:
    world = build_world(backend_spec, nonce="nonce-before")
    loc0 = world.reserve()
    row0 = world.ledger.get(loc0)
    assert row0 is not None
    ledger = world.ledger

    with ledger.shared_lease():
        with pytest.raises(RecoveryBlockedError):
            ledger.enter_restoration_quarantine(
                quarantine_id="q-001", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
            )

    entered = ledger.enter_restoration_quarantine(
        quarantine_id="q-001", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
        export_diff_nonces=(("nonce-lost-1", None),),
    )
    assert entered.state == "active"

    # Active quarantine blocks all new reservations (and second active quarantine)
    fresh_world = build_world(backend_spec, nonce="nonce-during")
    with pytest.raises(ReservationRefusedError, match="restoration_quarantine_active"):
        fresh_world.reserve()
    assert (
        fresh_world.credentials.lookups,
        fresh_world.transport.builds,
        fresh_world.transport.fetches,
    ) == (0, 0, 0)

    with pytest.raises(RestorationQuarantineError, match="quarantine_already_active"):
        ledger.enter_restoration_quarantine(
            quarantine_id="q-002", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
        )

    # DB triggers reject raw SQL insert into reservation while quarantine active and reject delete/update tampering
    with pytest.raises(Exception) as exc_ins:
        exec_raw(
            backend_spec,
            "INSERT INTO reservation (authorization_digest, nonce, reservation_digest, reservation_json,"
            " authorization_json, state, phase, authority_epoch, authority_digest, selection_digest,"
            " fingerprint_digest, clock_lower_us, clock_now_us) VALUES (?,?,?,?,?, 'reserved', 0, ?,?,?,?,?,?)",
            ("sha256:" + "0" * 64, "nonce-raw", "sha256:" + "1" * 64, b"{}", b"{}", 1, "sha256:" + "2" * 64,
             "sha256:" + "3" * 64, "sha256:" + "4" * 64, 1, 2),
        )
    assert is_db_integrity_error(exc_ins.value)
    for bad_sql in (
        "DELETE FROM restoration_quarantine",
        "UPDATE restoration_quarantine SET state = 'active'",
        "UPDATE restoration_quarantine SET lost_window_end_us = 0",
        "DELETE FROM quarantined_nonce",
        "UPDATE quarantined_nonce SET source = 'reconciliation'",
    ):
        with pytest.raises(Exception) as exc_mut:
            exec_raw(backend_spec, bad_sql)
        assert is_db_integrity_error(exc_mut.value), bad_sql


def test_r04_incomplete_export_still_blocks_pre_t_valid_auth_and_allows_post_window_fresh_auth(
    backend_spec: ProviderBackendSpec,
) -> None:
    ledger = open_ledger(backend_spec)
    ledger.enter_restoration_quarantine(
        quarantine_id="q-r04", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
        export_diff_nonces=(("nonce-observed-in-export", None),),
    )

    # Bad lift attempts rejected without lifting quarantine
    with pytest.raises(RestorationQuarantineError, match="reconciliation_signature_invalid"):
        ledger.lift_restoration_quarantine(
            quarantine_id="q-r04",
            reconciliation=_make_reconciliation(quarantine_id="q-r04"),
            verifier=_BoolVerifier(False),
            authenticated_clock_us=T_RES,
        )
    with pytest.raises(RestorationQuarantineError, match="reconciliation_signature_invalid"):
        ledger.lift_restoration_quarantine(
            quarantine_id="q-r04",
            reconciliation=_make_reconciliation(quarantine_id="q-r04"),
            verifier=_BoolVerifier(boom=True),
            authenticated_clock_us=T_RES,
        )
    with pytest.raises(RestorationQuarantineError, match="reconciliation_window_mismatch"):
        ledger.lift_restoration_quarantine(
            quarantine_id="q-r04",
            reconciliation=_make_reconciliation(quarantine_id="q-r04", lost_window_end_us=T_RES + 1),
            verifier=_BoolVerifier(True),
            authenticated_clock_us=T_RES,
        )

    # Lift with incomplete export (`export_complete=False`) referencing reconciled nonce and superseded old reservation
    rec = _make_reconciliation(
        quarantine_id="q-r04",
        export_complete=False,
        quarantined_nonces=("nonce-reconciled-1",),
        superseded_refs=("reservation-old-consumed",),
    )
    with ledger.shared_lease():
        with pytest.raises(RecoveryBlockedError, match="reservation_ledger.lift_quarantine: executors are active"):
            ledger.lift_restoration_quarantine(
                quarantine_id="q-r04", reconciliation=rec, verifier=_BoolVerifier(True), authenticated_clock_us=T_RES,
            )
    lifted = ledger.lift_restoration_quarantine(
        quarantine_id="q-r04", reconciliation=rec, verifier=_BoolVerifier(True), authenticated_clock_us=T_RES,
    )
    assert lifted.state == "lifted" and lifted.reconciliation_digest == rec.digest()
    status = ledger.quarantine_status()
    assert status.active is None and status.lifted == (lifted,) and status.quarantined_nonce_count == 2

    # Duplicate lifted quarantine_id rejected
    with pytest.raises(ClosedValidationError, match="duplicate quarantine_id"):
        ledger.enter_restoration_quarantine(
            quarantine_id="q-r04", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
        )

    # Post-lift update / reopen rejected by trigger
    with pytest.raises(Exception) as exc_reopen:
        exec_raw(backend_spec, "UPDATE restoration_quarantine SET state = 'active'")
    assert is_db_integrity_error(exc_reopen.value)

    # 1) Authorization issued BEFORE T and still valid at T (absent from export!) MUST FAIL CLOSED!
    _, pre_t_auth, pre_t_svc, _ = _service_and_executor(
        ledger, nonce="nonce-unseen-pre-t", issued="2026-11-11T14:58:00Z",
    )
    with pytest.raises(ReservationRefusedError, match="authorization_in_quarantined_window"):
        pre_t_svc.reserve_admitted_call(
            admitted_collection_locator=pre_t_auth.subject.admitted_collection_locator, call_side="operational",
        )

    # 2) Both export-diff and reconciliation quarantined nonces MUST FAIL CLOSED (app + raw SQL INSERT)!
    for bad_nonce in ("nonce-observed-in-export", "nonce-reconciled-1"):
        _, q_nonce_auth, q_nonce_svc, _ = _service_and_executor(
            ledger, nonce=bad_nonce, issued="2026-11-11T15:00:06Z",
        )
        with pytest.raises(ReservationRefusedError, match="nonce_quarantined"):
            q_nonce_svc.reserve_admitted_call(
                admitted_collection_locator=q_nonce_auth.subject.admitted_collection_locator, call_side="operational",
            )
        with pytest.raises(Exception) as exc_raw_nonce:
            exec_raw(
                backend_spec,
                "INSERT INTO reservation (authorization_digest, nonce, reservation_digest, reservation_json,"
                " authorization_json, state, phase, authority_epoch, authority_digest, selection_digest,"
                " fingerprint_digest, clock_lower_us, clock_now_us) VALUES (?,?,?,?,?, 'reserved', 0, ?,?,?,?,?,?)",
                ("sha256:" + "9" * 64, bad_nonce, "sha256:" + "8" * 64, b"{}", b"{}", 1, "sha256:" + "2" * 64,
                 "sha256:" + "3" * 64, "sha256:" + "4" * 64, 1, 2),
            )
        assert is_db_integrity_error(exc_raw_nonce.value)

    # 3) Fresh human authorization issued strictly AFTER lost_window_end_us with fresh nonce SUCCEEDS end-to-end!
    bundle_ok, auth_ok, svc_ok, exe_ok = _service_and_executor(
        ledger, nonce="nonce-fresh-human", issued="2026-11-11T15:00:06Z",
    )
    loc_ok = svc_ok.reserve_admitted_call(admitted_collection_locator=bundle_ok.locator, call_side="operational")
    outcome, fin = execute_live_call(
        executor=exe_ok, bundle=bundle_ok, call_side="operational", reservation_locator=loc_ok,
        inventory_port=build_world(backend_spec, nonce="nonce-helper").inventory(),
    )
    assert fin.execution_locator and outcome.result_locator
    assert auth_ok.single_use_nonce == "nonce-fresh-human"


def test_tampered_quarantine_reconciliation_fails_closed(backend_spec: ProviderBackendSpec) -> None:
    ledger = open_ledger(backend_spec)
    ledger.enter_restoration_quarantine(
        quarantine_id="q-tamper", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
    )
    ledger.lift_restoration_quarantine(
        quarantine_id="q-tamper",
        reconciliation=_make_reconciliation(quarantine_id="q-tamper"),
        verifier=_BoolVerifier(True),
        authenticated_clock_us=T_RES,
    )
    if backend_spec.kind == "sqlite":
        exec_raw(backend_spec, "DROP TRIGGER restoration_quarantine_guard")
    else:
        exec_raw(backend_spec, "ALTER TABLE restoration_quarantine DISABLE TRIGGER restoration_quarantine_guard")
    exec_raw(backend_spec, "UPDATE restoration_quarantine SET reconciliation_json = ?", (b"{}",))
    with pytest.raises(LedgerIntegrityError, match="reconciliation bytes do not verify"):
        ledger.quarantine_status()


def test_pre_existing_reservations_blocked_under_quarantine_and_recover_allowed(
    backend_spec: ProviderBackendSpec,
) -> None:
    ledger = open_ledger(backend_spec)
    rows: list[tuple[ReservationKey, object, object]] = []
    for i in range(5):
        b_i, a_i, s_i, e_i = _service_and_executor(ledger, nonce=f"nonce-pre-{i}", issued="2026-11-11T14:59:00Z")
        s_i.reserve_admitted_call(admitted_collection_locator=b_i.locator, call_side="operational")
        rows.append((ReservationKey(a_i.locator().content_digest, a_i.single_use_nonce), b_i, e_i))

    # Advance k1..k3 across phases before restore quarantine starts
    k0, k1, k2, k3, k4 = (r[0] for r in rows)
    ledger.claim(k1)
    ledger.claim(k2)
    ledger.mark_dispatch_started(k2)
    ledger.claim(k3)
    ledger.mark_dispatch_started(k3)
    ledger.mark_response_received(
        k3, response_digest="sha256:" + "5" * 64, dispatch_now_us=T_EXEC, dispatch_lower_us=T_EXEC - 1,
    )

    ledger.enter_restoration_quarantine(
        quarantine_id="q-a01-active", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
    )

    # All forward transitions + execute_live_call fail closed under active quarantine
    with pytest.raises(RestorationQuarantineError, match="restoration_quarantine_active"):
        ledger.claim(k0)
    with pytest.raises(RestorationQuarantineError, match="restoration_quarantine_active"):
        execute_live_call(
            executor=rows[0][2], bundle=rows[0][1], call_side="operational",  # type: ignore[arg-type]
            reservation_locator=ledger.get_by_key(k0).reservation_locator,  # type: ignore[union-attr]
            inventory_port=build_world(backend_spec, nonce="nonce-inv-0").inventory(),
        )
    with pytest.raises(RestorationQuarantineError, match="restoration_quarantine_active"):
        ledger.mark_dispatch_started(k1)
    with pytest.raises(RestorationQuarantineError, match="restoration_quarantine_active"):
        ledger.mark_response_received(
            k2, response_digest="sha256:" + "6" * 64, dispatch_now_us=T_EXEC, dispatch_lower_us=T_EXEC - 1,
        )
    with pytest.raises(RestorationQuarantineError, match="restoration_quarantine_active"):
        ledger.finalize_consumed(k3, execution_json=b"{}", consumption_json=b"{}")

    # Raw SQL forward UPDATE / consumption INSERT blocked while in_doubt recovery succeeds
    with pytest.raises(Exception) as exc_upd:
        exec_raw(backend_spec, "UPDATE reservation SET phase = 1 WHERE nonce = ?", (k0.nonce,))
    assert is_db_integrity_error(exc_upd.value)
    with pytest.raises(Exception) as exc_con:
        exec_raw(
            backend_spec,
            "INSERT INTO consumption (authorization_digest, nonce, execution_digest,"
            " execution_json, consumption_digest, consumption_json) VALUES (?,?,?,?,?,?)",
            (k3.authorization_digest, k3.nonce, "sha256:" + "e" * 64, b"{}", "sha256:" + "c" * 64, b"{}"),
        )
    assert is_db_integrity_error(exc_con.value)

    ledger.mark_in_doubt(k0, reason="ambiguous_external_effect", failure_code="quarantine_close", phases=(0,))
    recovered = ledger.recover(include_unclaimed=False)
    assert set(recovered) >= {k1, k2, k3}

    # Lifted quarantine STILL blocks advancing pre-existing row k4 whose issued_at fell in the lost window
    ledger.lift_restoration_quarantine(
        quarantine_id="q-a01-active",
        reconciliation=_make_reconciliation(quarantine_id="q-a01-active"),
        verifier=_BoolVerifier(True),
        authenticated_clock_us=T_RES,
    )
    with pytest.raises(RestorationQuarantineError, match="authorization_in_quarantined_window"):
        ledger.claim(k4)


def test_quarantine_column_tamper_partial_check_and_nonce_backfill(
    backend_spec: ProviderBackendSpec,
) -> None:
    import hashlib

    ledger = open_ledger(backend_spec)
    # SignedReconciliation validation & partial-reconciliation DB CHECK constraint
    with pytest.raises(ClosedValidationError, match="lost_window_end_us < restored_point_us"):
        _make_reconciliation(lost_window_end_us=_T_RESTORE - 1)
    with pytest.raises(ClosedValidationError, match="strictly sorted and unique"):
        _make_reconciliation(quarantined_nonces=("n-b", "n-a"))
    with pytest.raises(ClosedValidationError, match="strictly sorted and unique"):
        _make_reconciliation(superseded_refs=("r-1", "r-1"))
    with pytest.raises(ClosedValidationError, match="schema mismatch"):
        SignedReconciliation.from_dict({"$schema": "wrong/v1", **_make_reconciliation().to_dict()} | {"$schema": "wrong/v1"})

    for bad_sql, bad_params in (
        (
            "INSERT INTO restoration_quarantine (quarantine_id, state, restored_point_us,"
            " lost_window_end_us, reason_code, reconciliation_digest) VALUES (?, 'active', ?, ?, 'restore_quarantine', ?)",
            ("q-bad-1", _T_RESTORE, _LOST_END, "sha256:" + "1" * 64),
        ),
        (
            "INSERT INTO restoration_quarantine (quarantine_id, state, restored_point_us,"
            " lost_window_end_us, reason_code) VALUES (?, 'lifted', ?, ?, 'restore_quarantine')",
            ("q-bad-2", _T_RESTORE, _LOST_END),
        ),
    ):
        with pytest.raises(Exception) as exc_chk:
            exec_raw(backend_spec, bad_sql, bad_params)
        assert is_db_integrity_error(exc_chk.value)

    # Nonce NULL -> non-NULL backfill, conflict rejection, and authorization_digest matching on distinct nonce
    dig_a = "sha256:" + "a" * 64
    dig_b = "sha256:" + "b" * 64
    ledger.enter_restoration_quarantine(
        quarantine_id="q-bf-1", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
        export_diff_nonces=(("nonce-backfill", None),),
    )
    ledger.lift_restoration_quarantine(
        quarantine_id="q-bf-1", reconciliation=_make_reconciliation(quarantine_id="q-bf-1"),
        verifier=_BoolVerifier(True), authenticated_clock_us=T_RES,
    )
    b_distinct, auth_distinct, svc_distinct, _ = _service_and_executor(
        ledger, nonce="nonce-distinct-label", issued="2026-11-11T15:00:06Z",
    )
    auth_distinct_digest = auth_distinct.locator().content_digest
    ledger.enter_restoration_quarantine(
        quarantine_id="q-bf-2", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
        export_diff_nonces=(("nonce-backfill", dig_a), ("other-nonce-name", auth_distinct_digest)),
    )
    ledger.lift_restoration_quarantine(
        quarantine_id="q-bf-2", reconciliation=_make_reconciliation(quarantine_id="q-bf-2"),
        verifier=_BoolVerifier(True), authenticated_clock_us=T_RES,
    )
    with pytest.raises(ReservationRefusedError, match="nonce_quarantined"):
        svc_distinct.reserve_admitted_call(admitted_collection_locator=b_distinct.locator, call_side="operational")
    with pytest.raises(ClosedValidationError, match="conflicting authorization_digest"):
        ledger.enter_restoration_quarantine(
            quarantine_id="q-bf-3", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
            export_diff_nonces=(("nonce-backfill", dig_b),),
        )
    with pytest.raises(Exception) as exc_upd_dig:
        exec_raw(backend_spec, "UPDATE quarantined_nonce SET authorization_digest = ? WHERE nonce = 'nonce-backfill'", (dig_b,))
    assert is_db_integrity_error(exc_upd_dig.value)

    # Column tamper with valid reconciliation JSON + digest mismatch on column AND malformed JSON with matching sha256
    if backend_spec.kind == "sqlite":
        exec_raw(backend_spec, "DROP TRIGGER restoration_quarantine_guard")
    else:
        exec_raw(backend_spec, "ALTER TABLE restoration_quarantine DISABLE TRIGGER restoration_quarantine_guard")
    exec_raw(backend_spec, "UPDATE restoration_quarantine SET restored_point_us = ? WHERE quarantine_id = 'q-bf-1'", (_T_RESTORE - 10,))
    with pytest.raises(LedgerIntegrityError, match="reconciliation column mismatch"):
        ledger.quarantine_status()
    b_ok, _, svc_ok, _ = _service_and_executor(ledger, nonce="nonce-blocked-on-tamper", issued="2026-11-11T15:00:06Z")
    with pytest.raises(LedgerIntegrityError, match="reconciliation column mismatch"):
        svc_ok.reserve_admitted_call(admitted_collection_locator=b_ok.locator, call_side="operational")

    bad_json = b"{not-json-secret"
    bad_dig = "sha256:" + hashlib.sha256(bad_json).hexdigest()
    exec_raw(
        backend_spec,
        "UPDATE restoration_quarantine SET restored_point_us = ?, reconciliation_digest = ?, reconciliation_json = ?"
        " WHERE quarantine_id = 'q-bf-1'",
        (_T_RESTORE, bad_dig, bad_json),
    )
    with pytest.raises(LedgerIntegrityError, match="reconciliation bytes do not parse") as parse_exc:
        ledger.quarantine_status()
    assert "secret" not in str(parse_exc.value)

    # Trigger tampering is caught on reopen (open_ledger)
    with pytest.raises(LedgerIntegrityError, match="schema objects missing or tampered"):
        open_ledger(backend_spec)


def test_forged_stored_authorization_bytes_cannot_bypass_lifted_quarantine_window(
    backend_spec: ProviderBackendSpec,
) -> None:
    ledger = open_ledger(backend_spec)
    bundle, auth, svc, _ = _service_and_executor(ledger, nonce="nonce-forge-pre-t", issued="2026-11-11T14:59:00Z")
    svc.reserve_admitted_call(admitted_collection_locator=bundle.locator, call_side="operational")
    k = ReservationKey(auth.locator().content_digest, auth.single_use_nonce)

    ledger.enter_restoration_quarantine(
        quarantine_id="q-forge", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
    )
    ledger.lift_restoration_quarantine(
        quarantine_id="q-forge",
        reconciliation=_make_reconciliation(quarantine_id="q-forge"),
        verifier=_BoolVerifier(True),
        authenticated_clock_us=T_RES,
    )
    with pytest.raises(RestorationQuarantineError, match="authorization_in_quarantined_window"):
        ledger.claim(k)

    # Overwrite stored receipt bytes with a forged post-window receipt; authorization_digest column is unchanged.
    forged = make_authorization(
        bundle, "operational", nonce=k.nonce, issued="2026-11-11T15:00:06Z", valid_until="2026-11-11T15:30:00Z",
    )
    if backend_spec.kind == "sqlite":
        exec_raw(backend_spec, "DROP TRIGGER reservation_guard")
    else:
        exec_raw(backend_spec, "ALTER TABLE reservation DISABLE TRIGGER reservation_guard")
    exec_raw(
        backend_spec,
        "UPDATE reservation SET authorization_json = ? WHERE authorization_digest = ? AND nonce = ?",
        (canonicalize_jcs(forged.to_dict()), k.authorization_digest, k.nonce),
    )
    with pytest.raises(LedgerIntegrityError, match="stored authorization bytes do not verify"):
        ledger.claim(k)
    if backend_spec.kind == "sqlite":
        exec_raw(
            backend_spec,
            "UPDATE reservation SET authorization_json = ? WHERE authorization_digest = ? AND nonce = ?",
            ("{}", k.authorization_digest, k.nonce),
        )
        with pytest.raises(LedgerIntegrityError, match="stored authorization bytes do not verify"):
            ledger.claim(k)
