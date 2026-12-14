"""Dedicated PG 18.6 integration tests for `R-04`, `R-05`, `ledger_event`, and `A-19`."""
from __future__ import annotations

from pathlib import Path
from typing import Any
import uuid

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from tests.catalog_runtime._support import BackendSpec, make_service, new_fs_world, second_generation
from tests.d4_runtime._harness import constant_clock
from tests.governance._decomposition_b2_fixtures import DEFAULT_NOW, build_ephemeral_b2_world
from tests.provider_runtime._fakes import FakeCredentials, FakeTransportFactory, ScriptedAuthority, ScriptedClock, ScriptedSelection, StaticAuthorizations, StaticBundles
from tests.provider_runtime._support import ProviderBackendSpec, open_ledger
from tests.provider_runtime._world import HEAD0, T_EXEC, T_FIN, T_RES, make_authorization, make_bundle, make_clock, us
from tests.runtime_ops.test_pg18_restore_and_exit_drills import (
    DSN_ENV,
    _autocommit_connect,
    _d4_role_connect,
    _disposable_database,
    _ensure_d4_roles,
    _require_dsn,
    _require_pg18_clis,
    _require_pg_module,
    _run_pg_dump_and_restore,
)
from tests.unit import test_application_and_ports as _app
from tools.catalog_runtime import POSTGRESQL_DIALECT as CAT_PG_DIALECT, CatalogLedger
from tools.d4_runtime import admin, open_protected_runtime
from tools.governance.decomposition_runtime import Floor
from tools.provider_runtime import (
    LiveProviderExecutor,
    LiveReservationService,
    SignedReconciliation,
    apply_pg_migrations,
    execute_live_call,
)
from tools.provider_runtime.ports import ReservationRefusedError
from tools.runtime_ops import (
    ExternalAnchorError,
    ExternalAnchorRecord,
    InMemoryExternalAnchorStore,
    InMemoryRedactedSink,
    LedgerEventError,
    append_ledger_event,
    collect_pg_observability_snapshot,
    diff_external_export,
    export_ledger_events,
    install_ledger_event_schema,
    verify_ledger_event_schema,
    verify_restored_against_external_anchor,
)

_T_RESTORE = us("2026-11-11T15:00:00Z")
_LOST_END = us("2026-11-11T15:00:05Z")


class _PassReconVerifier:
    def verify_reconciliation(self, reconciliation: SignedReconciliation) -> bool:
        return True


class _PassAnchorVerifier:
    def verify_anchor(self, anchor: ExternalAnchorRecord) -> bool:
        return True


def _make_actors(ledger: Any, *, nonce: str, issued: str) -> tuple[Any, LiveReservationService, LiveProviderExecutor]:
    bundle, gate3 = make_bundle("operational_read")
    auth = make_authorization(bundle, "operational", nonce=nonce, issued=issued, valid_until="2026-11-11T15:30:00Z")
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
        credential_port=FakeCredentials(), transport_factory=FakeTransportFactory(batch=_app._make_default_live_batch()),
    )
    return bundle, svc, exe


def test_r04_pg18_restore_at_t_after_post_t_consumption_blocks_pre_t_auth_even_with_incomplete_export(
    tmp_path: Path,
) -> None:
    base_dsn = _require_dsn(DSN_ENV)
    _require_pg18_clis()
    psycopg = _require_pg_module()

    with _disposable_database(base_dsn) as src_dsn, _disposable_database(base_dsn) as dst_dsn:
        prov_schema = f"prov_r04_{uuid.uuid4().hex[:10]}"
        ev_schema = f"ev_r04_{uuid.uuid4().hex[:10]}"
        with _autocommit_connect(psycopg, src_dsn) as conn:
            conn.execute(f"CREATE SCHEMA {prov_schema}")
            conn.execute(f"CREATE SCHEMA {ev_schema}")
        apply_pg_migrations(lambda: _autocommit_connect(psycopg, src_dsn, prov_schema))
        install_ledger_event_schema(lambda: _autocommit_connect(psycopg, src_dsn, ev_schema))

        # Dump database at instant T BEFORE pre-T authorization is consumed.
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=prov_schema, preserve_ownership=False)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=ev_schema, preserve_ownership=False)

        # On live DB after T: consume pre-T authorization AND record external event (and test incomplete export).
        src_ledger = open_ledger(ProviderBackendSpec("postgresql", src_dsn, prov_schema))
        bundle_pre, svc_pre, exe_pre = _make_actors(
            src_ledger, nonce="nonce-r04-pre-t", issued="2026-11-11T14:58:00Z",
        )
        loc_pre = svc_pre.reserve_admitted_call(admitted_collection_locator=bundle_pre.locator, call_side="operational")
        loc_inv = bundle_pre.admitted.registry_snapshot_locator
        execute_live_call(
            executor=exe_pre, bundle=bundle_pre, call_side="operational", reservation_locator=loc_pre,
            inventory_port=_app.SpyInventoryPort(_app._make_expected_inventory(registry_snapshot_locator=loc_inv)),
        )
        append_ledger_event(
            lambda: _autocommit_connect(psycopg, src_dsn, ev_schema),
            runtime_kind="provider", event_type="reservation_consumed", entity_ref=loc_pre.content_digest,
            nonce="nonce-r04-pre-t", recorded_at_utc="2026-11-11T15:00:02Z",
        )
        exported_full = export_ledger_events(lambda: _autocommit_connect(psycopg, src_dsn, ev_schema))
        restored_ev = export_ledger_events(lambda: _autocommit_connect(psycopg, dst_dsn, ev_schema))
        assert diff_external_export(exported_full, restored_ev).lost_window_nonces == ("nonce-r04-pre-t",)

        # On restored DB (at T): enter quarantine WITHOUT exported nonces (simulating incomplete export!),
        # confirm new reservations fail closed, lift with signed reconciliation referencing old reservation,
        # confirm pre-T authorization STILL fails closed, and confirm fresh post-window authorization succeeds!
        dst_ledger = open_ledger(ProviderBackendSpec("postgresql", dst_dsn, prov_schema))
        dst_ledger.enter_restoration_quarantine(
            quarantine_id="q-pg18-r04", restored_point_us=_T_RESTORE, lost_window_end_us=_LOST_END,
            export_diff_nonces=(),
        )
        _, svc_during, _ = _make_actors(dst_ledger, nonce="nonce-during", issued="2026-11-11T15:00:06Z")
        with pytest.raises(ReservationRefusedError, match="restoration_quarantine_active"):
            svc_during.reserve_admitted_call(admitted_collection_locator=bundle_pre.locator, call_side="operational")

        recon = SignedReconciliation(
            reconciliation_id="rec-pg18-r04",
            quarantine_id="q-pg18-r04",
            restored_point_us=_T_RESTORE,
            lost_window_end_us=_LOST_END,
            export_complete=False,
            external_export_digest=None,
            quarantined_nonces=(),
            superseded_reservation_refs=(loc_pre.content_digest,),
            approving_principal_ref="principal:ops-1",
            reconciled_at_utc="2026-11-11T15:00:08Z",
            signature_digest="sha256:" + "5" * 64,
        )
        dst_ledger.lift_restoration_quarantine(
            quarantine_id="q-pg18-r04", reconciliation=recon, verifier=_PassReconVerifier(), authenticated_clock_us=T_RES,
        )

        # Replay of pre-T authorization MUST FAIL CLOSED even with empty export_diff/quarantined_nonces!
        _, svc_replay, _ = _make_actors(dst_ledger, nonce="nonce-r04-pre-t-unseen", issued="2026-11-11T14:58:00Z")
        with pytest.raises(ReservationRefusedError, match="authorization_in_quarantined_window"):
            svc_replay.reserve_admitted_call(admitted_collection_locator=bundle_pre.locator, call_side="operational")

        # Fresh post-window human authorization with new nonce succeeds cleanly on PG 18.
        bundle_new, svc_new, exe_new = _make_actors(
            dst_ledger, nonce="nonce-r04-post-window", issued="2026-11-11T15:00:06Z",
        )
        loc_new = svc_new.reserve_admitted_call(admitted_collection_locator=bundle_new.locator, call_side="operational")
        _, fin = execute_live_call(
            executor=exe_new, bundle=bundle_new, call_side="operational", reservation_locator=loc_new,
            inventory_port=_app.SpyInventoryPort(
                _app._make_expected_inventory(registry_snapshot_locator=bundle_new.admitted.registry_snapshot_locator),
            ),
        )
        assert dst_ledger.get(loc_new).state == "consumed" and fin.execution_locator


def test_r05_pg18_restored_catalog_head_or_d4_floor_behind_external_anchor_fails_closed(tmp_path: Path) -> None:
    base_dsn = _require_dsn(DSN_ENV)
    _require_pg18_clis()
    psycopg = _require_pg_module()

    with _disposable_database(base_dsn) as src_dsn, _disposable_database(base_dsn) as dst_dsn:
        _ensure_d4_roles(psycopg, src_dsn)
        _ensure_d4_roles(psycopg, dst_dsn)
        d4_world = build_ephemeral_b2_world(tmp_path / "r05_d4", checkpoint_epoch=0)
        pins = d4_world["pins"]
        with psycopg.connect(src_dsn, autocommit=False) as super_conn:
            admin.apply_schema(super_conn, include_roles=False)
        with _d4_role_connect(psycopg, src_dsn, "smart_ads_d4_admin") as adm_conn:
            admin.install_installation(
                adm_conn, pins=pins, config_bytes=canonicalize_jcs(d4_world["config"]),
                head_locator=d4_world["head"][1], key_head_epoch=d4_world["head"][0]["epoch"],
                checkpoint_locator=d4_world["checkpoint"][1], floor_epoch=0,
                floor_head_digest=None, last_clock_lower_utc=DEFAULT_NOW,
            )
        d4_rt = open_protected_runtime(
            connection_factory=lambda: _d4_role_connect(psycopg, src_dsn, "smart_ads_d4_runtime"),
            pins=pins, clock_provider=constant_clock(),
        )
        head_digest = d4_world["head"][1]["content_digest"]
        d4_rt.compare_and_swap(
            pins.checkpoint_register, Floor(0, None, "v:1"), Floor(1, head_digest, "v:2"),
            pins.head_register, d4_world["head"][1],
        )

        cat_schema = f"cat_r05_{uuid.uuid4().hex[:10]}"
        ev_schema = f"ev_r05_{uuid.uuid4().hex[:10]}"
        with _autocommit_connect(psycopg, src_dsn) as conn:
            conn.execute(f"CREATE SCHEMA {cat_schema}")
            conn.execute(f"CREATE SCHEMA {ev_schema}")
        CatalogLedger(lambda: _autocommit_connect(psycopg, src_dsn, cat_schema), CAT_PG_DIALECT).install_schema()
        install_ledger_event_schema(lambda: _autocommit_connect(psycopg, src_dsn, ev_schema))

        cat_world = new_fs_world(tmp_path / "r05_store")
        _, gen1 = cat_world.build_genesis_generation(tag="r05-1")
        cat_svc = make_service(BackendSpec("postgresql", src_dsn, cat_schema), tmp_path / "r05_store", cat_world.epoch0_loc.content_digest)
        cat_svc.install_genesis()
        cut1 = cat_svc.commit_partition_cut(
            cut_id="cut:r05-1", cas_linearization_id="lin:r05-1", committed_at_utc="2026-12-14T00:00:00Z",
            expected_old_catalog_locator=cat_world.epoch0_loc, expected_old_catalog_epoch=0,
            generation_manifest_locator=gen1, new_catalog_id="catalog:r05-1", genesis_record_locator=cat_world.genesis_loc,
        )
        ev1 = append_ledger_event(
            lambda: _autocommit_connect(psycopg, src_dsn, ev_schema),
            runtime_kind="catalog", event_type="catalog_cut_committed", entity_ref="cut:r05-1",
            recorded_at_utc="2026-12-14T00:00:00Z",
        )

        # Dump epoch 1 before advancing source catalog to epoch 2
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema="smart_ads_d4", preserve_ownership=True)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=cat_schema, preserve_ownership=False)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=ev_schema, preserve_ownership=False)

        gen2 = second_generation(cat_world, cut1[1], cut1[3], tag="r05-2")
        cut2 = cat_svc.commit_partition_cut(
            cut_id="cut:r05-2", cas_linearization_id="lin:r05-2", committed_at_utc="2026-12-14T00:01:00Z",
            expected_old_catalog_locator=cut1[1], expected_old_catalog_epoch=1,
            generation_manifest_locator=gen2, new_catalog_id="catalog:r05-2",
        )
        ev2 = append_ledger_event(
            lambda: _autocommit_connect(psycopg, src_dsn, ev_schema),
            runtime_kind="catalog", event_type="catalog_cut_committed", entity_ref="cut:r05-2",
            recorded_at_utc="2026-12-14T00:01:00Z",
        )

        store = InMemoryExternalAnchorStore()
        store.publish_anchor(ExternalAnchorRecord(
            anchor_id="anchor:epoch2", anchor_seq=1,
            catalog_head_epoch=2, catalog_head_digest=cut2[1].content_digest,
            d4_floor_epoch=1, d4_floor_head_digest=head_digest,
            ledger_event_seq=ev2.event_seq, ledger_event_digest=ev2.event_digest,
            anchored_at_utc="2026-12-14T00:01:05Z", signature_digest="sha256:" + "c" * 64,
        ))

        dst_cat = make_service(BackendSpec("postgresql", dst_dsn, cat_schema), tmp_path / "r05_store", cat_world.epoch0_loc.content_digest)
        dst_rep = dst_cat.reconcile()
        dst_d4 = open_protected_runtime(
            connection_factory=lambda: _d4_role_connect(psycopg, dst_dsn, "smart_ads_d4_runtime"),
            pins=pins, clock_provider=constant_clock(),
        )
        _, dst_floor = dst_d4.read_checkpoint(pins.checkpoint_register)
        dst_events = export_ledger_events(lambda: _autocommit_connect(psycopg, dst_dsn, ev_schema))
        assert dst_rep.head_epoch == 1 and dst_events == (ev1,)

        with pytest.raises(ExternalAnchorError, match="catalog head regressed"):
            verify_restored_against_external_anchor(
                anchor_port=store, verifier=_PassAnchorVerifier(),
                catalog_head_epoch=dst_rep.head_epoch, catalog_head_digest=dst_rep.head_digest,
                d4_floor_epoch=dst_floor.epoch, d4_floor_head_digest=dst_floor.head_digest,
                ledger_event_seq=dst_events[-1].event_seq, ledger_event_digest=dst_events[-1].event_digest,
            )

        # Matching state (source at epoch 2) passes cleanly
        src_rep = cat_svc.reconcile()
        src_events = export_ledger_events(lambda: _autocommit_connect(psycopg, src_dsn, ev_schema))
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_PassAnchorVerifier(),
            catalog_head_epoch=src_rep.head_epoch, catalog_head_digest=src_rep.head_digest,
            d4_floor_epoch=dst_floor.epoch, d4_floor_head_digest=dst_floor.head_digest,
            ledger_event_seq=src_events[-1].event_seq, ledger_event_digest=src_events[-1].event_digest,
        )


def test_pg18_ledger_event_append_only_triggers_and_a19_observability_snapshot(tmp_path: Path) -> None:
    base_dsn = _require_dsn(DSN_ENV)
    psycopg = _require_pg_module()

    with _disposable_database(base_dsn) as db_dsn:
        ev_schema = f"ev_obs_{uuid.uuid4().hex[:10]}"
        prov_schema = f"prov_obs_{uuid.uuid4().hex[:10]}"
        cat_schema = f"cat_obs_{uuid.uuid4().hex[:10]}"
        with _autocommit_connect(psycopg, db_dsn) as conn:
            conn.execute(f"CREATE SCHEMA {ev_schema}")
            conn.execute(f"CREATE SCHEMA {prov_schema}")
            conn.execute(f"CREATE SCHEMA {cat_schema}")

        install_ledger_event_schema(lambda: _autocommit_connect(psycopg, db_dsn, ev_schema))
        assert verify_ledger_event_schema(lambda: _autocommit_connect(psycopg, db_dsn, ev_schema)) == ev_schema

        ev1 = append_ledger_event(
            lambda: _autocommit_connect(psycopg, db_dsn, ev_schema),
            runtime_kind="provider", event_type="reservation_created", entity_ref="res:1",
            nonce="nonce-obs-1", recorded_at_utc="2026-12-14T00:00:00Z",
        )
        ev2 = append_ledger_event(
            lambda: _autocommit_connect(psycopg, db_dsn, ev_schema),
            runtime_kind="provider", event_type="reservation_in_doubt", entity_ref="res:1",
            nonce="nonce-obs-1", recorded_at_utc="2026-12-14T00:00:05Z",
        )
        assert export_ledger_events(lambda: _autocommit_connect(psycopg, db_dsn, ev_schema)) == (ev1, ev2)

        with _autocommit_connect(psycopg, db_dsn, ev_schema) as pconn:
            for bad_sql in (
                "UPDATE ledger_event SET entity_ref = 'tampered'",
                "DELETE FROM ledger_event",
                "TRUNCATE TABLE ledger_event",
                "INSERT INTO ledger_event VALUES (4, 'provider', 'reservation_created', 'res:x', NULL, '2026-12-14T00:00:10Z', 'sha256:" + "0" * 64 + "', 'sha256:" + "1" * 64 + "')",
            ):
                with pytest.raises(psycopg.errors.CheckViolation):
                    pconn.execute(bad_sql)
            pconn.execute("ALTER TABLE ledger_event DISABLE TRIGGER ledger_event_append_only")
            with pytest.raises(LedgerEventError, match="triggers missing or tampered"):
                verify_ledger_event_schema(lambda: _autocommit_connect(psycopg, db_dsn, ev_schema))
            pconn.execute("ALTER TABLE ledger_event ENABLE ALWAYS TRIGGER ledger_event_append_only")

        # Seed provider + catalog and collect §6 observability snapshot without leaking any sensitive string.
        apply_pg_migrations(lambda: _autocommit_connect(psycopg, db_dsn, prov_schema))
        CatalogLedger(lambda: _autocommit_connect(psycopg, db_dsn, cat_schema), CAT_PG_DIALECT).install_schema()
        prov_spec = ProviderBackendSpec("postgresql", db_dsn, prov_schema)
        b1, svc1, exe1 = _make_actors(open_ledger(prov_spec), nonce="obs-con", issued="2026-11-11T14:58:00Z")
        loc1 = svc1.reserve_admitted_call(admitted_collection_locator=b1.locator, call_side="operational")
        execute_live_call(
            executor=exe1, bundle=b1, call_side="operational", reservation_locator=loc1,
            inventory_port=_app.SpyInventoryPort(_app._make_expected_inventory(registry_snapshot_locator=b1.admitted.registry_snapshot_locator)),
        )
        from tools.provider_runtime.reservation_ledger import PHASE_CLAIMED  # noqa: PLC0415

        prov_ledger = open_ledger(prov_spec)
        _, svc2, _ = _make_actors(prov_ledger, nonce="obs-id", issued="2026-11-11T14:58:00Z")
        loc2 = svc2.reserve_admitted_call(admitted_collection_locator=b1.locator, call_side="operational")
        row2 = prov_ledger.get(loc2)
        assert row2 is not None
        prov_ledger.claim(row2.key)
        prov_ledger.mark_in_doubt(row2.key, reason="ambiguous_external_effect", failure_code="obs_probe", phases=(PHASE_CLAIMED,))

        cat_world = new_fs_world(tmp_path / "obs_cat_store")
        _, gen = cat_world.build_genesis_generation(tag="obs")
        cat_svc = make_service(BackendSpec("postgresql", db_dsn, cat_schema), tmp_path / "obs_cat_store", cat_world.epoch0_loc.content_digest)
        cat_svc.install_genesis()
        cat_svc.commit_partition_cut(
            cut_id="cut:obs-1", cas_linearization_id="lin:obs-1", committed_at_utc="2026-12-14T00:00:00Z",
            expected_old_catalog_locator=cat_world.epoch0_loc, expected_old_catalog_epoch=0,
            generation_manifest_locator=gen, new_catalog_id="catalog:obs-1", genesis_record_locator=cat_world.genesis_loc,
        )

        sink = InMemoryRedactedSink()
        collect_pg_observability_snapshot(
            lambda: _autocommit_connect(psycopg, db_dsn),
            provider_schema=prov_schema, catalog_schema=cat_schema,
            observed_at_utc="2026-12-14T00:05:00Z", sink=sink,
        )
        vals = {dict(r.labels).get("state", r.signal_name): r.value for r in sink.records()}
        assert vals == {"reserved": 0, "consumed": 1, "in_doubt": 1, "open_cut_intent_total": 0}
        assert len(sink.alerts()) == 1 and sink.alerts()[0].signal_name == "reservation_state_total"
        raw_out = sink.canonical_json()
        for sensitive in (b"obs-con", b"obs-id", b"host=", b"dbname=", b"tenant:", b"campaign:", b"restore_drill_"):
            assert sensitive not in raw_out
