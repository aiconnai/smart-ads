"""Unit tests (no PostgreSQL required) for ``tools.runtime_ops``."""
from __future__ import annotations

from dataclasses import replace
import json
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, MIN_JCS_SAFE_INT
from smart_ads.contracts.scalars import ClosedValidationError
from tools.provider_runtime.ports import LedgerIntegrityError
from tools.runtime_ops import (
    RestoreVerificationError,
    RuntimeOpsError,
    SchemaInventoryDigest,
    TableSnapshotDigest,
    build_restore_drill_report,
    combine_table_digests,
    compute_schema_inventory,
    compute_table_digest,
    read_pg_system_identifier,
    verify_catalog_post_restore,
    verify_d4_post_restore,
    verify_inventory_parity,
    verify_provider_post_restore,
)
from tools.runtime_ops.table_digest import _RUNTIME_TABLE_SPECS


def _make_inventory(
    runtime_kind: str,
    schema_name: str,
    *,
    overrides: dict[str, tuple[int, str]] | None = None,
) -> SchemaInventoryDigest:
    ov = overrides or {}
    tables = tuple(
        TableSnapshotDigest(
            schema_name=schema_name,
            table_name=tname,
            row_count=ov[tname][0] if tname in ov else 1,
            digest=ov[tname][1] if tname in ov else "sha256:" + "a" * 64,
        )
        for tname, _, _ in _RUNTIME_TABLE_SPECS[runtime_kind]
    )
    return SchemaInventoryDigest(
        runtime_kind=runtime_kind,
        schema_name=schema_name,
        tables=tables,
        combined_digest=combine_table_digests(runtime_kind, tables),
    )


def test_table_digest_is_deterministic_and_type_distinct() -> None:
    c1, d1 = compute_table_digest("reservation", [(None, "a", 1, True, b"abc")])
    c2, d2 = compute_table_digest("reservation", [(None, "a", 1, True, bytearray(b"abc"))])
    c3, d3 = compute_table_digest("reservation", [(None, "a", 1, True, memoryview(b"abc"))])
    assert (c1, d1) == (1, d2) == (1, d3)
    assert c2 == 1 and c3 == 1

    # bytes vs JSON string literal cannot collide; literal dict & float rejected
    _, d_bytes = compute_table_digest("reservation", [(b"abc",)])
    _, d_str = compute_table_digest("reservation", [("abc",)])
    _, d_dict_str = compute_table_digest("reservation", [('{"$bytes_hex":"616263"}',)])
    assert len({d_bytes, d_str, d_dict_str}) == 3

    # bool vs int vs None cannot collide
    _, d_bool = compute_table_digest("reservation", [(True,)])
    _, d_int = compute_table_digest("reservation", [(1,)])
    _, d_none = compute_table_digest("reservation", [(None,)])
    assert len({d_bool, d_int, d_none}) == 3

    # empty rows, row-order sensitivity, and table-name domain separation
    c_empty, d_empty_a = compute_table_digest("reservation", [])
    _, d_empty_b = compute_table_digest("consumption", [])
    assert c_empty == 0 and d_empty_a != d_empty_b
    _, d_ab = compute_table_digest("reservation", [("a",), ("b",)])
    _, d_ba = compute_table_digest("reservation", [("b",), ("a",)])
    assert d_ab != d_ba

    for bad in (object(), 1.5, {"$bytes_hex": "61"}):
        with pytest.raises(RestoreVerificationError, match="unsupported column value type"):
            compute_table_digest("reservation", [(bad,)])

    for out_of_range in (MAX_JCS_SAFE_INT + 1, MIN_JCS_SAFE_INT - 1):
        with pytest.raises(RestoreVerificationError, match="integer outside safe JCS range") as exc_info:
            compute_table_digest("reservation", [(out_of_range,)])
        assert str(out_of_range) not in str(exc_info.value)


def test_identifier_validation_blocks_injection_and_uppercase() -> None:
    for bad in ("", "Reservation", "bad; DROP TABLE x", "a-b", "1abc", "a" * 64):
        with pytest.raises(ClosedValidationError, match="invalid PostgreSQL identifier"):
            compute_table_digest(bad, [])
        with pytest.raises(ClosedValidationError, match="invalid PostgreSQL identifier"):
            compute_schema_inventory(lambda: None, runtime_kind="provider", schema_name=bad)

    with pytest.raises(ClosedValidationError, match="unknown runtime_kind"):
        compute_schema_inventory(lambda: None, runtime_kind="unknown", schema_name="public")


def test_inventory_parity_rejections_and_rename() -> None:
    inv_a = _make_inventory("provider", "prov")
    inv_b = _make_inventory("provider", "prov")
    verify_inventory_parity(inv_a, inv_b)

    inv_diff_digest = _make_inventory("provider", "prov", overrides={"consumption": (1, "sha256:" + "b" * 64)})
    with pytest.raises(RestoreVerificationError, match="table count or digest mismatch"):
        verify_inventory_parity(inv_a, inv_diff_digest)

    inv_diff_count = _make_inventory("provider", "prov", overrides={"consumption": (2, "sha256:" + "a" * 64)})
    with pytest.raises(RestoreVerificationError, match="table count or digest mismatch"):
        verify_inventory_parity(inv_a, inv_diff_count)

    inv_diff_schema = _make_inventory("provider", "prov_other")
    with pytest.raises(RestoreVerificationError, match="schema_name mismatch"):
        verify_inventory_parity(inv_a, inv_diff_schema)
    verify_inventory_parity(inv_a, inv_diff_schema, allow_schema_rename=True)

    with pytest.raises(ClosedValidationError, match="allow_schema_rename must be bool"):
        verify_inventory_parity(inv_a, inv_diff_schema, allow_schema_rename="false")  # type: ignore[arg-type]

    cat_inv = _make_inventory("catalog", "cat")
    with pytest.raises(RestoreVerificationError, match="runtime_kind mismatch"):
        verify_inventory_parity(inv_a, cat_inv)

    # Unvalidated / forged / partial / misordered inventories rejected
    forged_bogus = SchemaInventoryDigest("bogus", "s", (), "not-a-digest")
    with pytest.raises(RestoreVerificationError, match="unknown runtime_kind"):
        verify_inventory_parity(forged_bogus, forged_bogus)

    partial = SchemaInventoryDigest(
        "provider", "prov", (inv_a.tables[0],), combine_table_digests("provider", (inv_a.tables[0],)),
    )
    with pytest.raises(RestoreVerificationError, match="missing or out of order"):
        verify_inventory_parity(partial, partial)

    reordered_tables = tuple(reversed(inv_a.tables))
    reordered = SchemaInventoryDigest("provider", "prov", reordered_tables, combine_table_digests("provider", reordered_tables))
    with pytest.raises(RestoreVerificationError, match="missing or out of order"):
        verify_inventory_parity(reordered, reordered)

    bad_table_digest = replace(inv_a, tables=(replace(inv_a.tables[0], digest="sha256:bad"), *inv_a.tables[1:]))
    with pytest.raises(RestoreVerificationError, match="invalid table digest"):
        verify_inventory_parity(bad_table_digest, bad_table_digest)

    forged_combined = replace(inv_a, combined_digest="sha256:" + "f" * 64)
    with pytest.raises(RestoreVerificationError, match="combined inventory digest mismatch"):
        verify_inventory_parity(forged_combined, forged_combined)


def test_build_restore_drill_report_validation() -> None:
    d4_inv = _make_inventory("d4", "smart_ads_d4")
    cat_inv = _make_inventory("catalog", "cat")
    prov_inv = _make_inventory("provider", "prov")
    all_invs = (d4_inv, cat_inv, prov_inv)

    report = build_restore_drill_report(
        drill_id="R-07", source_system_id="sys-a", target_system_id="sys-b", rto_ms=42,
        source_inventories=all_invs, target_inventories=all_invs,
        d4_verified=True, catalog_verified=True, provider_verified=True,
    )
    parsed = json.loads(report.canonical_json())
    assert parsed["drill_id"] == "R-07"
    assert parsed["rto_ms"] == 42
    assert parsed["source_system_id"] == "sys-a"
    assert parsed["target_system_id"] == "sys-b"
    assert parsed["d4_verified"] and parsed["catalog_verified"] and parsed["provider_verified"]

    r06 = build_restore_drill_report(
        drill_id="R-06", source_system_id="sys-a", target_system_id="sys-a", rto_ms=5,
        source_inventories=(cat_inv,), target_inventories=(cat_inv,),
        d4_verified=False, catalog_verified=True, provider_verified=False,
    )
    assert r06.catalog_verified is True

    # False flags, missing required runtimes, duplicates, and orphan True flags must fail closed
    with pytest.raises(RestoreVerificationError, match="verification flag must be True"):
        build_restore_drill_report(
            drill_id="R-07", source_system_id="sys-a", target_system_id="sys-b", rto_ms=10,
            source_inventories=all_invs, target_inventories=all_invs,
            d4_verified=True, catalog_verified=False, provider_verified=True,
        )
    with pytest.raises(RestoreVerificationError, match="verification flag must be True"):
        build_restore_drill_report(
            drill_id="R-06", source_system_id="sys-a", target_system_id="sys-a", rto_ms=10,
            source_inventories=(cat_inv,), target_inventories=(cat_inv,),
            d4_verified=False, catalog_verified=False, provider_verified=False,
        )
    with pytest.raises(RestoreVerificationError, match="missing required runtime inventories"):
        build_restore_drill_report(
            drill_id="R-01", source_system_id="sys-a", target_system_id="sys-a", rto_ms=10,
            source_inventories=(prov_inv,), target_inventories=(prov_inv,),
            d4_verified=False, catalog_verified=False, provider_verified=True,
        )
    with pytest.raises(RestoreVerificationError, match="duplicate runtime_kind"):
        build_restore_drill_report(
            drill_id="R-06", source_system_id="sys-a", target_system_id="sys-a", rto_ms=10,
            source_inventories=(cat_inv, cat_inv), target_inventories=(cat_inv, cat_inv),
            d4_verified=False, catalog_verified=True, provider_verified=False,
        )
    with pytest.raises(RestoreVerificationError, match="without matching inventory"):
        build_restore_drill_report(
            drill_id="R-06", source_system_id="sys-a", target_system_id="sys-a", rto_ms=10,
            source_inventories=(cat_inv,), target_inventories=(cat_inv,),
            d4_verified=True, catalog_verified=True, provider_verified=False,
        )

    # Distinctness, system_id whitespace/type, rto_ms, flags, and inventory counts
    with pytest.raises(RestoreVerificationError, match="distinct PostgreSQL instances"):
        build_restore_drill_report(
            drill_id="R-07", source_system_id="same", target_system_id="same", rto_ms=10,
            source_inventories=all_invs, target_inventories=all_invs,
            d4_verified=True, catalog_verified=True, provider_verified=True,
        )
    for bad_sys in ("", "   ", " 744", "744 ", "74 4", 744):
        with pytest.raises(ClosedValidationError, match="system_identifier required"):
            build_restore_drill_report(
                drill_id="R-07", source_system_id=bad_sys, target_system_id="sys-b", rto_ms=10,  # type: ignore[arg-type]
                source_inventories=all_invs, target_inventories=all_invs,
                d4_verified=True, catalog_verified=True, provider_verified=True,
            )
    for bad_rto in (-1, True, MAX_JCS_SAFE_INT + 1):
        with pytest.raises(ClosedValidationError, match="invalid rto_ms"):
            build_restore_drill_report(
                drill_id="R-01", source_system_id="a", target_system_id="a", rto_ms=bad_rto,  # type: ignore[arg-type]
                source_inventories=all_invs, target_inventories=all_invs,
                d4_verified=True, catalog_verified=True, provider_verified=True,
            )
    with pytest.raises(ClosedValidationError, match="unsupported drill_id"):
        build_restore_drill_report(
            drill_id="R-99", source_system_id="a", target_system_id="b", rto_ms=10,
            source_inventories=all_invs, target_inventories=all_invs,
            d4_verified=True, catalog_verified=True, provider_verified=True,
        )
    with pytest.raises(ClosedValidationError, match="boolean verification flags required"):
        build_restore_drill_report(
            drill_id="R-06", source_system_id="a", target_system_id="a", rto_ms=10,
            source_inventories=(cat_inv,), target_inventories=(cat_inv,),
            d4_verified=0, catalog_verified=True, provider_verified=False,  # type: ignore[arg-type]
        )
    with pytest.raises(RestoreVerificationError, match="inventory count mismatch"):
        build_restore_drill_report(
            drill_id="R-06", source_system_id="a", target_system_id="a", rto_ms=10,
            source_inventories=(), target_inventories=(),
            d4_verified=False, catalog_verified=True, provider_verified=False,
        )
    with pytest.raises(RestoreVerificationError, match="inventory count mismatch"):
        build_restore_drill_report(
            drill_id="R-06", source_system_id="a", target_system_id="a", rto_ms=10,
            source_inventories=(cat_inv, prov_inv), target_inventories=(cat_inv,),
            d4_verified=False, catalog_verified=True, provider_verified=False,
        )


class _FakeCursor:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._rows: list[tuple[Any, ...]] = []
        self.queries: list[str] = []

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self.queries.append(sql)
        self._rows = list(self._handler(sql, params))

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
        out, self._rows = self._rows[:size], self._rows[size:]
        return out

    def close(self) -> None:
        pass


class _FakeConn:
    autocommit = True

    def __init__(self, cur: _FakeCursor) -> None:
        self._cur = cur

    def cursor(self) -> _FakeCursor:
        return self._cur

    def close(self) -> None:
        pass


def test_compute_schema_inventory_sql_quoting_collation_and_column_drift() -> None:
    prov_specs = _RUNTIME_TABLE_SPECS["provider"]
    ok_classes = [(t, "r", "p") for t, _, _ in prov_specs]
    ok_attrs = [(t, c) for t, _, cols in prov_specs for c in cols]

    def make_handler(
        *,
        classes: list[tuple[str, str, str]] = ok_classes,
        attrs: list[tuple[str, str]] = ok_attrs,
        boom_on_select: bool = False,
    ) -> Any:
        def handler(sql: str, _params: tuple[Any, ...]) -> list[tuple[Any, ...]]:
            if "FROM pg_catalog.pg_class" in sql:
                return classes
            if "FROM pg_catalog.pg_attribute" in sql:
                return attrs
            if boom_on_select and sql.startswith("SELECT "):
                raise RuntimeError("postgresql://secret_host/secret_db")
            if 'FROM "order"."reservation_schema_migrations"' in sql:
                return [(20260101,), (20261212,)]
            return []

        return handler

    cur_ok = _FakeCursor(make_handler())
    inv = compute_schema_inventory(lambda: _FakeConn(cur_ok), runtime_kind="provider", schema_name="order")
    assert inv.schema_name == "order"
    assert inv.tables[2].row_count == 2
    assert "SET LOCAL search_path = pg_catalog" in cur_ok.queries
    selects = [q for q in cur_ok.queries if q.startswith("SELECT ") and 'FROM "order".' in q]
    assert len(selects) == 3
    assert '"authorization_digest" COLLATE "C", "nonce" COLLATE "C"' in selects[0]
    assert 'ORDER BY "version"' in selects[2] and 'COLLATE "C"' not in selects[2]

    for bad_classes in (
        ok_classes[:-1],
        [*ok_classes, ("extra_tbl", "r", "p")],
        [(ok_classes[0][0], "r", "u"), *ok_classes[1:]],
        [(ok_classes[0][0], "v", "p"), *ok_classes[1:]],
    ):
        with pytest.raises(RestoreVerificationError, match="missing, extra, or non-persistent"):
            compute_schema_inventory(
                lambda c=bad_classes: _FakeConn(_FakeCursor(make_handler(classes=c))),
                runtime_kind="provider", schema_name="prov",
            )

    for bad_attrs in (ok_attrs[:-1], [*ok_attrs, ("reservation", "extra_drift")]):
        with pytest.raises(RestoreVerificationError, match="columns missing or drifted"):
            compute_schema_inventory(
                lambda a=bad_attrs: _FakeConn(_FakeCursor(make_handler(attrs=a))),
                runtime_kind="provider", schema_name="prov",
            )

    cur_boom = _FakeCursor(make_handler(boom_on_select=True))
    with pytest.raises(RuntimeOpsError, match="^runtime_ops: storage_unavailable$") as exc_info:
        compute_schema_inventory(lambda: _FakeConn(cur_boom), runtime_kind="provider", schema_name="prov")
    assert "ROLLBACK" in cur_boom.queries and exc_info.value.__cause__ is None

    for bad_row in ([], [(None,)], [("",)], [(123,)]):
        cur_sys = _FakeCursor(lambda sql, _p, r=bad_row: r if "pg_control_system" in sql else [])
        with pytest.raises(RuntimeOpsError, match="missing system_identifier"):
            read_pg_system_identifier(lambda c=cur_sys: _FakeConn(c))
        assert "SET LOCAL search_path = pg_catalog" in cur_sys.queries
        assert "ROLLBACK" not in cur_sys.queries


def test_post_restore_helpers_fail_closed() -> None:
    # --- D4 ---
    pins = SimpleNamespace(head_register="hreg", checkpoint_register="creg")
    floor = SimpleNamespace(epoch=1, head_digest="sha256:" + "1" * 64)
    head_loc = {"content_digest": "sha256:" + "1" * 64}
    d4_rt = SimpleNamespace(
        pins=pins,
        read_head=lambda _reg: head_loc,
        read_checkpoint=lambda _reg: (None, floor),
        observe_coherent_state_and_clock=lambda: {"key_state_head_locator": head_loc, "floor": floor},
    )
    verify_d4_post_restore(
        d4_rt, expected_head_locator=head_loc, expected_floor_epoch=1, expected_floor_head_digest=floor.head_digest,
    )
    with pytest.raises(RestoreVerificationError, match="missing pins"):
        verify_d4_post_restore(None, expected_head_locator=head_loc, expected_floor_epoch=1, expected_floor_head_digest=None)
    with pytest.raises(ClosedValidationError, match="expected_floor_epoch"):
        verify_d4_post_restore(d4_rt, expected_head_locator=head_loc, expected_floor_epoch=True, expected_floor_head_digest=None)  # type: ignore[arg-type]
    with pytest.raises(RestoreVerificationError, match="restored head mismatch"):
        verify_d4_post_restore(d4_rt, expected_head_locator={"other": 1}, expected_floor_epoch=1, expected_floor_head_digest=floor.head_digest)
    with pytest.raises(RestoreVerificationError, match="restored floor mismatch"):
        verify_d4_post_restore(d4_rt, expected_head_locator=head_loc, expected_floor_epoch=2, expected_floor_head_digest=floor.head_digest)
    d4_bad_obs = SimpleNamespace(
        pins=pins, read_head=d4_rt.read_head, read_checkpoint=d4_rt.read_checkpoint,
        observe_coherent_state_and_clock=lambda: {"key_state_head_locator": {}, "floor": floor},
    )
    with pytest.raises(RestoreVerificationError, match="coherent observation mismatch"):
        verify_d4_post_restore(
            d4_bad_obs, expected_head_locator=head_loc, expected_floor_epoch=1, expected_floor_head_digest=floor.head_digest,
        )
    d4_boom = SimpleNamespace(
        pins=pins,
        read_head=lambda _r: (_ for _ in ()).throw(RuntimeError("dsn=secret")),
        read_checkpoint=d4_rt.read_checkpoint,
        observe_coherent_state_and_clock=d4_rt.observe_coherent_state_and_clock,
    )
    with pytest.raises(RuntimeOpsError, match="^runtime_ops.d4: storage_unavailable$") as d4_exc:
        verify_d4_post_restore(
            d4_boom, expected_head_locator=head_loc, expected_floor_epoch=1, expected_floor_head_digest=floor.head_digest,
        )
    assert "secret" not in str(d4_exc.value)

    # --- Catalog ---
    rep_ok = SimpleNamespace(status="clean", committed_cuts=2, head_digest="sha256:" + "c" * 64, head_epoch=2)
    cat_svc = SimpleNamespace(
        verify_ledger=lambda: 2,
        reconcile=lambda: rep_ok,
        observe_publication=lambda *, cut_id: SimpleNamespace(state="published_verified", snapshot_locator="loc:" + cut_id),
    )
    assert verify_catalog_post_restore(
        cat_svc, expected_head_digest=rep_ok.head_digest, expected_head_epoch=2, published_cut_ids=("cut:1",),
    ) == 2
    with pytest.raises(RestoreVerificationError, match="not installed"):
        verify_catalog_post_restore(SimpleNamespace(__bool__=lambda _self: False), expected_head_digest="sha256:" + "c" * 64, expected_head_epoch=1)
    with pytest.raises(ClosedValidationError, match="expected_head_epoch"):
        verify_catalog_post_restore(cat_svc, expected_head_digest=rep_ok.head_digest, expected_head_epoch=True)  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError, match="published_cut_ids must be a sequence"):
        verify_catalog_post_restore(cat_svc, expected_head_digest=rep_ok.head_digest, expected_head_epoch=2, published_cut_ids="cut:1")
    with pytest.raises(RestoreVerificationError, match="not clean"):
        verify_catalog_post_restore(
            SimpleNamespace(verify_ledger=lambda: 2, reconcile=lambda: SimpleNamespace(status="intent_pending", committed_cuts=2, head_digest=rep_ok.head_digest, head_epoch=2), observe_publication=cat_svc.observe_publication),
            expected_head_digest=rep_ok.head_digest, expected_head_epoch=2,
        )
    with pytest.raises(RestoreVerificationError, match="cut count mismatch"):
        verify_catalog_post_restore(
            SimpleNamespace(verify_ledger=lambda: 1, reconcile=lambda: rep_ok, observe_publication=cat_svc.observe_publication),
            expected_head_digest=rep_ok.head_digest, expected_head_epoch=2,
        )
    with pytest.raises(RestoreVerificationError, match="restored head mismatch"):
        verify_catalog_post_restore(cat_svc, expected_head_digest=rep_ok.head_digest, expected_head_epoch=3)
    with pytest.raises(RestoreVerificationError, match="failed cross-check"):
        verify_catalog_post_restore(
            SimpleNamespace(verify_ledger=lambda: 2, reconcile=lambda: rep_ok, observe_publication=lambda *, cut_id: SimpleNamespace(state="published_verified", snapshot_locator=None)),
            expected_head_digest=rep_ok.head_digest, expected_head_epoch=2, published_cut_ids=("cut:1",),
        )
    with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
        verify_catalog_post_restore(
            SimpleNamespace(verify_ledger=lambda: (_ for _ in ()).throw(ClosedValidationError("SHA-256 mismatch")), reconcile=lambda: rep_ok, observe_publication=cat_svc.observe_publication),
            expected_head_digest=rep_ok.head_digest, expected_head_epoch=2,
        )
    with pytest.raises(RuntimeOpsError, match="^runtime_ops.catalog: storage_unavailable$") as cat_exc:
        verify_catalog_post_restore(
            SimpleNamespace(verify_ledger=lambda: (_ for _ in ()).throw(RuntimeError("dsn=secret")), reconcile=lambda: rep_ok, observe_publication=cat_svc.observe_publication),
            expected_head_digest=rep_ok.head_digest, expected_head_epoch=2,
        )
    assert "secret" not in str(cat_exc.value)

    # --- Provider ---
    rows = {
        "loc_con": SimpleNamespace(key=("k", "con"), state="consumed", in_doubt_reason=None),
        "loc_id": SimpleNamespace(key=("k", "id"), state="in_doubt", in_doubt_reason="ambiguous_external_effect"),
        "loc_res": SimpleNamespace(key=("k", "res"), state="reserved", in_doubt_reason=None),
    }
    cons = {("k", "con"): SimpleNamespace()}
    prov_ledger = SimpleNamespace(get=lambda loc: rows.get(loc), get_consumption=lambda k: cons.get(k))
    assert verify_provider_post_restore(
        prov_ledger, expected_consumed=("loc_con",), expected_in_doubt=("loc_id",), expected_reserved=("loc_res",),
    ) == {"consumed": 1, "in_doubt": 1, "reserved": 1}

    with pytest.raises(RestoreVerificationError, match="invalid ledger"):
        verify_provider_post_restore(None)
    with pytest.raises(ClosedValidationError, match="duplicate expected locator"):
        verify_provider_post_restore(prov_ledger, expected_consumed=("loc_con", "loc_con"))
    with pytest.raises(RestoreVerificationError, match="missing consumption record"):
        verify_provider_post_restore(
            SimpleNamespace(get=rows.get, get_consumption=lambda _k: None), expected_consumed=("loc_con",),
        )
    with pytest.raises(RestoreVerificationError, match="orphan consumption record on in_doubt"):
        verify_provider_post_restore(
            SimpleNamespace(get=rows.get, get_consumption=lambda _k: SimpleNamespace()), expected_in_doubt=("loc_id",),
        )
    with pytest.raises(RestoreVerificationError, match="orphan consumption record on reserved"):
        verify_provider_post_restore(
            SimpleNamespace(get=rows.get, get_consumption=lambda _k: SimpleNamespace()), expected_reserved=("loc_res",),
        )
    with pytest.raises(LedgerIntegrityError, match="tampered"):
        verify_provider_post_restore(
            SimpleNamespace(get=rows.get, get_consumption=lambda _k: (_ for _ in ()).throw(LedgerIntegrityError("tampered"))),
            expected_reserved=("loc_res",),
        )
    bad_id_rows = {"loc_id": SimpleNamespace(key=("k", "id"), state="in_doubt", in_doubt_reason="  ")}
    with pytest.raises(RestoreVerificationError, match="in_doubt row missing reason"):
        verify_provider_post_restore(SimpleNamespace(get=bad_id_rows.get, get_consumption=lambda _k: None), expected_in_doubt=("loc_id",))
    bad_res_rows = {"loc_res": SimpleNamespace(key=("k", "res"), state="reserved", in_doubt_reason="leftover")}
    with pytest.raises(RestoreVerificationError, match="unexpected in_doubt_reason"):
        verify_provider_post_restore(SimpleNamespace(get=bad_res_rows.get, get_consumption=lambda _k: None), expected_reserved=("loc_res",))


def test_connection_validation_and_secret_redaction() -> None:
    closed_calls: list[bool] = []

    class BadConn:
        autocommit = False

        def cursor(self) -> object:
            return SimpleNamespace()

        def close(self) -> None:
            closed_calls.append(True)

    with pytest.raises(ClosedValidationError, match="autocommit"):
        compute_schema_inventory(BadConn, runtime_kind="provider", schema_name="public")
    assert closed_calls == [True]

    def secret_boom() -> object:
        raise RuntimeError("postgresql://user:supersecret@127.0.0.1/db")

    for fn in (
        lambda: compute_schema_inventory(secret_boom, runtime_kind="provider", schema_name="public"),
        lambda: read_pg_system_identifier(secret_boom),
    ):
        with pytest.raises(RuntimeOpsError) as exc_info:
            fn()
        assert str(exc_info.value) == "runtime_ops: storage_unavailable"
        assert "supersecret" not in str(exc_info.value)
        assert exc_info.value.__cause__ is None and exc_info.value.__suppress_context__ is True
