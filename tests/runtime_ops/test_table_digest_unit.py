"""Unit tests (no PostgreSQL required) for ``tools.runtime_ops``."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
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
    verify_inventory_parity,
)


def test_table_digest_is_deterministic_and_type_distinct() -> None:
    c1, d1 = compute_table_digest("reservation", [("a", 1, True, b"abc")])
    c2, d2 = compute_table_digest("reservation", [("a", 1, True, bytearray(b"abc"))])
    assert (c1, d1) == (1, d2)
    assert c2 == 1

    # bytes vs string vs literal dict cannot collide
    _, d_bytes = compute_table_digest("reservation", [(b"abc",)])
    _, d_str = compute_table_digest("reservation", [("abc",)])
    _, d_dict_str = compute_table_digest("reservation", [('{"$bytes_hex":"616263"}',)])
    assert len({d_bytes, d_str, d_dict_str}) == 3

    # bool vs int cannot collide
    _, d_bool = compute_table_digest("reservation", [(True,)])
    _, d_int = compute_table_digest("reservation", [(1,)])
    assert d_bool != d_int

    with pytest.raises(RestoreVerificationError, match="unsupported column value type"):
        compute_table_digest("reservation", [(object(),)])


def test_identifier_validation_blocks_injection_and_uppercase() -> None:
    for bad in ("", "Reservation", "bad; DROP TABLE x", "a-b", "1abc", "a" * 64):
        with pytest.raises(ClosedValidationError, match="invalid PostgreSQL identifier"):
            compute_table_digest(bad, [])
        with pytest.raises(ClosedValidationError, match="invalid PostgreSQL identifier"):
            compute_schema_inventory(lambda: None, runtime_kind="provider", schema_name=bad)

    with pytest.raises(ClosedValidationError, match="unknown runtime_kind"):
        compute_schema_inventory(lambda: None, runtime_kind="unknown", schema_name="public")


def test_inventory_parity_and_drill_report_validation() -> None:
    t1 = TableSnapshotDigest("prov", "consumption", 1, "sha256:" + "a" * 64)
    inv_a = SchemaInventoryDigest("provider", "prov", (t1,), combine_table_digests("provider", (t1,)))
    inv_b = SchemaInventoryDigest("provider", "prov", (t1,), combine_table_digests("provider", (t1,)))
    verify_inventory_parity(inv_a, inv_b)

    inv_diff_digest = SchemaInventoryDigest(
        "provider", "prov", (replace(t1, digest="sha256:" + "b" * 64),), combine_table_digests("provider", (t1,)),
    )
    with pytest.raises(RestoreVerificationError, match="table count or digest mismatch"):
        verify_inventory_parity(inv_a, inv_diff_digest)

    inv_diff_schema = replace(inv_b, schema_name="prov_other")
    with pytest.raises(RestoreVerificationError, match="schema_name mismatch"):
        verify_inventory_parity(inv_a, inv_diff_schema)
    verify_inventory_parity(inv_a, inv_diff_schema, allow_schema_rename=True)

    report = build_restore_drill_report(
        drill_id="R-07",
        source_system_id="sys-a",
        target_system_id="sys-b",
        rto_ms=42,
        source_inventories=(inv_a,),
        target_inventories=(inv_b,),
        d4_verified=True,
        catalog_verified=True,
        provider_verified=True,
    )
    assert report.canonical_json()

    with pytest.raises(RestoreVerificationError, match="distinct PostgreSQL instances"):
        build_restore_drill_report(
            drill_id="R-07", source_system_id="same", target_system_id="same", rto_ms=10,
            source_inventories=(inv_a,), target_inventories=(inv_b,),
            d4_verified=True, catalog_verified=True, provider_verified=True,
        )
    with pytest.raises(ClosedValidationError, match="unsupported drill_id"):
        build_restore_drill_report(
            drill_id="R-99", source_system_id="a", target_system_id="b", rto_ms=10,
            source_inventories=(inv_a,), target_inventories=(inv_b,),
            d4_verified=True, catalog_verified=True, provider_verified=True,
        )
    with pytest.raises(ClosedValidationError, match="invalid rto_ms"):
        build_restore_drill_report(
            drill_id="R-01", source_system_id="a", target_system_id="a", rto_ms=-1,
            source_inventories=(inv_a,), target_inventories=(inv_b,),
            d4_verified=True, catalog_verified=True, provider_verified=True,
        )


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
