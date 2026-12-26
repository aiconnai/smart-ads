"""Offline H2.D recovery inventory tests using synthetic public test data."""
import copy
import hashlib
import json
import socket

import pytest

from tools.readiness_ops.private_recovery import inventory


def _sha256(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _flip(raw: bytes, idx: int = 0) -> bytes:
    return raw[:idx] + bytes([raw[idx] ^ 1]) + raw[idx + 1:]


def _baseline():
    db = b"SQLite format 3\x00synthetic-custody-db-v1\x01\xff"
    vol = b"\x00\xffsynthetic-volume-snapshot-block-0001\xfe\x10"
    led = b'{"seq":1,"event":"enroll","custody":"synthetic-h2"}\n'
    objects = {
        "obj:opaque:manifest-001": ("ver-1", b'{"schema":"h2.d","epoch":1}\n'),
        "obj:opaque:payload-002": ("ver-2", b"\x00\x01\x02\xfe\xffbinary-blob"),
        "obj:opaque:marker-003": ("ver-3", b"\x00"),
    }
    return db, vol, led, objects, {oid: ver for oid, (ver, _) in objects.items()}


def test_inventory_contract_and_object_metadata():
    db, vol, led, objects, required = _baseline()
    inv = inventory(db, vol, led, objects, required)
    assert isinstance(inv, dict) and json.loads(json.dumps(inv, sort_keys=True)) == inv
    for key, raw in (("database", db), ("volume", vol), ("ledger", led)):
        assert inv[key] == _sha256(raw) and inv[key].startswith("sha256:")
    expected = {oid: {"version": v, "size": len(r), "digest": _sha256(r)} for oid, (v, r) in objects.items()}
    assert inv["objects"] == expected and all(type(e["size"]) is int for e in inv["objects"].values())


@pytest.mark.parametrize("slots", [(0,), (1,), (2,), (0, 1, 2)])
def test_inventory_rejects_empty_core_bytes(slots):
    args = [b"" if i in slots else v for i, v in enumerate(_baseline())]
    with pytest.raises(ValueError):
        inventory(*args)


def test_inventory_rejects_missing_extra_and_substituted_objects():
    db, vol, led, objects, required = _baseline()
    missing = {k: v for k, v in objects.items() if k != "obj:opaque:payload-002"}
    extra = {**objects, "obj:opaque:unexpected-999": ("ver-9", b"extra")}
    sub = {**missing, "obj:opaque:impostor-002": ("ver-2", objects["obj:opaque:payload-002"][1])}
    for objs, req in ((missing, required), ({}, required), (extra, required), (objects, {}), (sub, required)):
        with pytest.raises(ValueError):
            inventory(db, vol, led, objs, req)


def test_inventory_rejects_altered_and_swapped_versions():
    db, vol, led, objects, required = _baseline()
    oid_a, oid_b = "obj:opaque:manifest-001", "obj:opaque:payload-002"
    cases = [{**objects, oid_a: (v, objects[oid_a][1])} for v in ("ver-2", "VER-1", "ver-1 ", " ver-1", "ver-10", "")]
    cases.append({**objects, oid_a: ("ver-2", objects[oid_a][1]), oid_b: ("ver-1", objects[oid_b][1])})
    for altered in cases:
        with pytest.raises(ValueError):
            inventory(db, vol, led, altered, required)


def test_invariants_determinism_order_immutability_and_isolation():
    db, vol, led, objects, required = _baseline()
    orig_objs, orig_req = copy.deepcopy(objects), copy.deepcopy(required)
    first = inventory(db, vol, led, objects, required)
    second = inventory(db, vol, led, dict(reversed(objects.items())), dict(reversed(required.items())))
    assert first == second and objects == orig_objs and required == orig_req
    assert sum(e["size"] for e in first["objects"].values()) == sum(len(r) for _, r in objects.values())
    swapped = inventory(vol, db, led, objects, required)
    assert swapped["database"] == first["volume"] and swapped["volume"] == first["database"]
    assert swapped["ledger"] == first["ledger"] and swapped["objects"] == first["objects"]
    same_objs = {"opaque:a:b.c": ("v1", b"same-data"), "opaque:d_e-f": ("v2", b"same-data")}
    same = inventory(db, db, led, same_objs, {"opaque:a:b.c": "v1", "opaque:d_e-f": "v2"})
    assert same["database"] == same["volume"] == _sha256(db)
    assert same["objects"]["opaque:a:b.c"]["digest"] == same["objects"]["opaque:d_e-f"]["digest"]
    first["database"], first["objects"]["obj:opaque:manifest-001"]["version"] = "sha256:" + "0" * 64, "tampered"
    first["objects"].clear()
    assert inventory(db, vol, led, objects, required) == second


@pytest.mark.parametrize(("slot", "key"), [(0, "database"), (1, "volume"), (2, "ledger")])
def test_content_drift_core_artifacts(slot, key):
    base_args = _baseline()
    base, raw = inventory(*base_args), base_args[slot]
    for mutated in (_flip(raw), raw + b"\x00", raw[:-1]):
        drifted = inventory(*base_args[:slot], mutated, *base_args[slot + 1:])
        assert drifted != base and drifted[key] == _sha256(mutated) != base[key]
        assert drifted["objects"] == base["objects"]
        assert all(drifted[k] == base[k] for k in ("database", "volume", "ledger") if k != key)


def test_content_drift_objects_and_payload_swap():
    db, vol, led, objects, required = _baseline()
    base = inventory(db, vol, led, objects, required)
    oid, (ver, raw) = "obj:opaque:payload-002", objects["obj:opaque:payload-002"]
    flipped = inventory(db, vol, led, {**objects, oid: (ver, _flip(raw, 4))}, required)
    assert flipped["objects"][oid] == {"version": ver, "size": len(raw), "digest": _sha256(_flip(raw, 4))}
    assert flipped["objects"][oid]["digest"] != base["objects"][oid]["digest"]
    assert all(flipped[k] == base[k] for k in ("database", "volume", "ledger"))
    assert all(flipped["objects"][k] == base["objects"][k] for k in objects if k != oid)
    for mutated in (raw + b"\xff", raw[:-1]):
        resized = inventory(db, vol, led, {**objects, oid: (ver, mutated)}, required)
        assert resized["objects"][oid] == {"version": ver, "size": len(mutated), "digest": _sha256(mutated)}
        assert resized["objects"][oid]["size"] != base["objects"][oid]["size"]
    req = {"obj:a": "v1", "obj:b": "v2"}
    pa = inventory(db, vol, led, {"obj:a": ("v1", b"alpha-01"), "obj:b": ("v2", b"bravo-02")}, req)["objects"]
    pb = inventory(db, vol, led, {"obj:a": ("v1", b"bravo-02"), "obj:b": ("v2", b"alpha-01")}, req)["objects"]
    assert pb["obj:a"]["digest"] == pa["obj:b"]["digest"] != pa["obj:a"]["digest"] == pb["obj:b"]["digest"]


def test_offline_roundtrip_and_no_network(tmp_path, monkeypatch):
    def _deny(*_a, **_kw):
        raise AssertionError("network access forbidden")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    db, vol, led, objects, required = _baseline()
    base = inventory(db, vol, led, objects, required)
    core = [tmp_path / n for n in ("db.sqlite", "vol.img", "led.jsonl")]
    objs = {oid: tmp_path / f"obj-{i}.bin" for i, oid in enumerate(objects)}
    for p, raw in (*zip(core, (db, vol, led)), *((p, objects[oid][1]) for oid, p in objs.items())):
        p.write_bytes(raw)
    reloaded = {oid: (objects[oid][0], p.read_bytes()) for oid, p in objs.items()}
    assert inventory(*(p.read_bytes() for p in core), reloaded, required) == base
    core[2].write_bytes(_flip(led, 5))
    drifted = inventory(*(p.read_bytes() for p in core), reloaded, required)
    assert drifted["ledger"] != base["ledger"] and drifted["objects"] == base["objects"]
    assert drifted["database"] == base["database"] and drifted["volume"] == base["volume"]
