import pytest
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from types import SimpleNamespace
from tools.runtime_host.recovery_inventory import pin


def test_local_object_version_and_ledger(tmp_path):
    layout = SimpleNamespace(head_schema="head", ledger_schemas=("ledger",))
    schemas = dict(head="head", ledger="before")
    db = SimpleNamespace(inventory=lambda: schemas)
    path = tmp_path / "store" / "item"
    path.parent.mkdir()
    path.write_bytes(b"v1")
    store = FilesystemCellObjectStore(path.parent)
    loc = store.put_json_artifact("smart_ads/example/v1", {"$schema": "smart_ads/example/v1"})
    initial = pin(tmp_path, db, layout, references=lambda: [loc])
    schemas["ledger"] = "after"
    assert pin(tmp_path, db, layout, references=lambda: [loc])["inventory"] != initial["inventory"]
    path.write_bytes(b"v2")
    assert pin(tmp_path, db, layout, references=lambda: [loc])["versions"] != initial["versions"]
    path.write_bytes(b"")
    assert len(pin(tmp_path, db, layout, references=lambda: [loc])["versions"]) == 2
    (path.parent / "sha256" / loc.content_digest.split(":")[1]).unlink()
    with pytest.raises((ValueError, FileNotFoundError)):
        pin(tmp_path, db, layout, references=lambda: [loc])
