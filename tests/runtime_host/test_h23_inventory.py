from types import SimpleNamespace
from tools.runtime_host.recovery_inventory import pin


def test_local_object_version_and_ledger(tmp_path):
    layout = SimpleNamespace(head_schema="head", ledger_schemas=("ledger",))
    schemas = dict(head="head", ledger="before")
    db = SimpleNamespace(inventory=lambda: schemas)
    path = tmp_path / "store" / "item"
    path.parent.mkdir()
    path.write_bytes(b"v1")
    initial = pin(tmp_path, db, layout)
    schemas["ledger"] = "after"
    assert pin(tmp_path, db, layout)["inventory"] != initial["inventory"]
    path.write_bytes(b"v2")
    assert pin(tmp_path, db, layout)["versions"] != initial["versions"]
    path.write_bytes(b"")
    assert len(pin(tmp_path, db, layout)["versions"]) == 1
