"""NON-PRODUCTION. Bind local immutable versions and ledger to an isolated restore."""
from io import BytesIO
from smart_ads.contracts.jcs import canonicalize_jcs
from tools.runtime_host import joint_backup
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.private_recovery import inventory


def export(volume, database, layout):
    schemas = database.inventory()
    tree = joint_backup._scan(volume)
    return _parts(volume, layout, schemas, tree)


def _parts(volume, layout, schemas, tree):
    objects = {}
    for name, meta in tree["files"].items():
        if name.startswith("store/"):
            data = BytesIO()
            if joint_backup._read_file(volume / name, data) != meta:
                raise ValueError("object changed")
            objects[_digest(dict(path=name))] = (meta["sha256"], b"object:" + data.getvalue())
    return dict(database=canonicalize_jcs({layout.head_schema: schemas[layout.head_schema]}),
                volume=canonicalize_jcs(tree), objects=objects,
                ledger=canonicalize_jcs({k: schemas[k] for k in layout.ledger_schemas}))


def pin(volume, database, layout):
    captured = export(volume, database, layout)
    return _pin(captured)


def sealed(path, digest, layout):
    manifest = joint_backup._load(path, digest)
    return _pin(_parts(path / joint_backup._VOLUME, layout, manifest["schemas"], manifest["volume"]))


def _pin(captured):
    versions = {key: value[0] for key, value in captured["objects"].items()}
    return dict(versions=versions, inventory=_digest(inventory(**captured, required=versions)))
