import pytest
from tests.runtime_host.test_joint_backup import world, _backup, HEAD, CEREMONY
from tools.runtime_host.private_restore import rehearse, intervals, inventory, _digest


@pytest.mark.parametrize("fault", ["none", "late", "object", "checkpoint", "source", "isolation", "pin"])
def test_isolated_restore(world, fault):
    receipt = _backup(world)
    versions = {"item": "v1"}
    parts = dict(database=b"synthetic", volume=b"immutable", ledger=b"ledger", objects={"item": ("v1", b"payload")})
    plan = dict(source="1", target="2", generation=1, checkpoint=HEAD, ceremony=CEREMONY, manifest=receipt.manifest_digest,
                versions=versions, inventory=_digest(inventory(**parts, required=versions)),
                recovered_at=[0, 1], incident=[299999, 300000])
    if fault == "checkpoint":
        plan["checkpoint"] = CEREMONY
    if fault == "source":
        plan["source"] = "2"

    def observe():
        return dict(source=plan["source"], target="2", generation=1, checkpoint=plan["checkpoint"],
                    source_fenced=fault != "isolation", target_isolated=True)

    def exports(path, db):
        return dict(parts, volume=(path / "store/sha256/object").read_bytes(),
                    objects={"item": ("v2", b"payload")} if fault == "object" else parts["objects"])

    result = rehearse(world.root / "set", world.root / "copy", world.target, plan=plan,
                      trusted_digest="bad" if fault == "pin" else _digest(plan), observe=observe,
                      exports=exports, completion=lambda: [300001, 2099999 + int(fault == "late")])
    assert result["state"] == {"none": "VERIFIED_OFFLINE", "late": "OUTSIDE_TARGET"}.get(fault, "QUARANTINED")
    assert not result["retry"] and not result["release"]
    if fault in ("source", "isolation", "pin"):
        assert not world.target.restores


def test_clock_overlap():
    with pytest.raises(ValueError):
        intervals([0, 2], [1, 3], [4, 5])


def test_no_volume_if_revocation_is_ineffective(world):
    from tests.runtime_host.test_joint_backup import _restore
    receipt = _backup(world)
    world.target.quarantine = lambda *_: None
    with pytest.raises(ValueError):
        _restore(world, receipt.manifest_digest)
    assert not (world.root / "restored").exists()
