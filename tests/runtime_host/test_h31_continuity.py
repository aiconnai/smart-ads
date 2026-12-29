from types import SimpleNamespace
import pytest

from tests.runtime_host.test_joint_backup import world, _backup, HEAD, CEREMONY, RUN
from tools.readiness_ops.ceremony_identity import _digest
from tools.runtime_host import h31_continuity, joint_backup, recovery_inventory


@pytest.mark.parametrize("fault", [
    "none", "stale", "late", "late_rto", "lag", "gap", "witness", "drift", "isolation", "partial", "ambiguous",
    "generation", "predecessor", "object", "changed", "uncertain", "response", "ledger", "pin",
    "lag_generation", "lag_inventory", "lag_isolation", "overlap", "inverted",
])
def test_closed_restore(world, monkeypatch, fault):
    layout = SimpleNamespace(head_schema="synthetic", ledger_schemas=("synthetic",))
    pinned = recovery_inventory._pin(recovery_inventory.export(world.volume, world.source, layout))
    receipt = _backup(world)
    plan = dict(source="1", target="2", generation=1, checkpoint=HEAD, ceremony=CEREMONY,
                manifest=receipt.manifest_digest, witness=RUN, previous_cut=[0, 0],
                ledger_export=[180000, 180000], recovered_at=[240000, 240000],
                incident=[480000, 480000], response=[680000, 680000], **pinned)
    if fault == "overlap":
        plan["previous_cut"] = [170000, 190000]
    if fault == "inverted":
        plan["previous_cut"] = [200000, 200000]
    if fault.startswith("lag"):
        plan["ledger_export"][0] -= 1
    if fault == "gap":
        plan["recovered_at"][1] += 1
        plan["ledger_export"][0] += 1
        plan["ledger_export"][1] += 1
    if fault == "late":
        plan["incident"][1] += 1
    if fault in ("generation", "lag_generation"):
        plan["generation"] = 2
    if fault == "predecessor":
        plan["checkpoint"] = RUN
    if fault in ("ledger", "lag_inventory"):
        plan["inventory"] = RUN
    if fault == "object":
        plan["versions"].clear()
    if fault == "response":
        plan["response"][1] = 2280001
    if fault == "ambiguous":
        plan["incident"][0] = 239999
    if fault == "partial":
        world.target.state = {}
    if fault == "uncertain":
        def lost(*args, **kwargs):
            raise joint_backup.PublicationUncertain("test")
        monkeypatch.setattr(joint_backup, "restore", lost)

    def witness():
        if fault == "stale" or (fault == "witness" and world.target.restores):
            return CEREMONY
        return RUN

    def observe():
        return dict(source="1", target="2", generation=1, checkpoint=plan["checkpoint"],
                    source_fenced=fault != "lag_isolation", target_isolated=not (fault == "isolation" and world.target.restores))

    def completion():
        if fault == "changed":
            plan["incident"][0] += 1
        if fault == "drift":
            plan["witness"] = CEREMONY
        return [2280000, 2280000 + int(fault == "late_rto")]

    result = h31_continuity.rehearse(
        world.root / "set", world.root / "copy", world.target, layout=layout, plan=plan,
        trusted_digest=RUN if fault == "pin" else _digest(plan), witness=witness, observe=observe, completion=completion,
    )
    expected = {"none": "VERIFIED_OFFLINE", "uncertain": "PUBLICATION_UNCERTAIN",
                "lag": "OUTSIDE_TARGET", "gap": "OUTSIDE_TARGET", "late": "OUTSIDE_TARGET", "late_rto": "OUTSIDE_TARGET"}
    assert result["state"] == expected.get(fault, "QUARANTINED")
    assert result["operational"] == "BLOCKED" and result["synthetic"]
    assert not any(result[key] for key in ("effect_authorized", "release", "dispatch_available", "retry"))
    if fault == "none":
        assert result["response_ms"] == 200000 and result["rto_ms"] == 1800000 and result["rpo_ms"] == 300000
        assert result["plan_digest"] == _digest(plan)
    if fault in ("lag", "gap"):
        assert result["ledger_lag_ms"] > 60000 or result["snapshot_interval_ms"] > 240000
        assert result["plan_digest"] == _digest(plan)
    if fault == "late":
        assert result["rpo_ms"] == 300001
    if fault in ("uncertain", "partial"):
        assert result.get("inspect_target") is True
    if fault in ("lag_inventory", "lag_generation", "lag_isolation", "overlap", "inverted",
                 "lag", "gap", "stale", "pin", "object", "generation", "predecessor", "ledger", "ambiguous"):
        assert world.target.restores == 0 and not result.get("inspect_target")
