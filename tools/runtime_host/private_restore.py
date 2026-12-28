"""NON-PRODUCTION. Quarantined offline exercise on synthetic snapshot adapters only."""
from tools.runtime_host import joint_backup
from tools.readiness_ops.private_recovery import inventory
from tools.readiness_ops.ceremony_identity import _digest


def intervals(recovered_at, incident, validated):
    """Inclusive conservative epoch-ms intervals, including clock uncertainty and human response."""
    for bounds in (recovered_at, incident, validated):
        lo, hi = bounds
        if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi:
            raise ValueError("invalid interval")
    if recovered_at[1] > incident[0] or incident[1] > validated[0]:
        raise ValueError("ambiguous chronology")
    return incident[1] - recovered_at[0], validated[1] - incident[0]


def rehearse(backup, destination, database, *, plan, trusted_digest, observe, exports, completion, before_restore=None):
    """Trusted local observers only. Never lift quarantine, including after validation."""
    hold = dict(state="QUARANTINED", release=False, operational="BLOCKED", retry=False)
    try:
        if (type(plan["generation"]) is not int or plan["generation"] < 1 or backup == destination
                or not backup.is_absolute() or not destination.is_absolute() or backup.resolve() != backup
                or destination.resolve() != destination or backup in destination.parents or destination in backup.parents
                or any(type(plan[k]) is not str or not plan[k].strip() for k in ("source", "target"))):
            return hold
        intervals(plan["recovered_at"], plan["incident"], [plan["incident"][1]] * 2)
        if _digest(plan) != trusted_digest:
            return hold
        boundary = dict(source=plan["source"], target=plan["target"], source_fenced=True,
                        target_isolated=True, generation=plan["generation"], checkpoint=plan["checkpoint"])
        if (not plan["source"] or not plan["target"] or plan["source"] == plan["target"]
                or database.identity()["system_id"] != plan["target"] or _digest(observe()) != _digest(boundary)):
            return hold
        manifest = joint_backup._load(backup, plan["manifest"])
        ceremony = manifest["ceremony"]
        if (manifest["effect_authorized"] is not False or manifest["source"]["system_id"] != plan["source"] or ceremony["ceremony_digest"] != plan["ceremony"]
                or ceremony["generation"] != plan["generation"] or ceremony["head_digest"] != plan["checkpoint"]):
            return hold
        # A stricter policy may veto a verified set, never override a failed check.
        if before_restore is not None and before_restore() is not True:
            return hold
        hold["inspect_target"] = True
        result = joint_backup.restore(backup, destination, database, trusted_manifest_digest=plan["manifest"])
        restored = database.ceremony(plan["ceremony"])
        if (result.effect_authorized is not False or result.manifest_digest != plan["manifest"]
                or result.ceremony_digest != plan["ceremony"] or result.head_digest != plan["checkpoint"]
                or result.generation != plan["generation"] or restored["lease_state"] != "revoked"
                or restored["generation"] != result.generation or restored["head_digest"] != result.head_digest):
            return hold
        observed = inventory(**exports(destination, database), required=plan["versions"])
        if (_digest(observed) != plan["inventory"] or _digest(observe()) != _digest(boundary)
                or _digest(plan) != trusted_digest):
            return hold
        loss, elapsed = intervals(plan["recovered_at"], plan["incident"], completion())
        state = "VERIFIED_OFFLINE" if loss <= 300000 and elapsed <= 1800000 else "OUTSIDE_TARGET"
        return dict(hold, state=state, rpo_ms=loss, rto_ms=elapsed)
    except joint_backup.PublicationUncertain:
        return dict(hold, state="PUBLICATION_UNCERTAIN")
    except Exception:
        return hold
