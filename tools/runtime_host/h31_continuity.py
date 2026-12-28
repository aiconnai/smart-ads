"""Synthetic joint recovery, bound to evidence retained outside the restore target."""
import re

from tools.readiness_ops.ceremony_identity import _digest
from tools.runtime_host import private_restore, recovery_inventory


_HOLD = dict(state="QUARANTINED", synthetic=True, operational="BLOCKED", release=False,
             retry=False, effect_authorized=False, dispatch_available=False)
_FIELDS = {"source", "target", "generation", "checkpoint", "ceremony", "manifest", "inventory",
           "versions", "recovered_at", "incident", "witness", "previous_cut", "ledger_export", "response"}


def _elapsed(first, last):
    return private_restore.intervals(first, last, [last[1]] * 2)[0]


def rehearse(backup, destination, database, *, layout, plan, trusted_digest, witness, observe, completion):
    """Trusted local adapters. Measure from incident, including response time. Never resume."""
    hold = dict(_HOLD)
    try:
        def check():
            if _digest(plan) != trusted_digest or witness() != plan["witness"] or _digest(plan) != trusted_digest:
                raise ValueError("reference changed")

        if type(plan) is not dict or set(plan) != _FIELDS or _digest(plan) != trusted_digest:
            return hold
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", plan["witness"]) or not plan["versions"]:
            return hold
        check()
        gap = _elapsed(plan["previous_cut"], plan["recovered_at"])
        lag = _elapsed(plan["ledger_export"], plan["recovered_at"])
        response = _elapsed(plan["incident"], plan["response"])
        _elapsed(plan["recovered_at"], plan["incident"])
        if gap > 240_000 or lag > 60_000:
            return dict(hold, state="OUTSIDE_TARGET")
        sealed = recovery_inventory.sealed(backup, plan["manifest"], layout)
        if sealed != {k: plan[k] for k in ("inventory", "versions")}:
            return hold

        def boundary():
            observed = observe()
            check()
            return observed

        def finish():
            stamp = completion()
            _elapsed(plan["response"], stamp)
            check()
            return stamp

        hold["inspect_target"] = True
        result = private_restore.rehearse(
            backup, destination, database, plan=plan, trusted_digest=trusted_digest,
            observe=boundary, exports=lambda path, db: recovery_inventory.export(path, db, layout),
            completion=finish,
        )
        if result["state"] not in {"VERIFIED_OFFLINE", "OUTSIDE_TARGET"}:
            return dict(hold, state=result["state"])
        check()
        return dict(hold, state=result["state"], plan_digest=trusted_digest, witness_digest=plan["witness"],
                    manifest_digest=plan["manifest"], inventory_digest=plan["inventory"],
                    snapshot_interval_ms=gap, ledger_lag_ms=lag, response_ms=response,
                    rpo_ms=result["rpo_ms"], rto_ms=result["rto_ms"])
    except Exception:
        return hold
