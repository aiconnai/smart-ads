"""NON-PRODUCTION. Always contain an attempted synthetic publication before read-only reconciliation."""
from tools.readiness_ops.ceremony_identity import _digest
from tools.runtime_host import private_rehearsal


def supervise(inputs, *, clock_proof, isolate, reconcile):
    """Local trusted control adapters. A receipt never authorizes another attempt."""
    state = dict(schema="smart_ads/h23_closure/v1", state="QUARANTINED", operational="BLOCKED",
                 retry=False, release=False, effect_authorized=False, isolated=False)
    try:
        record = inputs["admission"]["record"]
        state["record_digest"] = record.record_digest
        proof = clock_proof(record.record_digest)
        if not proof or proof["reference"] != record.record_digest or proof["verified"] is not True:
            return state
        state["clock_digest"] = _digest(proof)
        report = private_rehearsal.run(**inputs)
        state["attempt"] = report["state"]
    except Exception:
        return state
    finally:
        try:
            state["isolated"] = isolate() is True
        except Exception:
            state["isolated"] = False
    if not state["isolated"] or report["state"] != "PUBLISHED":
        return state
    try:
        result = reconcile(report)
        if result != dict(state="CONFIRMED", operational="BLOCKED", retry=False, release=False):
            return state
        return dict(state, state="CLOSED_SYNTHETIC", run_id=report["run_id"],
                    result_digest=report["result_digest"], reconciliation_digest=_digest(result))
    except Exception:
        return state
