"""NON-PRODUCTION. Always contain an attempted synthetic publication before read-only reconciliation."""
from datetime import datetime
import secrets
from tools.readiness_ops.ceremony_identity import _digest
from tools.runtime_host import private_rehearsal


def _proof(clock_proof, reference, at):
    nonce = secrets.token_hex(24)
    proof = clock_proof(reference, nonce)
    if (proof["reference"] != reference or proof["verified"] is not True or proof["nonce"] != nonce
            or type(proof["uncertainty_ms"]) is not int or not 0 <= proof["uncertainty_ms"] <= 1000
            or abs((datetime.fromisoformat(proof["at"]) - datetime.fromisoformat(at)).total_seconds()) > 1):
        raise ValueError("invalid clock evidence")
    return _digest(proof)


def supervise(inputs, *, clock_proof, isolate, reconcile):
    """Local trusted control adapters. A receipt never authorizes another attempt."""
    state = dict(schema="smart_ads/h23_closure/v1", state="QUARANTINED", operational="BLOCKED",
                 retry=False, release=False, effect_authorized=False, isolated=False)
    try:
        record = inputs["admission"]["record"]
        state["record_digest"] = record.record_digest
        state["clock_digest"] = _proof(clock_proof, record.record_digest, inputs["admission"]["clock"]["at"])

        def checked_publish(store, grant, clock, **kwargs):
            state["publication_clock_digest"] = _proof(clock_proof, record.record_digest, clock["at"])
            return inputs["publish"](store, grant, clock, **kwargs)

        report = private_rehearsal.run(**dict(inputs, publish=checked_publish))
        state["attempt"] = report["state"]
    except Exception:
        return state
    finally:
        try:
            state["isolated"] = isolate() is True
        except Exception:
            state["isolated"] = False
    if not state["isolated"] or report["state"] not in ("PUBLISHED", "QUARANTINED"):
        return state
    try:
        result = reconcile(report)
        if report["state"] != "PUBLISHED":
            return state
        if result != dict(state="CONFIRMED", operational="BLOCKED", retry=False, release=False):
            return state
        return dict(state, state="CLOSED_SYNTHETIC", run_id=report["run_id"],
                    result_digest=report["result_digest"], reconciliation_digest=_digest(result))
    except Exception:
        return state
