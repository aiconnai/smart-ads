"""NON-PRODUCTION. Keep the supervisor alive independently of the synthetic publisher."""
from datetime import datetime
import json
import multiprocessing
import secrets
from tools.readiness_ops import private_reconciliation
from tools.readiness_ops.ceremony_identity import _digest
from tools.runtime_host import offline_witness, private_rehearsal


def _proof(clock_proof, reference, at, phase="admission"):
    nonce = _digest(dict(reference=reference, phase=phase, salt=secrets.token_hex(24))).split(":")[1]
    proof = clock_proof(reference, nonce)
    delta = abs((datetime.fromisoformat(proof["at"]) - datetime.fromisoformat(at)).total_seconds())
    if (proof["reference"] != reference or proof["verified"] is not True or proof["nonce"] != nonce
            or type(proof["uncertainty_ms"]) is not int or not 0 <= proof["uncertainty_ms"] <= 1000
            or delta * 1000 + proof["uncertainty_ms"] > 1000):
        raise ValueError("invalid clock evidence")
    return _digest(proof)


def _worker(writer, publish, grant, clock, kwargs):
    with writer:
        writer.send(publish(grant, clock, **kwargs))


def _once(publish, grant, clock, kwargs):
    ctx = multiprocessing.get_context("spawn")
    reader, writer = ctx.Pipe(duplex=False)
    with reader, writer:
        worker = ctx.Process(target=_worker, args=(writer, publish, grant, clock, kwargs))
        worker.start()
        writer.close()
        try:
            if not reader.poll(45):
                raise TimeoutError
            row = reader.recv()
            worker.join(5)
            if worker.exitcode != 0:
                raise ConnectionError
            return row
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(5)


def recover(claim, *, isolate, reconcile):
    """Recovery entry point. No writer token, admission, publication or release path."""
    result = dict(state="UNAVAILABLE", operational="BLOCKED", retry=False, release=False)
    isolated = False
    binding = dict(reservation=claim.name if claim else None, intent_digest=None)
    try:
        isolated = isolate() is True
        if isolated and claim is not None:
            intent = json.loads(claim.with_suffix(".intent").read_bytes())
            binding["intent_digest"] = _digest(intent)
            observed = reconcile(intent)
            if (observed["state"] in ("CONFIRMED", "CRITICAL", "REVIEW", "NO_COMMIT", "QUARANTINED")
                    and _digest(observed) == _digest(dict(result, state=observed["state"]))):
                result = observed
    except Exception:
        pass
    return dict(schema="smart_ads/h23_closure/v1", state="QUARANTINED", operational="BLOCKED",
                retry=False, release=False, effect_authorized=False, isolated=isolated,
                reconciliation_state=result["state"], reconciliation_digest=_digest(dict(binding, result=result)),
                **binding)


def supervise(inputs, *, directory, chain_pin, clock_proof, isolate, reconcile):
    """Trusted local adapters. Only a fresh reservation can enter admission."""
    claim, report, state = None, {}, {}
    try:
        adm = inputs["admission"]
        record = adm["record"]
        signed, digest = inputs["latest"](record.contract_digest)
        private_reconciliation.anchor(inputs["store"], record, lambda _: (signed, digest),
                                      adm["clock"], adm["challenge"])
        claim = offline_witness.reserve(directory, signed, chain_pin)
        state["record_digest"] = record.record_digest
        state["clock_digest"] = _proof(clock_proof, record.record_digest, adm["clock"]["at"])

        def checked_publish(store, grant, clock, **kwargs):
            state["publication_clock_digest"] = _proof(clock_proof, record.record_digest, clock["at"], "publication")
            offline_witness.intent(claim, dict(record=record.envelope, subject=kwargs["subject"],
                                               admission=kwargs["admission"], approval=grant,
                                               at=adm["clock"]["at"], installation=kwargs["installation"],
                                               generation=kwargs["lease"].generation, chain=chain_pin))
            return _once(inputs["publish"], grant, clock, dict(kwargs, record=record.envelope))

        report = private_rehearsal.run(**dict(inputs, publish=checked_publish))
        state["attempt"] = report["state"]
    except Exception:
        state["attempt"] = "BLOCKED"
    finally:
        state.update(recover(claim, isolate=isolate, reconcile=reconcile))
    if report.get("state") == "PUBLISHED" and state["reconciliation_state"] == "CONFIRMED":
        return dict(state, state="CLOSED_SYNTHETIC", run_id=report["run_id"], result_digest=report["result_digest"])
    return state
