"""NON-PRODUCTION. Single offline supervision run: admit, simulate, then publish once."""
from collections.abc import Mapping

from tools.readiness_ops import private_admission, private_publication
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.private_contract import _captured

_ADM_REQ = frozenset(("approval", "clock", "challenge", "record", "case", "image", "clock_key", "decision_inputs"))


def _outcome(state, stage, *, pins=None, admitted=False, simulated=False, published=False, reconciliation_required=False, **extra):
    if pins is not None:
        extra.update(manifest_digest=pins[3], record_digest=pins[2], subject_digest=pins[1])
    return dict(state=state, stage=stage, operational="BLOCKED", dispatch_available=False, authorization="NOT_GRANTED",
                effect_authorized=False, scope="offline_supervision", admitted=admitted, simulated=simulated,
                published=published, reconciliation_required=reconciliation_required, **extra)


def _clock_ok(clock, clock_key):
    u = clock.get("uncertainty_ms") if isinstance(clock, dict) else None
    return (isinstance(clock_key, str) and bool(clock_key) and isinstance(clock, dict) and clock.get("at") is not None
            and type(u) is int and u >= 0
            and isinstance(clock.get("integrity"), dict) and clock["integrity"].get("key_id") == clock_key)


def _pin_matches(store, record, contract_digest, subject_digest, record_digest):
    try:
        cur = None if record is None else store.read_head(contract_digest)
        return bool(isinstance(record_digest, str) and record_digest) and all(
            r is not None and r == record and r.state == "open" and r.record_digest == record_digest
            and r.contract_digest == contract_digest and r.subject_digest == subject_digest for r in (record, cur))
    except Exception:
        return False


def _admit_once(store, admission, simulate):
    try:
        if (store is None or not callable(simulate) or not isinstance(admission, Mapping)
                or not (_ADM_REQ <= set(admission) <= (_ADM_REQ | {"subject"}))):
            return None
        adm_challenge, clock_key, image = admission["challenge"], admission["clock_key"], admission["image"]
        case, adm_clock = _captured(admission["case"]), _captured(admission["clock"])
        contract = case.get("contract") if isinstance(case, dict) else None
        if (not isinstance(adm_challenge, str) or not adm_challenge or not isinstance(contract, dict)
                or not isinstance(contract.get("subject"), dict) or not _clock_ok(adm_clock, clock_key)):
            return None
        subject, record = _captured(contract["subject"]), admission["record"]
        contract_digest, subject_digest = _digest(contract), _digest(subject)
        record_digest = None if record is None else record.record_digest
        if (("subject" in admission and _digest(_captured(admission["subject"])) != subject_digest)
                or not isinstance(record_digest, str) or not record_digest
                or record.contract_digest != contract_digest or record.subject_digest != subject_digest):
            return None
        profile = private_admission.manifest(case, image=image, clock_key=clock_key)
        manifest_digest, adm_approval = _digest(profile), _captured(admission["approval"])
        admitted = private_admission.admit(
            store, adm_approval, _captured(adm_clock), challenge=adm_challenge, record=record,
            case=_captured(case), image=image, clock_key=clock_key, decision_inputs=admission["decision_inputs"])
    except Exception:
        return None
    expected = dict(state="ADMITTED", operational="BLOCKED", dispatch_available=False, authorization="NOT_GRANTED",
                    effect_authorized=False, scope="offline_simulation", manifest_digest=manifest_digest)
    if (not isinstance(admitted, dict) or admitted != expected or admitted["dispatch_available"] is not False
            or admitted["effect_authorized"] is not False):
        return None
    return record, subject, profile, (contract_digest, subject_digest, record_digest, manifest_digest), (adm_approval, adm_challenge, image, clock_key)


def run(store, *, admission, simulate, approve, publish):
    """Trusted local adapters only. A consumed reviewer receipt identifies exactly one synthetic run."""
    if not callable(approve) or not callable(publish):
        return _outcome("BLOCKED", "configuration")
    admitted = _admit_once(store, admission, simulate)
    if admitted is None:
        return _outcome("BLOCKED", "admission")
    record, subject, profile, pins, (envelope, challenge, image, key) = admitted
    stage, run_id = "simulation", _digest(envelope)
    try:
        if not _pin_matches(store, record, *pins[:3]):
            raise ValueError("reference changed")
        candidate = simulate(_captured(profile))
        if set(candidate) != {"lease", "identity", "head", "expected_previous", "installation"}:
            raise ValueError("invalid simulation")
        candidate = dict(candidate)
        if candidate["lease"].ceremony_digest != subject["ceremony_digest"]:
            raise ValueError("wrong ceremony")
        stage = "approval"
        clock, next_challenge, sign = approve()
        clock = _captured(clock)
        if not isinstance(next_challenge, str) or not next_challenge or challenge == next_challenge or not _clock_ok(clock, key):
            raise ValueError("invalid publication clock")
        proof = store.verify_bound_receipt(envelope, clock, expected_role="reviewer", expected_kind="admission",
                                           expected_challenge=next_challenge, expected_contract_digest=pins[0],
                                           expected_subject_digest=pins[1], expected_custody_record_digest=pins[2],
                                           require_current_head=True, check_revocation_items=[image, pins[3], profile["composition"]])
        if _digest(proof.payload) != pins[3] or not store.is_receipt_consumed(receipt_digest=proof.receipt_digest):
            raise ValueError("missing admission")
        payload = dict(private_publication.payload_for(**candidate), admission=proof.receipt_digest, manifest=pins[3])
        grant = sign(_captured(payload))
        if not _pin_matches(store, record, *pins[:3]) or _digest(grant["payload"]) != _digest(payload):
            raise ValueError("stale grant")
        checked = store.verify_bound_receipt(grant, clock, expected_kind="publication", expected_role="approver",
                                              expected_challenge=next_challenge, expected_contract_digest=pins[0],
                                              expected_subject_digest=pins[1], expected_custody_record_digest=pins[2],
                                              require_current_head=True, reject_consumed=True,
                                              check_revocation_items=[_digest(payload), image, pins[3], profile["composition"]])
        stage = "publication"
        row = publish(store, checked.envelope, clock, record=record, subject=subject, challenge=next_challenge,
                      admission=proof.envelope, **candidate)
        if (not store.is_receipt_consumed(receipt_digest=checked.receipt_digest)
                or row.identity != candidate["identity"] or private_publication.payload_for(**dict(candidate, head=row)) != private_publication.payload_for(**candidate)):
            raise ValueError("inconsistent commit")
        return _outcome("PUBLISHED", stage, pins=pins, admitted=True, simulated=True, published=True,
                        run_id=proof.receipt_digest, result_digest=row.head_locator.content_digest)
    except Exception:
        return _outcome("QUARANTINED", stage, pins=pins, admitted=True, simulated=stage != "simulation", run_id=run_id, reconciliation_required=True)
