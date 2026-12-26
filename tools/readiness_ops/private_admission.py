"""NON-PRODUCTION. Single-use admission to an offline simulation. No transports or real grants."""
import re

from tools.readiness_ops import decision, private_contract, private_composition as composition
from tools.readiness_ops.ceremony_identity import _digest


def manifest(case, *, image, clock_key):
    """This release supports exactly one fixed simulation profile."""
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("invalid image digest")
    return dict(schema="smart_ads/offline_admission/v1", image=image, clock_key=clock_key,
                candidate=composition.DESTINATIONS["candidate"] + "/simulate",
                reference=composition.DESTINATIONS["reference"] + "/simulate", environment=case["environment_ref"],
                timeout_ms=3000, max_bytes=1048576, decision=_digest(case["decision_report"]),
                evidence=_digest(case["evidence"]), contract=_digest(case["contract"]),
                composition=case["registered_digest"], descriptors=_digest(case["descriptors"]))


def admit(store, approval, clock, *, challenge, record, case, image, clock_key, decision_inputs):
    """The release reviewer pins the image, recomputed decision and profile independently."""
    blocked = dict(state="BLOCKED", operational="BLOCKED", dispatch_available=False,
                   authorization="NOT_GRANTED", effect_authorized=False)
    try:
        case, clock = private_contract._captured(case), private_contract._captured(clock)
        fresh = decision.assess(*decision_inputs)
        if _digest(fresh) != _digest(case["decision_report"]):
            return blocked
        profile = manifest(case, image=image, clock_key=clock_key)
        current = store.read_head(profile["contract"])
        if not challenge or current != record or current is None or current.state != "open":
            return blocked
        if current.subject_digest != _digest(case["contract"]["subject"]):
            return blocked
        params = dict(expected_subject_digest=current.subject_digest, expected_challenge=challenge, expected_kind="admission", expected_role="reviewer",
                      expected_contract_digest=profile["contract"], expected_custody_record_digest=current.record_digest,
                      require_current_head=True, check_revocation_items=[_digest(profile), profile["composition"], image])
        grant = store.verify_bound_receipt(approval, clock, reject_consumed=True, **params)
        if _digest(grant.payload) != _digest(profile) or clock["integrity"]["key_id"] != clock_key:
            return blocked
        report = composition.inspect(**dict(case, reference=current.reference, retained=current.reference,
                                            at=clock["at"], uncertainty_ms=clock["uncertainty_ms"]))
        if report["composition"] != "PASS" or report["composition_digest"] != profile["composition"]:
            return blocked
        if store.consume_receipt(grant.envelope, clock, **params).receipt_digest != grant.receipt_digest:
            return blocked
        return dict(blocked, state="ADMITTED", scope="offline_simulation", manifest_digest=_digest(profile))
    except Exception:  # Malformed or unavailable evidence never permits dispatch or discloses inputs.
        return blocked
