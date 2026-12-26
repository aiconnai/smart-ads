"""NON-PRODUCTION. Reconcile synthetic restoration evidence without opening or releasing a database."""
import hashlib
import re

from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.private_contract import _captured


def _hash(data):
    if type(data) is not bytes or not data:
        raise ValueError("missing backup component")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _opaque(value):
    if type(value) is not str or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", value):
        raise ValueError("expected opaque identifier")
    return value


def inventory(database, volume, ledger, objects, required):
    """Hash exact synthetic exports. Required source versions come from an independent head inventory."""
    if type(objects) is not dict or type(required) is not dict or not required or set(objects) != set(required):
        raise ValueError("incomplete object inventory")
    result = {}
    for key, version in required.items():
        item = objects[key]
        if type(item) is not tuple or len(item) != 2 or _opaque(item[0]) != _opaque(version):
            raise ValueError("unexpected object version")
        result[_opaque(key)] = dict(version=version, digest=_hash(item[1]), size=len(item[1]))
    return dict(database=_hash(database), volume=_hash(volume), ledger=_hash(ledger), objects=result)


def recovery_plan(source, target, generation, checkpoint, snapshot):
    if (type(snapshot) is not dict or set(snapshot) != {"database", "volume", "ledger", "objects"}
            or not snapshot["objects"] or not re.fullmatch(r"sha256:[0-9a-f]{64}", checkpoint)):
        raise ValueError("invalid snapshot")
    if _opaque(source) == _opaque(target) or type(generation) is not int or generation < 1:
        raise ValueError("invalid restoration boundary")
    return dict(schema="smart_ads/isolated_restore/v1", source=source, target=target,
                revoked_generation=generation, next_generation=generation + 1, checkpoint=checkpoint,
                source_isolated=True, snapshot_digest=_digest(snapshot))


def reconcile(store, isolation, approval, clock, *, record, subject, source, target, generation,
              backup, restored, challenge, isolation_clock, isolation_challenge):
    """Verify independent isolation and recovery attestations. Never release the quarantine here."""
    hold = dict(state="QUARANTINED", quarantine=True, operational="BLOCKED", effect_authorized=False, dispatch_available=False)
    try:
        subject, clock = _captured(subject), _captured(clock)
        isolation_clock = _captured(isolation_clock)
        if not isolation_challenge or isolation_challenge == challenge:
            return hold
        if not challenge or record.subject_digest != _digest(subject):
            return hold
        observed = inventory(**restored)
        plan = recovery_plan(source, target, generation, subject["checkpoint_digest"], observed)
        if _digest(backup) != plan["snapshot_digest"]:
            return hold
        pin = dict(expected_contract_digest=record.contract_digest, expected_subject_digest=record.subject_digest,
                   expected_custody_record_digest=record.record_digest, expected_challenge=challenge,
                   require_current_head=True, check_revocation_items=[_digest(plan), plan["snapshot_digest"]])
        isolation_pin = dict(pin, expected_kind="isolation", expected_role="supervisor",
                             expected_challenge=isolation_challenge)
        proof = store.verify_bound_receipt(isolation, isolation_clock, reject_consumed=True, **isolation_pin)
        if _digest(proof.payload) != _digest(plan):
            return hold
        signed = dict(plan, isolation_digest=proof.receipt_digest)
        args = dict(pin, expected_kind="recovery", expected_role="custodian",
                    check_revocation_items=pin["check_revocation_items"] + [proof.receipt_digest])
        grant = store.verify_bound_receipt(approval, clock, reject_consumed=True, **args)
        if _digest(grant.payload) != _digest(signed) or grant.key_id == proof.key_id:
            return hold
        # Partial consumption remains quarantined. Both witnesses must be renewed after uncertainty.
        store.consume_receipt(proof.envelope, isolation_clock, **isolation_pin)
        store.consume_receipt(grant.envelope, clock, **args)
        return dict(hold, state="RECONCILED", quarantine=True, plan_digest=_digest(plan))
    except Exception:
        return hold
