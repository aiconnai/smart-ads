"""NON-PRODUCTION. Offline external witness and read-only reconciliation after writer revocation."""
from tools.readiness_ops import postgres_fence, private_managed
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.live_certification_db import LiveCertHeadStore, POSTGRESQL_HEAD_DIALECT
from tools.readiness_ops.private_publication import payload_for


def anchor(store, record, latest, clock, challenge):
    """latest is a trusted independent read, never obtained from the restored database."""
    if not challenge or store.verify_pin(record.envelope) != record or record.state != "open":
        raise ValueError("stale reference")
    signed, digest = latest(record.contract_digest)
    witness = store.verify_bound_receipt(signed, clock, expected_kind="anchor", expected_role="supervisor",
                                         expected_challenge=challenge, expected_contract_digest=record.contract_digest,
                                         expected_subject_digest=record.subject_digest, require_current_head=True,
                                         expected_custody_record_digest=record.record_digest)
    if witness.receipt_digest != digest or witness.payload != dict(sequence=record.sequence, record=record.record_digest):
        raise ValueError("external witness mismatch")
    return witness.receipt_digest


def classify(consumed, effect, row, history, expected, candidate):
    if effect is None:
        previous = candidate["expected_previous"]
        unchanged = (row is None and not history) if previous is None else (
            row is not None and row.identity == candidate["identity"] and row.head_locator == previous and history
            and history[-1].head_digest == previous.content_digest and history[-1].row_digest == row.row_digest)
        if not unchanged:
            return "CRITICAL"
        return "REVIEW" if consumed else "NO_COMMIT"
    if not consumed or effect != expected or row is None or not history:
        return "CRITICAL"
    if (row.identity != candidate["identity"] or history[-1].row_digest != row.row_digest
            or payload_for(**dict(candidate, head=row)) != payload_for(**candidate)):
        return "CRITICAL"
    previous = candidate["expected_previous"]
    if previous is None:
        return "CONFIRMED" if len(history) == 1 else "CRITICAL"
    return "CONFIRMED" if len(history) > 1 and history[-2].head_digest == previous.content_digest else "CRITICAL"


def _inspect(connect, store, record, subject, clock, challenge, admission, approval, candidate):
    lease = candidate["lease"]
    ceremony = lease.ceremony_digest
    fence = postgres_fence.PostgresFence(connect)
    status = fence.status(ceremony)
    if (status.lease_state != "revoked" or status.generation != lease.generation or status.head_digest != subject["checkpoint_digest"]
            or _digest(subject) != record.subject_digest or ceremony != subject["ceremony_digest"]
            or candidate["installation"] != private_managed.installation(connect, quarantined=True)):
        return "QUARANTINED"
    pins = dict(expected_challenge=challenge, expected_contract_digest=record.contract_digest,
                expected_subject_digest=record.subject_digest, expected_custody_record_digest=record.record_digest,
                require_current_head=True)
    proof = store.verify_bound_receipt(admission, clock, expected_kind="admission", expected_role="reviewer", **pins)
    grant = store.verify_bound_receipt(approval, clock, expected_kind="publication", expected_role="approver", **pins)
    payload = dict(payload_for(**candidate), admission=proof.receipt_digest, manifest=_digest(proof.payload))
    if _digest(grant.payload) != _digest(payload) or not store.is_receipt_consumed(receipt_digest=proof.receipt_digest):
        return "CRITICAL"
    effect_id = "publication:" + proof.receipt_digest
    expected = postgres_fence.EffectReceipt(ceremony, effect_id, lease.generation, status.head_digest, _digest(payload))
    db = LiveCertHeadStore(connect, POSTGRESQL_HEAD_DIALECT)
    return classify(store.is_receipt_consumed(receipt_digest=grant.receipt_digest), fence.reconcile_effect(ceremony, effect_id),
                    db.read_head(candidate["identity"]), db.list_history(candidate["identity"]), expected, candidate)


def reconcile(connect, store, *, latest, record, clock, challenge, **inputs):
    try:
        first = anchor(store, record, latest, clock, challenge)
        state = _inspect(connect, store, record, clock=clock, challenge=challenge, **inputs)
        if anchor(store, record, latest, clock, challenge) != first:
            state = "QUARANTINED"
    except Exception:
        state = "QUARANTINED"
    return dict(state=state, operational="BLOCKED", retry=False, release=False)
