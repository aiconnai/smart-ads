import base64
from datetime import datetime
from functools import partial
from types import SimpleNamespace

import pytest
from tests.readiness_ops.test_h23_direct import (
    direct, flags, enrolled, setup, role_keys, cycle, packet, private, broker, db, scenario,
    receipt, sample, private_managed, private_reconciliation,
)
from tests.runtime_host.test_h23_clock import clock, request, parse_challenged_attestation, ed25519, p1_signing_message, _DOMAIN
from tests.runtime_host.test_h23_witness import call
from tools.runtime_host.synthetic_candidate import candidate
from tools.runtime_host.rehearsal_closure import supervise
from tools.readiness_ops.ceremony_identity import _digest


def test_clock_failure_still_isolates():
    events = []
    result = supervise(dict(admission=dict(record=SimpleNamespace(record_digest="test"), clock=dict(at="invalid"))),
                       clock_proof=lambda *_: None, isolate=lambda: events.append("isolated") or True,
                       reconcile=lambda _: pytest.fail("unexpected reconciliation"))
    assert events == ["isolated"] and result["state"] == "QUARANTINED" and result["isolated"]


def test_closed_ceremony(tmp_path, flags, enrolled, private, broker, ed25519):
    args = scenario(tmp_path, flags, enrolled)
    adm, store = args["admission"], args["store"]
    rec = adm["record"]
    subject = adm["case"]["contract"]["subject"]
    authority = tmp_path / "witness.sqlite"
    signed, digest = args["latest"](rec.contract_digest)
    from tools.runtime_host.offline_witness import reserve
    _, chain = call(authority, rec.contract_digest, None, signed)
    assert call(authority, rec.contract_digest, chain)[1] == digest
    claims = tmp_path / "claims"
    claims.mkdir(mode=0o700)
    reserve(claims, signed, chain)
    args["latest"] = lambda key: call(authority, key, chain)
    proposals, grants = [], []

    def simulate(profile):
        proposals.append(candidate(profile, private.lease, broker.installation, adm["clock"]["at"]))
        return proposals[0]

    def sign(payload):
        grants.append(receipt(store, rec, "publication", "approver", payload, 4))
        return grants[0]

    def clock_proof(reference, nonce):
        status, doc = request(port, "GET", "/clock/attestation?nonce=" + nonce)
        att = parse_challenged_attestation(doc, nonce=nonce)
        signature = base64.b64decode(att.integrity.signature_base64)
        verified = status == 200 and ed25519[1](p1_signing_message(att.to_dict(), _DOMAIN), signature)
        return dict(reference=reference, verified=verified, nonce=nonce, at=att.now_utc,
                    uncertainty_ms=att.uncertainty_ms, digest=_digest(doc))

    def isolate():
        private_managed.quarantine(private.owner)
        return private_managed.installation(private.owner, quarantined=True) == broker.installation

    def reconcile(report):
        assert report["run_id"] == _digest(adm["approval"])
        return private_reconciliation.reconcile(private.owner, store, latest=args["latest"], record=rec,
                                                clock=sample(7), challenge="challenge_0000000000000007",
                                                subject=subject, admission=adm["approval"], approval=grants[0],
                                                candidate=proposals[0])

    args.update(simulate=simulate, approve=lambda: (sample(5), "challenge_0000000000000005", sign),
                publish=partial(private_managed.publish, partial(direct, private, broker)))
    clock_dir = tmp_path / "clock-process"
    clock_dir.mkdir(mode=0o700)
    with clock(clock_dir, initialize=True, base=datetime.fromisoformat(adm["clock"]["at"])) as port:
        result = supervise(args, clock_proof=clock_proof, isolate=isolate, reconcile=reconcile)
    assert result["state"] == "CLOSED_SYNTHETIC", result
    assert result["isolated"] and not result["retry"] and not result["release"]
    assert len(grants) == len(proposals) == 1


def test_stale_clock_cannot_authorize():
    from tools.runtime_host.rehearsal_closure import _proof
    def stale(ref, nonce):
        return dict(verified=True, reference=ref, nonce=nonce, at="2026-11-11T04:11:00Z", uncertainty_ms=100)
    with pytest.raises(ValueError):
        _proof(stale, "test", "2026-11-11T04:12:00Z")
