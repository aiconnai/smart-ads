import base64
import os
import multiprocessing
import signal
from tests.readiness_ops._h2 import reopen
from tools.readiness_ops.postgres_fence import WriterLease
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
from tools.runtime_host.rehearsal_closure import supervise, recover
from tools.readiness_ops.ceremony_identity import _digest


def test_clock_failure_still_isolates(tmp_path, flags, enrolled):
    args = scenario(tmp_path, flags, enrolled)
    events = []
    result = supervise(args, directory=tmp_path, chain_pin="pin",
                       clock_proof=lambda *_: events.append("clock"), isolate=lambda: events.append("isolated") or True,
                       reconcile=lambda _: pytest.fail("unexpected reconciliation"))
    assert events == ["clock", "isolated"] and result["state"] == "QUARANTINED" and result["isolated"]
    assert result["reconciliation_state"] == "UNAVAILABLE"
    supervise(args, directory=tmp_path, chain_pin="pin", clock_proof=lambda *_: pytest.fail("claim reused"),
              isolate=lambda: True, reconcile=lambda _: pytest.fail("unexpected reconciliation"))


def _publish(root, schema, loss, grant, clock, **kwargs):
    import psycopg
    names = private_managed.role_names(schema)
    owner = partial(psycopg.connect, os.environ["SMART_ADS_TEST_POSTGRES_DSN"], autocommit=True,
                    options=f"-c search_path={schema}")
    connect = partial(direct, SimpleNamespace(schema=schema, owner=owner), SimpleNamespace(names=names))
    store = reopen(root)
    kwargs["record"] = store.verify_pin(kwargs["record"])
    original = store.consume_receipt

    def consume(*args, **kw):
        if loss == "before":
            os.kill(os.getpid(), signal.SIGKILL)
        result = original(*args, **kw)
        if loss == "after":
            os.kill(os.getpid(), signal.SIGKILL)
        return result

    store.consume_receipt = consume
    row = private_managed.publish(connect, store, grant, clock, authority=owner, **kwargs)
    if loss == "commit":
        os.kill(os.getpid(), signal.SIGKILL)
    return row


def _clock_proof(port, verify, reference, nonce):
    status, doc = request(port, "GET", "/clock/attestation?nonce=" + nonce)
    att = parse_challenged_attestation(doc, nonce=nonce)
    signature = base64.b64decode(att.integrity.signature_base64)
    verified = status == 200 and verify(p1_signing_message(att.to_dict(), _DOMAIN), signature)
    return dict(reference=reference, verified=verified, nonce=nonce, at=att.now_utc,
                uncertainty_ms=att.uncertainty_ms, digest=_digest(doc))

def _crash_supervisor(root, args, chain, port, lease, installation, schema):
    store = reopen(root)
    adm = args["admission"]
    rec = adm["record"] = store.verify_pin(adm["record"])

    def sign(payload):
        return receipt(store, rec, "publication", "approver", payload, 4)

    def stop():
        os.kill(os.getpid(), signal.SIGKILL)

    verify = ed25519.__wrapped__(root)[1]
    args.update(store=store, latest=lambda key: call(root / "witness.sqlite", key, chain),
                simulate=lambda profile: candidate(profile, lease, installation, adm["clock"]["at"]),
                approve=lambda: (sample(5), "challenge_0000000000000005", sign),
                publish=partial(_publish, root, schema, "none"))
    supervise(args, directory=root / "claims", chain_pin=chain, clock_proof=partial(_clock_proof, port, verify),
              isolate=stop, reconcile=lambda _: pytest.fail("unexpected reconciliation"))


def test_closed_ceremony(tmp_path, flags, enrolled, private, broker, ed25519):
    _ceremony(tmp_path, flags, enrolled, private, broker, ed25519, "none")


@pytest.mark.parametrize("loss", ["before", "after", "commit", "supervisor"])
def test_process_loss(tmp_path, flags, enrolled, private, broker, ed25519, loss):
    _ceremony(tmp_path, flags, enrolled, private, broker, ed25519, loss)


def _ceremony(tmp_path, flags, enrolled, private, broker, ed25519, loss):
    args = scenario(tmp_path, flags, enrolled)
    adm, store = args["admission"], args["store"]
    rec = adm["record"]
    subject = adm["case"]["contract"]["subject"]
    authority = tmp_path / "witness.sqlite"
    signed, digest = args["latest"](rec.contract_digest)
    _, chain = call(authority, rec.contract_digest, None, signed)
    assert call(authority, rec.contract_digest, chain)[1] == digest
    claims = tmp_path / "claims"
    claims.mkdir(mode=0o700)
    args["latest"] = lambda key: call(authority, key, chain)
    proposals, grants = [], []

    def simulate(profile):
        proposals.append(candidate(profile, private.lease, broker.installation, adm["clock"]["at"]))
        return proposals[0]

    def sign(payload):
        grants.append(receipt(store, rec, "publication", "approver", payload, 4))
        return grants[0]

    def isolate():
        private_managed.quarantine(private.owner)
        return private_managed.installation(private.owner, quarantined=True) == broker.installation

    def reconcile(intent):
        custody = reopen(tmp_path)
        record = custody.verify_pin(intent["record"])
        assert intent["chain"] == chain
        lease = WriterLease(intent["subject"]["ceremony_digest"], intent["generation"], "unused")
        proposal = candidate(intent["admission"]["payload"], lease, intent["installation"], intent["at"])
        return private_reconciliation.reconcile(private.owner, custody, latest=args["latest"], record=record,
                                                clock=sample(7), challenge="challenge_0000000000000007",
                                                subject=intent["subject"], admission=intent["admission"],
                                                approval=intent["approval"], candidate=proposal)

    args.update(simulate=simulate, approve=lambda: (sample(5), "challenge_0000000000000005", sign),
                publish=partial(_publish, tmp_path, private.schema, loss))
    clock_dir = tmp_path / "clock-process"
    clock_dir.mkdir(mode=0o700)
    with clock(clock_dir, initialize=True, base=datetime.fromisoformat(adm["clock"]["at"])) as port:
        if loss == "supervisor":
            packet = {k: args[k] for k in ("files", "observations", "pins")}
            packet["admission"] = dict(adm, record=rec.envelope)
            child = multiprocessing.get_context("spawn").Process(
                target=_crash_supervisor, args=(tmp_path, packet, chain, port, private.lease, broker.installation, private.schema))
            child.start()
            try:
                child.join(90)
                assert child.exitcode == -signal.SIGKILL
            finally:
                if child.is_alive():
                    child.kill()
                    child.join(5)
            claim, = claims.glob("*.intent")
            result = recover(claim.with_suffix(""), isolate=isolate, reconcile=reconcile)
        else:
            result = supervise(args, directory=claims, chain_pin=chain,
                               clock_proof=partial(_clock_proof, port, ed25519[1]), isolate=isolate, reconcile=reconcile)
    assert result["state"] == ("CLOSED_SYNTHETIC" if loss == "none" else "QUARANTINED"), result
    expected = {"before": "NO_COMMIT", "after": "REVIEW"}.get(loss, "CONFIRMED")
    assert result["reconciliation_state"] == expected, result
    claim, = claims.glob("*.intent")
    assert private.lease.token not in claim.read_text()
    if loss == "commit":
        proposals.clear()
        grants.clear()
        later = recover(claim.with_suffix(""), isolate=isolate, reconcile=reconcile)
        assert later["state"] == "QUARANTINED" and later["reconciliation_state"] == "CONFIRMED"
        assert later["reconciliation_digest"] == result["reconciliation_digest"]
        assert not later["release"] and not later["retry"]
    assert result["isolated"] and not result["retry"] and not result["release"]
    if loss not in ("commit", "supervisor"):
        assert len(grants) == len(proposals) == 1


def test_stale_clock_cannot_authorize():
    from tools.runtime_host.rehearsal_closure import _proof
    def stale(ref, nonce):
        return dict(verified=True, reference=ref, nonce=nonce, at="2026-11-11T04:11:00Z", uncertainty_ms=100)
    with pytest.raises(ValueError):
        _proof(stale, "test", "2026-11-11T04:12:00Z")


@pytest.mark.parametrize("fault", ["CRITICAL", "failed", "unavailable"])
def test_divergence_cannot_close(tmp_path, flags, enrolled, monkeypatch, fault):
    from tools.runtime_host import private_rehearsal
    from tools.runtime_host.offline_witness import intent
    args = scenario(tmp_path, flags, enrolled)
    at = args["admission"]["clock"]["at"]

    def attempt(**kw):
        claim, = [p for p in tmp_path.iterdir() if len(p.name) == 64]
        intent(claim, {})
        return dict(state="PUBLISHED", run_id="fake", result_digest="fake")

    def reconcile(_):
        if fault == "unavailable":
            raise ConnectionError
        assert fault == "CRITICAL"
        return dict(state=fault, operational="BLOCKED", release=False, retry=False)

    monkeypatch.setattr(private_rehearsal, "run", attempt)
    result = supervise(args, directory=tmp_path, chain_pin="pin", isolate=lambda: fault != "failed",
                       reconcile=reconcile, clock_proof=lambda r, n: dict(reference=r, nonce=n, verified=True,
                                                                          at=at, uncertainty_ms=0))
    assert result["attempt"] == "PUBLISHED" and result["state"] == "QUARANTINED"
    assert result["reconciliation_state"] == ("CRITICAL" if fault == "CRITICAL" else "UNAVAILABLE")
    assert not result["retry"] and not result["release"]


def test_clock_reference_phase_and_uncertainty(monkeypatch):
    from tools.runtime_host import rehearsal_closure as closure
    monkeypatch.setattr(closure.secrets, "token_hex", lambda _: "fixed")
    at = "2026-11-11T04:12:00Z"
    observed = []

    def proof(ref, nonce):
        observed.append(nonce)
        return dict(reference=ref, nonce=nonce, at=at, verified=True, uncertainty_ms=250)

    for ref, phase in (("a", "admission"), ("b", "admission"), ("a", "publication")):
        closure._proof(proof, ref, at, phase)
    assert len(set(observed)) == 3
    with pytest.raises(ValueError):
        closure._proof(proof, "a", "2026-11-11T04:12:00.751Z")

def test_recovery_digest_binds_intent(tmp_path):
    from tools.runtime_host.offline_witness import intent
    claim = tmp_path / "reservation"

    def read():
        return recover(claim, isolate=lambda: True, reconcile=lambda _: dict(
            state="CONFIRMED", operational="BLOCKED", release=False, retry=False))

    intent(claim, dict(record="first"))
    first = read()
    assert first == read() and first["reservation"] == claim.name
    assert first["intent_digest"] == _digest(dict(record="first"))
    claim.with_suffix(".intent").write_text('{"record":"second"}')
    assert first["reconciliation_digest"] != read()["reconciliation_digest"]
