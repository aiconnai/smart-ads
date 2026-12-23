"""Signed operational composition over disposable stores, a recorded candidate and numeric loopback only."""
import base64
from dataclasses import replace
import hashlib
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from smart_ads.ports.cell_runtime import ClockAttestation
from tests.provider_runtime._support import _pg_connect, open_ledger, postgres_provider_schema
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops import test_dual_7b_end_to_end as dual
from tests.readiness_ops import test_live_certification_service as heads
from tests.readiness_ops._execution_packet import build_packet
from tests.readiness_ops._fence_shim import FenceShim, LostAck
from tests.readiness_ops.test_ci_bundle import bundle
from tests.readiness_ops.test_diagnose import write_bundle
from tests.readiness_ops.test_integrated_rehearsal import _enroll
from tests.readiness_ops.test_operational_composition import dependencies
from tests.readiness_ops.test_release_admission import admission_inputs
from tests.readiness_ops.test_reobservation import _compose
from tools.governance import p1
from tools.provider_runtime.ports import AuthorityHead
from tools.readiness_ops import ceremony, meta_transport_adapter, operational_executor as op
from tools.readiness_ops.ceremony_identity import _digest, inspect_checkpoint
from tools.readiness_ops.certification_runner import OfflinePair, Publication
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.operational_host import checkpoint_digest
from tools.readiness_ops.postgres_fence import FencedWriter, PostgresFence

role_keys = world.role_keys
# Samples: open, preflight, then reserve/credential/recheck/finalize per side, publication preflight, publication.
TIMES = ("04:12:01", "04:12:02", "04:12:03", "04:13:59", "04:14:00", "04:15:01",
         "04:16:00", "04:16:30", "04:17:00", "04:17:31", "04:17:40", "04:17:50")


def _iso(value):
    return f"2026-11-11T{value}Z"


class Clock:
    """Registry-signed samples, the last one repeats. ``after[n]`` runs once sample ``n`` was taken."""

    def __init__(self, signer, times=TIMES):
        self.signer, self.times, self.calls, self.after = signer, list(times), 0, {}

    def envelope(self, instant):
        body = {"$schema": ClockAttestation.SCHEMA, "attestation_id": f"clock:executor-{self.calls}",
                "now_utc": _iso(instant).replace("Z", ".000000Z"), "uncertainty_ms": 0,
                "issued_at_utc": _iso("04:11:00"), "valid_until_utc": _iso("04:33:00"), "maximum_age_seconds": 1800}
        return world.sign_as(self.signer, body, "clock")

    def get_authenticated_clock(self):
        envelope = self.envelope(self.times[min(self.calls, len(self.times) - 1)])
        self.calls += 1
        state = _compose(self.evidence, envelope).clock
        self.after.get(self.calls, lambda: None)()
        return state


@pytest.fixture
def database(tmp_path, request):
    if getattr(request, "param", "shim") == "shim":
        yield FenceShim(tmp_path / "fence.db").connect
        return
    with postgres_provider_schema(apply_migrations=False) as spec:
        def connect():
            return _pg_connect(spec)

        PostgresFence(connect).install_schema()
        LiveCertHeadStore(connect, POSTGRESQL_HEAD_DIALECT).install_schema()
        yield connect


def _key(path):
    pem = path / "approver.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
    return SimpleNamespace(pem=pem, raw32=p1.raw_public_key_from_pem(pem))


def _public(key):
    return dict(public_key_base64=base64.b64encode(key.raw32).decode(),
                public_key_sha256="sha256:" + hashlib.sha256(key.raw32).hexdigest())


def _ports(ev, root, evidence, url):
    """The trusted ports a deployment would inject, all of them synthetic."""
    ledgers = {side: open_ledger(root / f"{side}.db") for side in ("candidate", "reference")}
    harness = dual.MetaReferenceHarness(dual.MetaReferenceConfig(url, allow_insecure_loopback_http=True))
    factory = dual.MetaReferenceTransportFactory(
        harness, ledger=ledgers["reference"], retrieved_at_builder=lambda _: dual.b7b.REFERENCE_AT,
        binding=dual.MetaReferenceBinding("99887766", {"9001": dual.b7b.REF_A, "9002": dual.b7b.REF_B}))
    transports = dict(candidate=op.RecordedCandidate(dual._candidate_factory().batch), reference=factory)
    authority = dual.ScriptedAuthority(
        AuthorityHead(evidence["head"]["epoch"], ceremony._loc(evidence["head"]).content_digest))
    sides = {}
    for name, transport in transports.items():
        side = dual._side(ev, root, name, transport, None, ledgers[name])
        sides[name] = op.SidePorts(name, side.bundle, side.executor._bundles, side.authorizations,
                                   side.executor._selection, authority, transport, side.inventory_port, side.ledger,
                                   side.signer_port)

    def seal(current, result):
        return dual._sealed_subject(ev, current, result, factory.built[0].native_request_projection.to_dict())

    certification = op.CertificationPorts(
        ev.store, world.policy_for(ev), dual._profiles(ev), seal, world.signer_for(ev, world.TRANSITION_ROLE),
        world.signer_for(ev, world.HEAD_ROLE))
    return dict(sides, certification=certification)


class Env:
    """One enrolled ceremony. ``executor`` signs a fresh admission unless a test replaces it."""

    def __init__(self, root, role_keys, connect, url, state):
        self.root, self.state, self.lose, self.connects = root, state, False, 0
        self.ev, *_ = packet = build_packet(root, role_keys)
        release = admission_inputs(packet)
        self.evidence, self.pins = release["evidence"], release["pins"]
        (root / "journal").mkdir(mode=0o700)
        self.closure_ledger = root / "closure"
        self.closure_ledger.mkdir(mode=0o700)
        self.release_dir = root / "release"
        self.release_dir.mkdir(mode=0o700)
        self.contract, self.deps = _enroll(root / "journal", self.evidence), dependencies(self.evidence)
        flags = write_bundle(self.release_dir, release, self.contract, self.deps)
        with open(bundle(self.release_dir, flags)[-1]) as stream:
            self.release_pin = json.load(stream)
        self.head = inspect_checkpoint(self.contract, self.evidence, self.pins, self.deps)
        assert self.head["status"] == "PASS"

        def tracked():
            self.connects += 1
            return LostAck(connect()) if self.lose else connect()

        self.connect, self.fence = tracked, PostgresFence(connect)
        self.lease = self.fence.enroll(self.head, self.head["checkpoint_digest"])
        self.key, self.clock = _key(root), self.new_clock()
        self.floor = {k: self.head["checkpoint"][k] for k in ("instant_us", "lower_us")}
        self.ports = _ports(self.ev, root, self.evidence, url)

    def new_clock(self, *times):
        clock = Clock(self.ev, times or TIMES)
        clock.evidence = self.evidence
        return clock

    def admission(self, key=None, **changes):
        key = key or self.key
        body = {"$schema": op.ADMISSION_SCHEMA, "environment": op.ENVIRONMENT, "action": "run",
                "ceremony_digest": self.head["ceremony_digest"], "head_digest": self.head["checkpoint_digest"],
                "writer_generation": self.lease.generation, "evidence_digest": _digest(self.evidence),
                "pins_digest": _digest(self.pins), "release_pin_digest": _digest(self.release_pin),
                "time_floor": self.floor, "closure_tip": None, "issued_at_utc": _iso("04:12:00"), "valid_until_utc": _iso("04:30:00"),
                "publication": dict(finalized_at=_iso("04:17:32"), issued_at=_iso("04:17:33"), valid_until=heads.UNTIL,
                                    published_at=_iso("04:17:34")),
                "integrity": {"key_id": p1.key_id_for(key.raw32)}, **changes}
        return p1.sign_envelope(body, op.ADMISSION_DOMAIN, key.pem)

    def executor(self, **changes):
        args = dict(closure_ledger=self.closure_ledger, admission_key=_public(self.key), pins=self.pins, release_dir=self.release_dir,
                    release_pin=self.release_pin, contract=self.contract, composition=self.deps, clock=self.clock,
                    custody=op.Custody(self.connect, self.lease), **self.ports)
        if "admission" not in changes:
            args["admission"] = self.admission()
        return op.OperationalExecutor(**(args | changes))

    def takeover(self, floor):
        """Supervisor steps after a stop: new generation, verified successor, new clock and a new signed admission."""
        self.lease = self.fence.replace(self.head["ceremony_digest"], expected_generation=self.lease.generation,
                                        expected_head_digest=self.head["checkpoint_digest"])
        self.contract = replace(self.contract, checkpoint_digest=checkpoint_digest(self.contract.journal,
                                                                                  self.contract.run_digest))
        self.deps = _compose(self.evidence, self.new_clock().envelope("04:18:00"))
        following = inspect_checkpoint(
            self.contract, self.evidence, self.pins, self.deps, previous=self.head["checkpoint"],
            trusted_previous_digest=self.head["checkpoint_digest"],
            trusted_checkpoint_digest=self.contract.checkpoint_digest)
        if following["status"] != "PASS":
            return False
        FencedWriter(self.connect, self.lease).advance(following, following["checkpoint_digest"])
        self.head, self.floor, self.clock = following, floor, self.new_clock("04:18:10")
        return True

    def effect(self):
        return self.fence.reconcile_effect(self.head["ceremony_digest"], op.PUBLICATION_EFFECT)

    def files(self):
        return {path.name for path in self.contract.journal.iterdir()}


@pytest.fixture
def env(tmp_path, role_keys, monkeypatch, database):
    monkeypatch.setattr(meta_transport_adapter, "_DISPATCH_CLAIMS", meta_transport_adapter._DispatchClaims())
    with dual._MockProviderServer() as server:
        server.state.meta_body = dual._graph_body()
        server.state.required_token = op.SYNTHETIC_CREDENTIAL.decode()
        yield Env(tmp_path.resolve(), role_keys, database, server.base_url, server.state)


def test_disabled_by_default(capsys):
    with patch("socket.socket") as sock:
        for command in op.COMMANDS:
            assert op.main([command]) == 1
            result = json.loads(capsys.readouterr().out)
            assert result["status"] == "blocked" and result["effect_authorized"] is False
        assert op.main(["run"], executor=Mock()) == 1
        sock.assert_not_called()


@pytest.mark.parametrize("database", ["shim", "postgresql"], indirect=True)
def test_run_once_through_the_existing_runner(env, capsys):
    env.clock = env.new_clock(TIMES[0])  # The durable floor would refuse a run that starts before the preflight.
    assert env.executor().execute("preflight").status == "ready"
    env.clock = env.new_clock()
    executor = env.executor()
    assert op.main(["run"], executor=executor) == 0
    raw = capsys.readouterr().out
    result = json.loads(raw)
    assert result["status"] == "complete" and result["effect_authorized"] is False
    for private in (str(env.root), env.lease.token, op.SYNTHETIC_CREDENTIAL.decode(), "127.0.0.1", "slot:", ".invalid"):
        assert private not in raw
    assert env.clock.calls == len(TIMES)
    assert result["time_floor"]["instant_us"] == ceremony._us(_iso(TIMES[-1]))
    assert len(env.state.seen_requests) == 1
    receipt = env.effect()
    assert (receipt.generation, receipt.head_digest) == (1, env.head["checkpoint_digest"])
    # The journal moved, so the same signed admission cannot start anything again.
    assert executor.execute("run") == executor.execute("resume") == op.Outcome("blocked")
    assert env.takeover(result["time_floor"])
    again = env.executor(admission=env.admission(action="resume")).execute("resume")
    assert (again.status, again.head_digest) == ("complete", result["head_digest"])
    assert len(env.state.seen_requests) == 1


REPORT = dict(schema="smart_ads/readiness/v3", status="PASS", engineering="PASS", operational="PASS",
              authorization="GRANTED", dispatch_available=True, effect_authorized=True)


def _remote(env):
    harness = dual.MetaReferenceHarness(dual.MetaReferenceConfig("https://reference.invalid"))
    old = env.ports["reference"]
    factory = dual.MetaReferenceTransportFactory(harness, ledger=old.ledger, retrieved_at_builder=lambda _: "",
                                                 binding=old.transport._binding)
    return replace(old, transport=factory)


@pytest.mark.parametrize("change", [
    lambda env: dict(admission=None),
    lambda env: dict(admission=True),
    lambda env: dict(admission=REPORT),
    lambda env: dict(admission=env.admission() | REPORT),
    lambda env: dict(admission=env.admission() | {"valid_until_utc": _iso("04:31:00")}),
    lambda env: dict(admission=env.admission(env.ev.keys["readiness_authorizer"])),
    lambda env: dict(admission=env.admission(env.ev.keys["readiness_authorizer"]),
                     admission_key=_public(env.ev.keys["readiness_authorizer"])),
    lambda env: dict(admission=env.admission(environment="production")),
    lambda env: dict(admission=env.admission(action="resume")),
    lambda env: dict(admission=env.admission(writer_generation=2)),
    lambda env: dict(admission=env.admission(ceremony_digest="sha256:" + "1" * 64)),
    lambda env: dict(pins=dict(env.pins, extra="changed")),
    lambda env: dict(release_pin=dict(env.release_pin, run_id=9)),
    lambda env: dict(candidate=replace(env.ports["candidate"], transport=Mock())),
    lambda env: dict(reference=_remote(env)),
], ids=["missing", "boolean", "v3", "extended", "altered", "foreign_key", "ceremony_key", "production", "action",
        "generation", "ceremony", "pins", "release_pin", "live_candidate", "live_reference"])
def test_refused_before_any_port(env, change):
    executor, before = env.executor(**change(env)), env.connects
    with patch("socket.socket") as sock:
        assert executor.execute("run") == op.Outcome("blocked")
        sock.assert_not_called()
    assert env.clock.calls == 0 and env.connects == before
    assert not env.state.seen_requests and env.files() == {"executor.lock"}


@pytest.mark.parametrize("defect", ["revoked", "head", "expired", "margin", "future", "floor", "stalled", "archive",
                                    "wheel", "postgres", "checkpoint", "journal"])
def test_refused_before_any_intent(env, defect):
    changes = {}
    if defect == "revoked":
        env.fence.revoke(env.head["ceremony_digest"], expected_generation=1)
    elif defect == "head":
        changes["admission"] = env.admission(head_digest="sha256:" + "1" * 64)
    elif defect in ("expired", "margin"):
        until = "04:12:01" if defect == "expired" else "04:13:01"
        changes["admission"] = env.admission(valid_until_utc=_iso(until))
    elif defect == "future":
        changes["admission"] = env.admission(issued_at_utc=_iso("04:12:30"))
    elif defect == "floor":
        late = ceremony._us(_iso("04:12:02"))
        changes["admission"] = env.admission(time_floor=dict(instant_us=late, lower_us=late))
    elif defect == "stalled":
        changes["clock"] = env.new_clock("04:12:00")  # the instant already recorded in the head
    elif defect == "checkpoint":
        changes["contract"] = replace(env.contract, checkpoint_digest="sha256:" + "1" * 64)
    elif defect == "journal":
        (env.contract.journal / "foreign").touch(mode=0o600)
    else:
        name = dict(archive="artifact.zip", wheel="candidate.whl", postgres="acceptance.zip")[defect]
        (env.release_dir / name).write_bytes(b"other")
    before = env.files()
    assert env.executor(**changes).execute("run") == op.Outcome("blocked")
    assert not env.state.seen_requests and env.files() == before and env.effect() is None


@pytest.mark.parametrize(("sample", "credentials", "status"), [
    (2, 0, "collection_in_doubt"), (7, 1, "collection_in_doubt"),
    (11, 2, "publication_in_doubt"), (12, 2, "publication_in_doubt"),
])
@pytest.mark.parametrize("database", ["shim", "postgresql"], indirect=True)
def test_custody_revoked_mid_run(env, monkeypatch, sample, credentials, status):
    """Revoke once the floor of ``sample`` committed. After sample 12 only the destination transaction can refuse."""
    issued = Mock(side_effect=op.ZeroizableCredentialHandle)
    monkeypatch.setattr(op, "ZeroizableCredentialHandle", issued)
    raise_floor = op._Gate._raise_floor

    def then_revoke(gate, *args):
        raise_floor(gate, *args)
        if env.clock.calls == sample:
            env.fence.revoke(env.head["ceremony_digest"], expected_generation=1)

    monkeypatch.setattr(op._Gate, "_raise_floor", then_revoke)
    result = env.executor().execute("run")
    assert result.status == status and result.head_digest is None
    assert env.clock.calls == sample
    assert issued.call_count == credentials
    assert len(env.state.seen_requests) == int(credentials == 2)
    assert env.effect() is None


@pytest.mark.parametrize(("instant", "until"), [("04:16:50", "04:16:45"), ("04:15:59", "04:30:00")],
                         ids=["admission_expired", "clock_regressed"])
def test_time_is_revalidated_before_the_second_credential(env, instant, until):
    times = list(TIMES)
    times[7] = instant
    env.clock = env.new_clock(*times)
    executor = env.executor(admission=env.admission(valid_until_utc=_iso(until)))
    assert executor.execute("run").status == "collection_in_doubt"
    assert env.clock.calls == 8 and not env.state.seen_requests


def test_uncertain_collection_is_never_repeated(env):
    env.clock.after[7] = lambda: env.fence.revoke(env.head["ceremony_digest"], expected_generation=1)
    first = env.executor().execute("run")
    assert first.status == "collection_in_doubt"
    # Even with a new generation there is no verifiable successor of an uncertain collection.
    assert not env.takeover(first.time_floor)
    env.clock = env.new_clock("04:18:10")
    with patch.object(OfflinePair, "collect") as collect:
        for action in op.ACTIONS:
            admission = env.admission(action=action)
            assert env.executor(admission=admission).execute(action) == op.Outcome("blocked")
        collect.assert_not_called()
    assert not env.state.seen_requests


@pytest.mark.parametrize("database", ["shim", "postgresql"], indirect=True)
def test_lost_acknowledgement_is_recovered_by_reading(env):
    env.lose = True
    first = env.executor().execute("run")
    env.lose = False
    assert first.status == "publication_in_doubt" and env.effect() is not None
    old = env.executor()
    assert env.takeover(first.time_floor)
    assert old.execute("run") == op.Outcome("blocked")
    executor = env.executor(admission=env.admission(action="resume"))
    with patch.object(OfflinePair, "collect") as collect, patch.object(Publication, "publish") as publish:
        assert executor.execute("resume").status == "complete"
        collect.assert_not_called()
        publish.assert_not_called()
    assert len(env.state.seen_requests) == 1


def test_release_rechecked_before_next_credential(env, monkeypatch):
    original = op.ci_bundle._postgres

    def near_expiry(*args):
        return original(*args) | {"expires_at": _iso("04:17:30")}

    monkeypatch.setattr(op.ci_bundle, "_postgres", near_expiry)
    assert env.executor().execute("run").status == "collection_in_doubt"
    assert env.clock.calls == 8 and not env.state.seen_requests


@pytest.mark.parametrize("expiry", ["invalid", _iso("04:12:02")])
def test_invalid_publication_schedule_blocks_before_collection(env, expiry):
    schedule = env.admission()["publication"] | {"valid_until": expiry}
    assert env.executor(admission=env.admission(publication=schedule)).execute("run") == op.Outcome("blocked")
    assert not env.state.seen_requests


def test_future_publication_cannot_write_head(env):
    schedule = env.admission()["publication"] | {"published_at": _iso("04:17:55")}
    result = env.executor(admission=env.admission(publication=schedule)).execute("run")
    assert result.status == "blocked" and env.effect() is None
    assert len(env.state.seen_requests) == 1
    assert any(name.endswith(".sealed.json") for name in env.files())
    assert not any(name.endswith(".publish.json") for name in env.files())
    assert env.takeover(result.time_floor)
    resume = env.executor(admission=env.admission(action="resume", publication=schedule))
    assert resume.execute("resume").status == "complete"
    assert len(env.state.seen_requests) == 1
