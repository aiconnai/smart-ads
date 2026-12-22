"""Start marks of the signed executor: revocation between check and effect, unknown results, no replay and roles.

The ``shim`` cases exercise the Python code only. Row locks, triggers and grants are proven by ``postgresql`` cases.
"""
from pathlib import Path
import re
from types import SimpleNamespace
import uuid

import pytest

from tests.readiness_ops._fence_shim import LostAck
from tests.readiness_ops.test_operational_executor import _iso, database, env, role_keys  # noqa: F401 - fixtures
from tests.readiness_ops.test_postgres_fence import _sql
from tests.readiness_ops.test_time_floor import BOTH, OTHER, _replace_writer
from tools.provider_runtime.reservation_ledger import ReservationLedger
from tools.readiness_ops import operational_executor as op, postgres_fence as fence, transition_custody as tc
from tools.readiness_ops.certification_runner import Publication
from tools.readiness_ops.meta_transport_adapter import MetaReferenceTransportAdapter

STARTS = list(tc.SETTLED_BY)
EFFECTS = ["reserve", "credential", "dispatch"] * 2 + ["publication"]  # One observable effect per start.
RUNBOOK = Path(tc.__file__).with_name("TRANSITION_CUSTODY.md")


@pytest.fixture
def effects(env, monkeypatch):  # noqa: F811
    """Protected operations that really began, in order."""
    done = []

    def spy(owner, name, label):
        original = getattr(owner, name)

        def called(*args, **kwargs):
            done.append(label)
            return original(*args, **kwargs)

        monkeypatch.setattr(owner, name, called)

    spy(ReservationLedger, "reserve", "reserve")
    spy(op, "ZeroizableCredentialHandle", "credential")
    spy(op.RecordedCandidate, "fetch", "dispatch")
    spy(MetaReferenceTransportAdapter, "fetch", "dispatch")
    spy(Publication, "publish", "publication")
    return done


def _revoke(env):  # noqa: F811
    env.fence.revoke(env.head["ceremony_digest"], expected_generation=env.lease.generation)


def _states(env):  # noqa: F811
    return tc.inspect_transitions(env.connect, env.head["ceremony_digest"])


def _custody(env, connect=None):  # noqa: F811
    return tc.TransitionCustody(connect or env.connect, env.lease, env.head["checkpoint_digest"], OTHER)


def _around(monkeypatch, start, *, before=lambda: None, after=lambda: None):
    """Run an action between the last check and the mark of ``start``, or between that mark and its effect."""
    record = tc.TransitionCustody.record

    def wrapped(self, transition):
        if transition == start:
            before()
        record(self, transition)
        if transition == start:
            after()

    monkeypatch.setattr(tc.TransitionCustody, "record", wrapped)


@BOTH
def test_complete_run_settles_every_transition(env, effects):  # noqa: F811
    assert env.executor().execute("run").status == "complete"
    assert effects == EFFECTS
    with pytest.raises(fence.FenceConflictError, match="revoke the writer"):
        _states(env)
    _revoke(env)
    assert _states(env) == dict.fromkeys(STARTS, "settled")


@BOTH
@pytest.mark.parametrize("index", range(len(STARTS)), ids=STARTS)
def test_revocation_after_the_check_stops_the_effect(env, effects, monkeypatch, index):  # noqa: F811
    _around(monkeypatch, STARTS[index], before=lambda: _revoke(env))
    status = "publication_in_doubt" if STARTS[index] == tc.PUBLICATION_START else "collection_in_doubt"
    assert env.executor().execute("run").status == status
    assert effects == EFFECTS[:index]
    states = list(_states(env).values())
    assert set(states[index:]) == {"not_started"} and "not_started" not in states[:index]


@BOTH
@pytest.mark.parametrize("side", ["candidate", "reference"])
def test_request_in_flight_stays_in_doubt_and_is_never_replayed(env, effects, monkeypatch, side):  # noqa: F811
    owner = dict(candidate=op.RecordedCandidate, reference=MetaReferenceTransportAdapter)[side]
    fetch = owner.fetch

    def revoked_while_answering(self, call, *, deadline_seconds):
        batch = fetch(self, call, deadline_seconds=deadline_seconds)
        _revoke(env)
        return batch

    monkeypatch.setattr(owner, "fetch", revoked_while_answering)
    assert env.executor().execute("run").status == "collection_in_doubt"
    began, dispatch = list(effects), tc.transition_id("dispatch", side)
    assert began == EFFECTS[:STARTS.index(dispatch) + 1]
    assert _states(env)[dispatch] == "in_doubt"
    _replace_writer(env)
    with pytest.raises(fence.FenceDuplicateEffectError):
        _custody(env).record(dispatch)
    assert env.executor().execute("run") == op.Outcome("blocked")
    assert effects == began


@BOTH
def test_unanswered_mark_starts_nothing_and_stays_in_doubt(env, effects):  # noqa: F811
    dispatch = tc.transition_id("dispatch", "candidate")
    custody = op.Custody(lambda: LostAck(env.connect(), dispatch), env.lease)
    assert env.executor(custody=custody).execute("run").status == "collection_in_doubt"
    assert effects == EFFECTS[:2]
    _revoke(env)
    assert _states(env)[dispatch] == "in_doubt"  # Conservative: the server cannot know that nothing was sent.


@BOTH
def test_head_transaction_still_refuses_after_the_publication_mark(env, effects, monkeypatch):  # noqa: F811
    _around(monkeypatch, tc.PUBLICATION_START, after=lambda: _revoke(env))
    assert env.executor().execute("run").status == "publication_in_doubt"
    assert effects == EFFECTS and env.effect() is None
    assert _states(env)[tc.PUBLICATION_START] == "in_doubt"


def test_slow_or_unknown_marks_are_refused(env, monkeypatch):  # noqa: F811
    ticks = iter((0.0, tc.MAX_START_SECONDS + 1))
    monkeypatch.setattr(tc, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    with pytest.raises(fence.FenceError, match="too long"):
        _custody(env).record(STARTS[0])
    before = env.connects
    for name in (tc.PUBLICATION_EFFECT, "transition:other"):
        with pytest.raises(fence.FenceError, match="unknown transition"):
            _custody(env).record(name)
    assert env.connects == before
    _revoke(env)
    assert _states(env)[STARTS[0]] == "in_doubt"


@pytest.fixture
def roles(env):  # noqa: F811
    """The runbook grants, applied verbatim to disposable role names."""
    suffix = uuid.uuid4().hex[:10]
    names = {name: f"{name}_{suffix}" for name in ("fence_executor", "fence_supervisor")}
    names["fence_schema"] = _sql(env.connect, "SELECT pg_catalog.current_schema()")[0][0]
    script = re.search(r"```sql\n(.*?)```", RUNBOOK.read_text(encoding="utf-8"), re.S).group(1)
    for name, actual in names.items():
        script = script.replace(name, actual)

    def session(role):
        def opened():
            conn = env.connect()
            conn.execute(f"SET ROLE {names[role]}")
            return conn

        return opened

    _sql(env.connect, script)
    try:
        yield SimpleNamespace(executor=session("fence_executor"), supervisor=session("fence_supervisor"))
    finally:
        for role in ("fence_executor", "fence_supervisor"):
            _sql(env.connect, f"DROP OWNED BY {names[role]}")
            _sql(env.connect, f"DROP ROLE {names[role]}")


@pytest.mark.parametrize("database", ["postgresql"], indirect=True)
def test_runbook_roles_are_sufficient_and_separate(env, roles):  # noqa: F811
    ceremony, head = env.head["ceremony_digest"], env.head["checkpoint_digest"]
    custody = op.Custody(roles.executor, env.lease)
    assert env.executor(custody=custody).execute("run").status == "complete"
    intruder, supervisor = fence.PostgresFence(roles.executor), fence.PostgresFence(roles.supervisor)
    for attempt in (lambda: intruder.revoke(ceremony, expected_generation=1),
                    lambda: intruder.replace(ceremony, expected_generation=1, expected_head_digest=head)):
        with pytest.raises(fence.FenceError, match="InsufficientPrivilege"):
            attempt()
    with pytest.raises(fence.FenceError, match="InsufficientPrivilege"):
        fence.FencedWriter(roles.supervisor, env.lease).write(head, "effect:other", OTHER, lambda cur: None)
    supervisor.revoke(ceremony, expected_generation=1)
    assert tc.inspect_transitions(roles.supervisor, ceremony) == dict.fromkeys(STARTS, "settled")
    assert supervisor.replace(ceremony, expected_generation=1, expected_head_digest=head).generation == 2


@BOTH
@pytest.mark.parametrize("side", ["candidate", "reference"])
def test_revoke_during_build_stops_fetch(env, effects, monkeypatch, side):  # noqa: F811
    owner = op.RecordedCandidate if side == "candidate" else op.MetaReferenceTransportFactory
    build = owner.build_transport

    def revoked(self, credential):
        transport = build(self, credential)
        _revoke(env)
        return transport

    monkeypatch.setattr(owner, "build_transport", revoked)
    assert env.executor().execute("run").status == "collection_in_doubt"
    dispatch = tc.transition_id("dispatch", side)
    assert effects == EFFECTS[:STARTS.index(dispatch)]
    assert not env.state.seen_requests
    assert _states(env)[dispatch] == "in_doubt"
    _replace_writer(env)
    with pytest.raises(fence.FenceDuplicateEffectError):
        _custody(env).record(dispatch)


@pytest.mark.parametrize("expiry", ["admission", "release"])
def test_dispatch_budget_preserves_the_full_deadline(env, effects, monkeypatch, expiry):  # noqa: F811
    until = _iso("04:15:02")
    if expiry == "release":
        original = op.ci_bundle._postgres
        monkeypatch.setattr(op.ci_bundle, "_postgres", lambda *args: original(*args) | {"expires_at": until})
    admission = env.admission(valid_until_utc=until) if expiry == "admission" else env.admission()
    assert env.executor(admission=admission).execute("run").status == "collection_in_doubt"
    assert effects == EFFECTS[:2]
    _revoke(env)
    assert _states(env)[STARTS[2]] == "in_doubt"


def test_slow_build_stops_fetch(env, effects, monkeypatch):  # noqa: F811
    monkeypatch.setattr(op, "monotonic", lambda: 0.0)
    build = op.RecordedCandidate.build_transport

    def delayed(self, credential):
        monkeypatch.setattr(op, "monotonic", lambda: tc.MAX_START_SECONDS + 1)
        return build(self, credential)

    monkeypatch.setattr(op.RecordedCandidate, "build_transport", delayed)
    assert env.executor().execute("run").status == "collection_in_doubt"
    assert effects == EFFECTS[:2]
    _revoke(env)
    assert _states(env)[STARTS[2]] == "in_doubt"


def test_orphan_response_is_not_settled(env):  # noqa: F811
    _custody(env).record(tc.transition_id("response", "candidate"))
    _revoke(env)
    assert _states(env)[tc.transition_id("dispatch", "candidate")] == "in_doubt"
