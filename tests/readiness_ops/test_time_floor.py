"""Durable time floor of the signed executor: restart, takeover, rollback, isolation and restored copies.

The ``shim`` cases exercise the Python code only. Triggers and row locks are proven by the ``postgresql`` cases.
"""
from copy import deepcopy
from dataclasses import replace

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops.test_operational_executor import (  # noqa: F401 - fixtures
    TIMES, _iso, _public, database, env, role_keys,
)
from tests.readiness_ops.test_postgres_fence import _sql
from tests.readiness_ops.test_round6_integration import _connector, _sqlite_copy
from tools.readiness_ops import ceremony, operational_executor as op
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.postgres_fence import (
    FenceConflictError, FencedWriter, FenceLostError, FenceOutcomeUnknownError, FenceTamperError, FenceTimeFloorError,
    PostgresFence, WriterLease,
)

BOTH = pytest.mark.parametrize("database", ["shim", "postgresql"], indirect=True)
OTHER = "sha256:" + "1" * 64


def _at(value):
    return ceremony._us(_iso(value))


def _sample(env, value):  # noqa: F811
    return ClockAttestation.from_dict(env.clock.envelope(value), require_signed=True)


def _record(env, value, *, lease=None, head=None, connect=None):  # noqa: F811
    writer = FencedWriter(connect or env.connect, lease or env.lease)
    return writer.record_time_floor(head or env.head["checkpoint_digest"], _sample(env, value))


def _stored(env):  # noqa: F811
    floor = env.fence.status(env.head["ceremony_digest"]).time_floor
    return floor.generation, floor.instant_us


def _replace_writer(env):  # noqa: F811
    env.lease = env.fence.replace(env.head["ceremony_digest"], expected_generation=env.lease.generation,
                                  expected_head_digest=env.head["checkpoint_digest"])


def _restarted(env, value, **changes):  # noqa: F811
    """Sample through a new gate. Only the signed admission and the lease outlive the previous process."""
    admission = op.verify_admission(env.admission(**changes), _public(env.key))
    gate = op._Gate(admission, env.evidence, env.pins, env.new_clock(value), op.Custody(env.connect, env.lease))
    gate.get_authenticated_clock()
    return gate


@BOTH
def test_floor_survives_restart_and_takeover(env):  # noqa: F811
    assert _stored(env) == (1, env.head["checkpoint"]["instant_us"])
    _restarted(env, "04:12:10")
    with pytest.raises(ValueError, match="inconsistent evidence"):
        _restarted(env, "04:12:05")
    _replace_writer(env)
    assert _stored(env) == (1, _at("04:12:10"))  # Inherited, still attributed to the generation that sampled it.
    with pytest.raises(ValueError, match="inconsistent evidence"):
        _restarted(env, "04:12:09")
    assert _restarted(env, "04:12:10").floor["instant_us"] == _at("04:12:10")
    _restarted(env, "04:12:20")
    assert _stored(env) == (2, _at("04:12:20"))


@BOTH
def test_only_the_current_writer_moves_the_floor(env):  # noqa: F811
    old, digest = env.lease, env.head["ceremony_digest"]
    _record(env, "04:12:10")
    with pytest.raises(FenceConflictError):
        _record(env, "04:12:30", head=OTHER)
    _replace_writer(env)
    for lease in (old, WriterLease(digest, 2, old.token), WriterLease(digest, 1, env.lease.token)):
        with pytest.raises(FenceLostError):
            _record(env, "04:12:30", lease=lease)
    with pytest.raises(FenceTimeFloorError):
        _record(env, "04:12:09")
    with pytest.raises(ClosedValidationError):
        FencedWriter(env.connect, env.lease).record_time_floor(
            env.head["checkpoint_digest"], replace(_sample(env, "04:12:30"), integrity=None))
    env.fence.revoke(digest, expected_generation=2)
    with pytest.raises(FenceLostError):
        _record(env, "04:12:30")
    assert _stored(env) == (1, _at("04:12:10"))


class _Unanswered:
    """COMMIT never answers. ``landed`` tells whether the server applied it."""

    def __init__(self, inner, landed):
        self._inner, self._landed = inner, landed

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def cursor(self):
        return _Unanswered(self._inner.cursor(), self._landed)

    def execute(self, sql, params=None):
        if sql != "COMMIT":
            self._inner.execute(sql, params)
            return
        self._inner.execute("COMMIT" if self._landed else "ROLLBACK")
        raise ConnectionError("private driver text")


@BOTH
def test_rollback_keeps_the_previous_floor(env):  # noqa: F811
    _record(env, "04:12:10")
    for landed, value in ((False, "04:12:10"), (True, "04:12:20")):
        with pytest.raises(FenceOutcomeUnknownError) as caught:
            _record(env, "04:12:20", connect=lambda: _Unanswered(env.connect(), landed))
        assert "private" not in str(caught.value) and _stored(env) == (1, _at(value))
    assert _record(env, "04:12:20").instant_us == _at("04:12:20")  # A new attempt with the same time is safe.


@BOTH
def test_floors_of_two_ceremonies_are_independent(env):  # noqa: F811
    other = deepcopy(env.head)
    other["checkpoint"]["ceremony_digest"] = other["ceremony_digest"] = OTHER
    tip = other["checkpoint_digest"] = _digest(other["checkpoint"])
    lease = env.fence.enroll(other, tip)
    _record(env, "04:12:30")
    assert env.fence.status(OTHER).time_floor.instant_us == other["checkpoint"]["instant_us"]
    with pytest.raises(FenceLostError):
        _record(env, "04:12:40", lease=WriterLease(OTHER, 1, env.lease.token), head=tip)
    assert _record(env, "04:12:10", lease=lease, head=tip).ceremony_digest == OTHER
    assert _stored(env) == (1, _at("04:12:30"))


def test_custody_lost_between_sample_and_record_starts_nothing(env):  # noqa: F811
    env.clock.after[2] = lambda: env.fence.revoke(env.head["ceremony_digest"], expected_generation=1)
    assert env.executor().execute("run").status == "blocked"
    assert env.clock.calls == 2 and _stored(env) == (1, _at(TIMES[0]))
    assert env.files() == {"executor.lock"} and not env.state.seen_requests


def test_stored_floor_without_a_clock_signature_blocks_the_executor(env):  # noqa: F811
    """The fence has no key. The executor verifies a floor it did not record before it asks for the time."""
    envelope = world.sign_as(env.ev, env.clock.envelope("04:12:00"), "readiness_authorizer")
    FencedWriter(env.connect, env.lease).record_time_floor(
        env.head["checkpoint_digest"], ClockAttestation.from_dict(envelope, require_signed=True))
    assert env.executor().execute("preflight") == op.Outcome("blocked")
    assert env.clock.calls == 0


def test_restored_copy_keeps_its_floor_and_the_admission_covers_the_rest(env, tmp_path):  # noqa: F811
    _record(env, "04:12:10")
    copy = tmp_path / "copy.db"
    _sqlite_copy(tmp_path / "fence.db", copy)
    latest = _record(env, "04:12:30")
    env.connect = _connector(copy)
    env.fence = PostgresFence(env.connect)
    env.fence.revoke(env.head["ceremony_digest"], expected_generation=1)
    _replace_writer(env)
    assert _stored(env) == (1, _at("04:12:10"))
    with pytest.raises(ValueError, match="inconsistent evidence"):
        _restarted(env, "04:12:05")
    # Samples taken after the copy are unknown to it. Only the signed admission can carry them.
    signed = dict(instant_us=latest.instant_us, lower_us=latest.lower_us)
    with pytest.raises(ValueError, match="inconsistent evidence"):
        _restarted(env, "04:12:20", time_floor=signed)
    _restarted(env, "04:12:30", time_floor=signed)
    assert _stored(env) == (2, latest.instant_us)


@pytest.mark.parametrize("database", ["postgresql"], indirect=True)
def test_database_refuses_direct_floor_changes(env):  # noqa: F811
    _record(env, "04:12:10")
    lower = "floor_instant_us = floor_instant_us - 1, floor_lower_us = floor_lower_us - 1"
    for change, params, reason in (
            (lower, None, "lease_lost"),
            (lower + ", floor_proof = %s", (env.lease.token,), "floor_regression"),
            ("floor_attestation = NULL, floor_proof = %s", (env.lease.token,), "floor_regression"),
            ("floor_generation = 2, floor_proof = %s", (env.lease.token,), "floor_regression")):
        with pytest.raises(Exception, match="ceremony_fence_" + reason):
            _sql(env.connect, f"UPDATE ceremony_writer_fence SET {change}", params)  # noqa: S608
    assert _stored(env) == (1, _at("04:12:10"))
    # A schema without the guard, such as version 1, is refused instead of being used without a floor.
    _sql(env.connect, "DROP TRIGGER ceremony_fence_floor_guard ON ceremony_writer_fence")
    with pytest.raises(FenceTamperError):
        env.fence.install_schema()
    assert env.executor().execute("preflight") == op.Outcome("blocked") and env.clock.calls == 0


def test_expired_admission_does_not_advance_floor(env):  # noqa: F811
    before = _stored(env)
    admission = env.admission(valid_until_utc=_iso("04:12:01"))
    assert env.executor(admission=admission).execute("preflight").status == "blocked"
    assert _stored(env) == before
