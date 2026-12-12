"""Adapter behaviour that is specific to the PostgreSQL implementation.

`pgh` (fake model only) covers injection, NOT_INSTALLED, redaction, transaction hygiene and
lock ordering. `pg_harness` (fake model, plus a real PostgreSQL when opted in) covers the
publish/stale-head semantics that have no local-runtime equivalent.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import threading

import pytest

from tests.d4_runtime._fake_pg import SECRET, FakeDbError
from tests.d4_runtime._harness import NOW, Harness, build_harness, constant_clock
from tools.d4_runtime import (
    AUTHORITY_MODE,
    NOT_INSTALLED,
    NotInstalled,
    NotInstalledError,
    PostgresProtectedRuntime,
    ProtectedRuntimeError,
    RuntimeUnavailableError,
    admin,
    open_protected_runtime,
)
from tools.governance.decomposition_d4_builders import DECOMPOSITION_HEAD_SCHEMA
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, Floor
from tools.governance.jcs import canonicalize
from tools.governance.locator import digest, make_locator


@pytest.fixture
def pgh(tmp_path: Path) -> Harness:
    return build_harness("pg-fake", tmp_path)


@pytest.fixture(params=["pg-fake", "pg-real"])
def pg_harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg)


def _row(h: Harness) -> dict:
    return h.server.rows[(h.pins.installation_authority, h.pins.cell_id)]


# -- injection and NOT_INSTALLED -------------------------------------------------------------
def test_factory_returns_not_installed_for_every_missing_port_without_connecting(pgh: Harness) -> None:
    server, clock, before = pgh.server, constant_clock(), pgh.server.opened
    assert open_protected_runtime() is NOT_INSTALLED
    assert open_protected_runtime(connection_factory=server.connect, pins=pgh.pins) is NOT_INSTALLED
    assert open_protected_runtime(pins=pgh.pins, clock_provider=clock) is NOT_INSTALLED
    assert open_protected_runtime(connection_factory=server.connect, clock_provider=clock) is NOT_INSTALLED
    assert open_protected_runtime(connection_factory=server.connect, pins=object(), clock_provider=clock) is NOT_INSTALLED
    assert server.opened == before
    assert not NOT_INSTALLED and repr(NOT_INSTALLED) == "NOT_INSTALLED" and NotInstalled() is NOT_INSTALLED


def test_factory_builds_a_runtime_when_everything_is_injected_and_pinned(pgh: Harness) -> None:
    rt = open_protected_runtime(connection_factory=pgh.server.connect, pins=pgh.pins, clock_provider=constant_clock())
    assert isinstance(rt, PostgresProtectedRuntime) and rt
    assert rt.AUTHORITY_MODE == AUTHORITY_MODE and "non_production" in AUTHORITY_MODE


@pytest.mark.parametrize("change", [
    {"configuration_digest": digest(b"another config")},
    {"cell_id": "another-cell"},
    {"installation_authority": "another-authority"},
    {"head_register": "head:another"},
    {"checkpoint_register": "checkpoint:another"},
    {"decomposition_head_register": "decomp-head:another"},
    {"allow_synthetic_dispositions": False},
])
def test_pin_mismatch_is_not_installed_and_never_a_fallback(pgh: Harness, change: dict) -> None:
    pins = replace(pgh.pins, **change)
    assert open_protected_runtime(connection_factory=pgh.server.connect, pins=pins, clock_provider=constant_clock()) is NOT_INSTALLED
    with pytest.raises(NotInstalledError):
        PostgresProtectedRuntime(pgh.server.connect, pins, clock_provider=constant_clock())


@pytest.mark.parametrize("limits", [{"lock_timeout_ms": 0}, {"statement_timeout_ms": -1}, {"lock_timeout_ms": True}])
def test_invalid_timeouts_are_not_installed(pgh: Harness, limits: dict) -> None:
    assert open_protected_runtime(
        connection_factory=pgh.server.connect, pins=pgh.pins, clock_provider=constant_clock(), **limits
    ) is NOT_INSTALLED


def test_timeouts_are_applied_per_transaction(pgh: Harness) -> None:
    pgh.runtime().read_head(pgh.pins.head_register)
    assert pgh.server.timeouts[-1] == ("5000ms", "15000ms")
    rt = open_protected_runtime(
        connection_factory=pgh.server.connect, pins=pgh.pins, clock_provider=constant_clock(),
        lock_timeout_ms=250, statement_timeout_ms=1000,
    )
    rt.read_head(pgh.pins.head_register)
    assert pgh.server.timeouts[-1] == ("250ms", "1000ms")


# -- pins re-checked on every read ------------------------------------------------------------
def test_configuration_bytes_are_rehashed_against_the_pins_on_every_read(pgh: Harness) -> None:
    rt = pgh.runtime()
    assert rt.configuration_bytes() == pgh.config_bytes
    _row(pgh)["config_bytes"] = pgh.config_bytes + b" "
    with pytest.raises(NotInstalledError, match="configuration digest"):
        rt.configuration_bytes()
    _row(pgh)["config_bytes"], _row(pgh)["config_digest"] = pgh.config_bytes, digest(b"other")
    with pytest.raises(NotInstalledError):
        rt.read_head(pgh.pins.head_register)


def test_identity_columns_are_rechecked_on_every_read(pgh: Harness) -> None:
    rt = pgh.runtime()
    _row(pgh)["checkpoint_register"] = "checkpoint:swapped"
    with pytest.raises(NotInstalledError, match="pins mismatch"):
        rt.read_checkpoint(pgh.pins.checkpoint_register)


@pytest.mark.parametrize("column,value,read", [
    ("key_head_locator", " {}", lambda rt, p: rt.read_head(p.head_register)),
    ("checkpoint_locator", "{}", lambda rt, p: rt.read_checkpoint(p.checkpoint_register)),
    ("floor_epoch", 2, lambda rt, p: rt.observe_coherent_state_and_clock()),
    ("floor_epoch", 2, lambda rt, p: rt.read_checkpoint(p.checkpoint_register)),
])
def test_corrupt_stored_values_fail_closed(pgh: Harness, column: str, value: object, read) -> None:
    rt = pgh.runtime()
    _row(pgh)[column] = value
    with pytest.raises(ProtectedRuntimeError):
        read(rt, pgh.pins)


def test_non_canonical_stored_locator_is_rejected(pgh: Harness) -> None:
    rt = pgh.runtime()
    _row(pgh)["key_head_locator"] = canonicalize(pgh.head_locator).decode() + " "
    with pytest.raises(ProtectedRuntimeError, match="locator"):
        rt.read_head(pgh.pins.head_register)


def test_unexpected_column_types_are_rejected(pgh: Harness) -> None:
    rt = pgh.runtime()
    _row(pgh)["floor_seq"] = "1"
    with pytest.raises(RuntimeUnavailableError, match="column types"):
        rt.read_head(pgh.pins.head_register)


def test_published_stage5_head_is_read_but_its_cas_is_not_implemented(pgh: Harness) -> None:
    rt, locator = pgh.runtime(), make_locator(DECOMPOSITION_HEAD_SCHEMA, b"stage-5-head")
    _row(pgh).update(decomposition_head_locator=canonicalize(locator).decode(), decomposition_floor_epoch=1)
    assert rt.read_decomposition_head(pgh.pins.decomposition_head_register) == (locator, 1)
    snap = rt.observe_coherent_state_and_clock()
    assert snap["decomposition_head_locator"] == locator and snap["decomposition_floor_epoch"] == 1
    assert not callable(getattr(rt, "compare_and_swap_decomposition_head", None))


def test_observe_key_head_identity(pg_harness: Harness) -> None:
    runtime = pg_harness.runtime()
    head = runtime.read_head(pg_harness.pins.head_register)
    assert runtime.observe_key_head_identity() == (1, head["content_digest"])


# -- the clock is sampled while the shared lock is held ----------------------------------------
def test_clock_callback_runs_between_the_locking_read_and_the_commit(pgh: Harness) -> None:
    def provider():
        pgh.server.events.append("clock")
        return NOW
    rt = pgh.runtime(provider)
    pgh.server.events.clear()
    assert rt.authenticated_clock() == NOW
    assert pgh.server.events == ["observe", "clock", "commit"]
    pgh.server.events.clear()
    rt.read_head(pgh.pins.head_register)
    assert pgh.server.events == ["observe", "commit"]


def test_cas_cannot_commit_while_the_clock_callback_is_running(pgh: Harness) -> None:
    other, outcome, seen = pgh.runtime(), {}, {}
    thread = threading.Thread(
        target=lambda: outcome.setdefault("ok", pgh.cas(other, Floor(0, None, "v:1"), Floor(1, pgh.head_digest, "v:1")))
    )

    def provider():
        thread.start()
        thread.join(timeout=0.4)
        seen["blocked"] = thread.is_alive()
        return NOW
    pgh.runtime(provider).authenticated_clock()
    thread.join(timeout=10)
    assert seen["blocked"] is True and outcome == {"ok": True}
    assert pgh.floor() == Floor(1, pgh.head_digest, "v:2")


def test_failing_clock_callback_rolls_back_releases_the_lock_and_is_redacted(pgh: Harness) -> None:
    def provider():
        raise RuntimeError(f"clock service token={SECRET}")
    rt, rollbacks = pgh.runtime(provider), pgh.server.rollbacks
    with pytest.raises(ProtectedRuntimeError) as info:
        rt.authenticated_clock()
    assert SECRET not in str(info.value) and info.value.__cause__ is None
    assert pgh.server.rollbacks == rollbacks + 1 and not pgh.server.mutex.locked()


@pytest.mark.parametrize("bogus", [None, "2026-09-07T10:00:01Z", (NOW.lower_utc, NOW.upper_utc)])
def test_clock_callback_must_return_a_clock_interval(pgh: Harness, bogus: object) -> None:
    with pytest.raises(ProtectedRuntimeError, match="clock unavailable"):
        pgh.runtime(lambda: bogus).authenticated_clock()


# -- redaction, transactions, locks ------------------------------------------------------------
def test_driver_errors_never_reach_the_caller(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_execute = FakeDbError("password authentication failed", "28P01")
    with pytest.raises(RuntimeUnavailableError) as info:
        rt.read_head(pgh.pins.head_register)
    assert SECRET not in str(info.value) and "28P01" in str(info.value) and info.value.__cause__ is None


def test_connection_factory_errors_are_redacted(pgh: Harness) -> None:
    state = {"down": False}

    def factory():
        if state["down"]:
            raise OSError(f"could not connect to postgresql://app:{SECRET}@db.internal/d4")
        return pgh.server.connect()
    rt = PostgresProtectedRuntime(factory, pgh.pins, clock_provider=constant_clock())
    state["down"] = True
    with pytest.raises(RuntimeUnavailableError) as info:
        rt.read_head(pgh.pins.head_register)
    assert SECRET not in str(info.value) and "db.internal" not in str(info.value)


def test_commit_failure_reports_unknown_outcome_and_releases_the_lock(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_commit = True
    with pytest.raises(RuntimeUnavailableError, match="commit outcome unknown") as info:
        pgh.cas(rt, Floor(0, None, "v:1"), Floor(1, pgh.head_digest, "v:1"))
    assert SECRET not in str(info.value) and not pgh.server.mutex.locked()
    pgh.server.fail_commit = False
    assert pgh.floor() == Floor(0, None, "v:1")


def test_lock_timeout_surfaces_as_unavailable_not_as_a_cas_result(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.lock_wait_s = 0.2
    with pgh.server.mutex:
        with pytest.raises(RuntimeUnavailableError, match="55P03"):
            pgh.cas(rt, Floor(0, None, "v:1"), Floor(1, pgh.head_digest, "v:1"))


def test_autocommit_connections_are_refused_and_closed(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.autocommit = True
    opened, closed = pgh.server.opened, pgh.server.closed
    with pytest.raises(RuntimeUnavailableError, match="autocommit"):
        rt.read_head(pgh.pins.head_register)
    assert pgh.server.opened - opened == pgh.server.closed - closed == 1


def test_every_operation_ends_in_exactly_one_commit_or_rollback_and_closes(pgh: Harness) -> None:
    rt, head, server = pgh.runtime(), pgh.head_digest, pgh.server
    before = (server.opened, server.closed, server.commits, server.rollbacks)
    rt.read_head(pgh.pins.head_register)
    assert pgh.cas(rt, Floor(0, None, "v:1"), Floor(1, head, "v:1")) is True
    assert pgh.cas(rt, Floor(0, None, "v:1"), Floor(1, head, "v:1")) is False
    with pytest.raises(ProtectedRuntimeError):
        pgh.cas(rt, Floor(1, head, "v:2"), Floor(0, None, "v:2"))
    opened, closed, commits, rollbacks = (a - b for a, b in zip((server.opened, server.closed, server.commits, server.rollbacks), before))
    assert opened == closed == commits + rollbacks == 4 and rollbacks == 1


def test_invalid_cas_arguments_do_not_touch_the_database(pgh: Harness) -> None:
    rt, opened = pgh.runtime(), pgh.server.opened
    with pytest.raises(ProtectedRuntimeError):
        rt.compare_and_swap(pgh.pins.checkpoint_register, "not-a-floor", Floor(0, None, "v:1"), pgh.pins.head_register, pgh.head_locator)
    with pytest.raises(ProtectedRuntimeError):
        pgh.cas(rt, Floor(0, None, "v:1"), Floor(1, None, "v:1"))
    assert pgh.server.opened == opened


def test_install_is_one_time_and_must_match_the_pins(pgh: Harness) -> None:
    kwargs = dict(
        pins=pgh.pins, config_bytes=pgh.config_bytes, head_locator=pgh.head_locator, key_head_epoch=1,
        checkpoint_locator=pgh.checkpoint_locator, floor_epoch=0, floor_head_digest=None,
    )
    with pytest.raises(RuntimeUnavailableError, match="23505"):
        admin.install_installation(pgh.server.connect(), **kwargs)
    with pytest.raises(ProtectedRuntimeError, match="do not match the pins"):
        admin.install_installation(pgh.server.connect(), **{**kwargs, "config_bytes": b"{}"})


# -- publish / stale head (fake and, when opted in, real PostgreSQL) ----------------------------
def _publish(h: Harness, expected: dict, new: dict, epoch: int, checkpoint: dict) -> bool:
    conn = h.connect_admin()
    try:
        return admin.publish_key_state(
            conn, pins=h.pins, expected_head_locator=expected, new_head_locator=new,
            new_head_epoch=epoch, new_checkpoint_locator=checkpoint,
        )
    finally:
        conn.close()


def test_published_head_makes_the_old_head_stale_and_writes_nothing(pg_harness: Harness) -> None:
    h = pg_harness
    new_head, new_ckpt = make_locator(HEAD, b"head-epoch-2"), make_locator(CHECKPOINT, b"checkpoint-2")
    rt = h.runtime()
    assert _publish(h, h.head_locator, new_head, 2, new_ckpt) is True
    assert rt.read_head(h.pins.head_register) == new_head
    current = Floor(2, new_head["content_digest"], "v:2")
    assert h.floor() == current
    assert h.cas(rt, current, current, head=h.head_locator) is False  # correct floor, stale head
    assert h.floor() == current
    assert h.cas(rt, current, current, head=new_head) is True
    assert h.floor() == Floor(2, new_head["content_digest"], "v:3")


def test_publish_is_a_cas_and_never_regresses_or_forks(pg_harness: Harness) -> None:
    h = pg_harness
    head2, ckpt2 = make_locator(HEAD, b"head-epoch-2"), make_locator(CHECKPOINT, b"checkpoint-2")
    publish = lambda expected, new, epoch: _publish(h, expected, new, epoch, ckpt2)  # noqa: E731
    assert publish(head2, head2, 2) is False  # live head is still the epoch-1 head
    assert publish(h.head_locator, head2, 2) is True
    assert publish(h.head_locator, head2, 3) is False  # stale expectation
    with pytest.raises(ProtectedRuntimeError, match="rollback"):
        publish(head2, make_locator(HEAD, b"older"), 1)
    with pytest.raises(ProtectedRuntimeError, match="fork"):
        publish(head2, make_locator(HEAD, b"forked-head-2"), 2)
    assert h.floor() == Floor(2, head2["content_digest"], "v:2")
