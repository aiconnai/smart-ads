"""Live certification head service + dual-backend CAS store tests over real-Ed25519 7B evidence (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
import re
import sqlite3
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops._signed_7b_world import (
    HEAD_ROLE,
    LINEAGE,
    TRANSITION_ROLE,
    build_signed_7b_world,
    drop_blob,
    lineage_locators,
    policy_for,
    put_as,
    side_documents,
    sign_as,
    signer_for,
)
from tests.unit._bundle_7b_builders import sha
from tools.readiness_ops.live_certification_db import (
    PG_SQL_PATH,
    PG_TRIGGERS,
    POSTGRESQL_HEAD_DIALECT,
    SQLITE_DDL,
    SQLITE_HEAD_DIALECT,
    SQLITE_PRAGMAS,
    SQLITE_TRIGGERS,
    HeadAdvance,
    LiveCertHeadConflictError,
    LiveCertHeadError,
    LiveCertHeadIdentity,
    LiveCertHeadNotInstalledError,
    LiveCertHeadRegressionError,
    LiveCertHeadStore,
    LiveCertHeadTamperError,
    split_sqlite_ddl,
)
from tools.readiness_ops.live_certification_service import (
    LiveCertificationHeadService,
    PublishedHead,
    load_7b_binding,
    verify_operational_renewal_binding,
)

FIN1, ISS1, PUB1 = "2026-11-11T04:20:00Z", "2026-11-11T04:21:00Z", "2026-11-11T04:22:00Z"
FIN2, ISS2, PUB2 = "2026-11-11T05:00:00Z", "2026-11-11T05:01:00Z", "2026-11-11T05:02:00Z"
UNTIL = "2026-11-12T04:20:00Z"
role_keys, signed_base = world.role_keys, world.signed_base
HEAD_TABLE, HIST_TABLE = "live_certification_head", "live_certification_head_history"


@dataclass
class Backend:
    kind: str
    connect: Callable[[], Any]
    dialect: Any


@dataclass
class World:
    """Signed 7B evidence plus the service and head store under test."""

    ev: SimpleNamespace
    service: LiveCertificationHeadService
    heads: LiveCertHeadStore

    @property
    def identity(self) -> LiveCertHeadIdentity:
        return load_7b_binding(self.ev.store, self.ev.verifier, self.ev.subject.record_locator).identity


def _sqlite_connect(path: Path) -> Callable[[], Any]:
    def connect() -> Any:
        cx = sqlite3.connect(str(path), timeout=30.0, isolation_level=None, check_same_thread=False)
        cx.execute("PRAGMA foreign_keys=ON")
        cx.execute("PRAGMA busy_timeout=30000")
        return cx

    first = connect()
    first.execute("PRAGMA journal_mode=WAL")
    first.close()
    return connect


@pytest.fixture(params=["sqlite", "postgresql"])
def backend(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Backend]:
    if request.param == "sqlite":
        yield Backend("sqlite", _sqlite_connect(tmp_path / "heads.sqlite3"), SQLITE_HEAD_DIALECT)
        return
    from tests.provider_runtime._support import _pg_connect, postgres_provider_schema

    with postgres_provider_schema(apply_migrations=False) as spec:
        yield Backend("postgresql", lambda: _pg_connect(spec), POSTGRESQL_HEAD_DIALECT)


@pytest.fixture
def sqlite_backend(tmp_path: Path) -> Backend:
    return Backend("sqlite", _sqlite_connect(tmp_path / "heads.sqlite3"), SQLITE_HEAD_DIALECT)


@pytest.fixture
def ev(signed_base: SimpleNamespace) -> SimpleNamespace:
    return build_signed_7b_world(signed_base)


def _service(ev: SimpleNamespace, heads: LiveCertHeadStore, **overrides: Any) -> LiveCertificationHeadService:
    kwargs: dict[str, Any] = dict(store=ev.store, signature_verifier=ev.verifier, transition_signer=signer_for(ev, TRANSITION_ROLE),
                                  head_signer=signer_for(ev, HEAD_ROLE), external_7b=policy_for(ev))
    return LiveCertificationHeadService(heads, **{**kwargs, **overrides})


def _make_world(backend: Backend, ev: SimpleNamespace) -> World:
    heads = LiveCertHeadStore(backend.connect, backend.dialect)
    service = _service(ev, heads)
    service.install_schema()
    return World(ev, service, heads)


def _transition(w: World, prev: ArtifactLocator | None, fin: str) -> ArtifactLocator:
    s = w.ev.subject
    return w.service.publish_transition(
        certification_7b_locator=s.record_locator, candidate_effect_proof_locator=s.candidate_effect_proof_locator,
        reference_effect_proof_locator=s.reference_effect_proof_locator, previous_head_locator=prev, finalized_at_utc=fin)


def _prepare(w: World, prev: ArtifactLocator | None, fin: str, issued: str) -> tuple[ArtifactLocator, ArtifactLocator]:
    trn = _transition(w, prev, fin)
    return trn, w.service.issue_certificate(transition_locator=trn, issued_at_utc=issued, valid_until_utc=UNTIL)


def _cas(w: World, prev: ArtifactLocator | None, trn: ArtifactLocator, cert: ArtifactLocator, published: str) -> PublishedHead:
    return w.service.compare_and_set_head(expected_previous_head_locator=prev, transition_locator=trn,
                                          certificate_locator=cert, published_at_utc=published)


def _two_epochs(w: World) -> tuple[PublishedHead, PublishedHead]:
    first = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1)
    second = _cas(w, first.row.head_locator, *_prepare(w, first.row.head_locator, FIN2, ISS2), PUB2)
    return first, second


def _raw(backend: Backend, sql: str, params: tuple[Any, ...] = (), *, enforce: bool = True) -> None:
    cx = backend.connect()
    try:
        cur = cx.cursor()
        if backend.kind == "sqlite" and not enforce:
            cur.execute("PRAGMA foreign_keys=OFF")
        cur.execute(backend.dialect.sql(sql), params) if params else cur.execute(sql)
    finally:
        cx.close()


def test_genesis_and_recertification_chain_publish_linearizable_heads(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    first, second = _two_epochs(w)
    assert (first.row.head_epoch, second.row.head_epoch) == (1, 2)
    assert first.effect_authorized is False and second.effect_authorized is False
    assert second.head_document["previous_head_locator"] == first.row.head_locator.to_dict()
    assert second.head_document["certified_fingerprint_digest"] == first.row.certified_fingerprint_digest
    current = w.service.read_current_head(w.identity)
    assert current == second.row
    history = w.service.list_history(w.identity)
    assert [h.head_epoch for h in history] == [1, 2]
    assert [h.head_digest for h in history] == [first.row.head_locator.content_digest, second.row.head_locator.content_digest]
    assert w.service.install_schema() is False
    w.heads.verify_schema()
    assert w.identity.driver_id == "pipeboard_hosted" and w.identity.tenant_ref.startswith("tenant:")


def test_stale_predecessor_and_forked_transition_lose_the_cas(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    first = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1)
    with pytest.raises(LiveCertHeadConflictError, match="previous_head_locator is not the current head"):
        _prepare(w, None, FIN2, ISS2)
    fork_a = _prepare(w, first.row.head_locator, FIN2, ISS2)
    fork_b = _prepare(w, first.row.head_locator, "2026-11-11T05:10:00Z", "2026-11-11T05:11:00Z")
    winner = _cas(w, first.row.head_locator, *fork_a, PUB2)
    with pytest.raises(LiveCertHeadConflictError, match="CAS lost"):
        _cas(w, first.row.head_locator, *fork_b, "2026-11-11T05:12:00Z")
    with pytest.raises(LiveCertHeadConflictError, match="not the expected predecessor"):
        _cas(w, winner.row.head_locator, *fork_b, "2026-11-11T05:12:00Z")
    assert w.service.read_current_head(w.identity) == winner.row
    assert len(w.service.list_history(w.identity)) == 2


def test_concurrent_genesis_cas_race_has_exactly_one_winner(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    prepared = [_prepare(w, None, FIN1, ISS1), _prepare(w, None, "2026-11-11T04:30:00Z", "2026-11-11T04:31:00Z")]
    barrier, outcomes = threading.Barrier(len(prepared)), []
    lock = threading.Lock()

    def run(trn: ArtifactLocator, cert: ArtifactLocator) -> None:
        barrier.wait()
        try:
            result: object = _cas(w, None, trn, cert, "2026-11-11T04:40:00Z")
        except LiveCertHeadConflictError as exc:
            result = exc
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=run, args=pair) for pair in prepared]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    wins = [o for o in outcomes if isinstance(o, PublishedHead)]
    assert len(outcomes) == 2 and len(wins) == 1
    assert w.service.read_current_head(w.identity) == wins[0].row
    assert [h.head_epoch for h in w.service.list_history(w.identity)] == [1]


def _row_values(w: World, epoch: int, digest: str) -> tuple[Any, ...]:
    other = LiveCertHeadIdentity("tenant:other", "binding:other", "scope:other", "pipeboard_hosted", sha("e"))
    loc = ArtifactLocator.from_digest("smart_ads/live_certification_head/v1", digest).to_dict()
    text = canonicalize_jcs(loc).decode("utf-8")
    return (other.digest(), "tenant:other", "binding:other", "scope:other", "pipeboard_hosted", sha("e"), epoch, text, digest,
            text, text, sha("f"), PUB1, sha("0"))


@pytest.mark.parametrize("statement, marker", [
    ("UPDATE live_certification_head SET head_epoch = 1", "live_cert_head_epoch_regression_or_fork"),
    ("UPDATE live_certification_head SET head_epoch = head_epoch + 2", "live_cert_head_epoch_(skip|regression_or_fork)"),
    ("UPDATE live_certification_head SET head_epoch = head_epoch + 1", "live_cert_head_epoch_regression_or_fork"),
    ("UPDATE live_certification_head SET tenant_ref = 'tenant:evil', head_epoch = head_epoch + 1, head_digest = 'sha256:" + "e" * 64 + "'",
     "live_cert_head_(identity_immutable|epoch_regression_or_fork)"),
    ("DELETE FROM live_certification_head", "live_cert_head_delete_forbidden"),
    ("UPDATE live_certification_head_history SET published_at_utc = '2030-01-01T00:00:00Z'", "live_cert_history_is_append_only"),
    ("DELETE FROM live_certification_head_history", "live_cert_history_is_append_only"),
])
def test_database_triggers_block_regression_fork_skip_and_rewrite(backend: Backend, ev: SimpleNamespace, statement: str, marker: str) -> None:
    w = _make_world(backend, ev)
    _, second = _two_epochs(w)
    with pytest.raises(Exception, match=marker):
        _raw(backend, statement)
    assert w.service.read_current_head(w.identity) == second.row


def test_triggers_block_non_genesis_insert_broken_history_and_truncate(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    _two_epochs(w)
    marks = ", ".join("?" * 14)
    with pytest.raises(Exception, match="live_cert_head_genesis_epoch_required"):
        _raw(backend, f"INSERT INTO {HEAD_TABLE} VALUES ({marks})", _row_values(w, 2, sha("d")))
    hist = (w.identity.digest(), 5, sha("c"), sha("f"), PUB2, sha("0"))
    with pytest.raises(Exception, match="live_cert_history_chain_broken"):
        _raw(backend, f"INSERT INTO {HIST_TABLE} VALUES (?, ?, ?, ?, ?, ?)", hist)
    if backend.kind == "postgresql":
        for table in (HEAD_TABLE, HIST_TABLE):
            with pytest.raises(Exception, match="live_cert_(head_delete_forbidden|history_is_append_only)"):
                _raw(backend, f"TRUNCATE {table} CASCADE")
    assert len(w.service.list_history(w.identity)) == 2


def _drop_guard(backend: Backend, trigger: str, table: str) -> None:
    if backend.kind == "sqlite":
        _raw(backend, f"DROP TRIGGER {trigger}")
    else:
        _raw(backend, f"ALTER TABLE {table} DISABLE TRIGGER {trigger}")


def test_readback_detects_tampered_row_history_and_disabled_triggers(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    _, second = _two_epochs(w)
    _drop_guard(backend, "live_cert_head_cas_guard", HEAD_TABLE)
    with pytest.raises(LiveCertHeadTamperError):
        w.heads.verify_schema()
    with pytest.raises(LiveCertHeadTamperError):
        w.service.install_schema()
    if backend.kind == "postgresql":
        _drop_guard(backend, "live_cert_head_history_match", HEAD_TABLE)
    _raw(backend, f"UPDATE {HEAD_TABLE} SET certified_fingerprint_digest = ?", (sha("f"),), enforce=False)
    with pytest.raises(LiveCertHeadTamperError, match="digest mismatch"):
        w.service.read_current_head(w.identity)
    with pytest.raises(LiveCertHeadTamperError, match="digest mismatch"):
        _prepare(w, second.row.head_locator, "2026-11-11T06:00:00Z", "2026-11-11T06:01:00Z")


def test_history_tail_divergence_is_tamper(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    _two_epochs(w)
    _raw(sqlite_backend, "DROP TRIGGER live_cert_history_no_update")
    _raw(sqlite_backend, f"UPDATE {HIST_TABLE} SET row_digest = ? WHERE head_epoch = 2", (sha("9"),), enforce=False)
    with pytest.raises(LiveCertHeadTamperError, match="history tail"):
        w.heads.read_head(w.identity)


def test_publication_refuses_inconsistent_bindings_and_times(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    s = ev.subject
    with pytest.raises(LiveCertHeadError, match="effect proofs differ"):
        w.service.publish_transition(
            certification_7b_locator=s.record_locator, candidate_effect_proof_locator=s.reference_effect_proof_locator,
            reference_effect_proof_locator=s.candidate_effect_proof_locator, previous_head_locator=None, finalized_at_utc=FIN1)
    with pytest.raises(LiveCertHeadError, match="precedes 7B retrieval"):
        _prepare(w, None, "2026-11-11T04:16:00Z", ISS1)
    trn = _prepare(w, None, FIN1, ISS1)[0]
    with pytest.raises(LiveCertHeadError, match="finalized <= issued < valid_until"):
        w.service.issue_certificate(transition_locator=trn, issued_at_utc="2026-11-11T04:19:00Z", valid_until_utc=UNTIL)
    other_trn, other_cert = _prepare(w, None, "2026-11-11T04:25:00Z", "2026-11-11T04:26:00Z")
    with pytest.raises(LiveCertHeadError, match="does not name the transition"):
        _cas(w, None, trn, other_cert, PUB1)
    with pytest.raises(ClosedValidationError, match="published < certificate.valid_until"):
        _cas(w, None, other_trn, other_cert, "2026-11-13T00:00:00Z")
    with pytest.raises(ClosedValidationError, match="finalized <= issued <= published"):
        _cas(w, None, other_trn, other_cert, "2026-11-11T04:25:30Z")
    assert w.heads.read_head(w.identity) is None and w.heads.list_history(w.identity) == ()


def test_signers_are_ports_and_signed_inputs_are_required(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    for bad in (b"seed", "/keys/head.pem", None):
        with pytest.raises(LiveCertHeadError, match="never key material"):
            _service(ev, w.heads, transition_signer=bad, head_signer=bad)
    with pytest.raises(LiveCertHeadError, match="signature_verifier"):
        _service(ev, w.heads, signature_verifier=None)
    with pytest.raises(LiveCertHeadError, match="expected External7BPolicy"):
        _service(ev, w.heads, external_7b=None)
    w.service = _service(ev, w.heads, transition_signer=lambda env: sign_as(ev, {**env, "finalized_at_utc": "2026-11-11T06:00:00Z"}, TRANSITION_ROLE))
    with pytest.raises(LiveCertHeadError, match="altered the envelope body"):
        _transition(w, None, FIN1)
    unsigned = {k: v for k, v in ev.record.items() if k != "integrity"}
    with pytest.raises(ClosedValidationError):
        load_7b_binding(ev.store, ev.verifier, ev.store.put_json_artifact(unsigned["$schema"], unsigned))


def _renewal(ev: SimpleNamespace, **overrides: Any) -> ArtifactLocator:
    cert_loc = ev.subject.gate3_selection_locator
    body = {**ev.store.get_json_artifact(cert_loc), "selection_role": "operational_renewal", "certification_selection_locator": cert_loc.to_dict(),
            "revalidated_at_utc": "2026-11-11T05:00:00Z", "valid_until_utc": "2026-11-11T05:15:00Z"}
    return put_as(ev, {**body, **overrides}, "gate3_selector")


def test_operational_renewal_binding_requires_byte_equal_fingerprint(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    head = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1).row
    cert_loc = ev.subject.gate3_selection_locator

    def verify(loc: ArtifactLocator, row: Any = head) -> Any:
        return verify_operational_renewal_binding(store=ev.store, signature_verifier=ev.verifier, renewal_selection_locator=loc, head=row)

    good = _renewal(ev)
    verdict = verify(good)
    assert verdict.certification_selection_locator == cert_loc and verdict.effect_authorized is False
    assert verdict.certified_fingerprint_digest == head.certified_fingerprint_digest
    with pytest.raises(LiveCertHeadError, match=r"certification_fingerprint\.parser_code_digest"):
        verify(_renewal(ev, certification_fingerprint={**ev.fingerprint, "parser_code_digest": sha("8")}))
    other_cert = put_as(ev, {**ev.store.get_json_artifact(cert_loc), "supported_versions_observed_digest": sha("6")}, "gate3_selector")
    with pytest.raises(LiveCertHeadError, match="not the head's certification selection"):
        verify(_renewal(ev, certification_selection_locator=other_cert.to_dict()))
    with pytest.raises(LiveCertHeadError, match="expected 'operational_renewal'"):
        verify(cert_loc)
    with pytest.raises(LiveCertHeadError, match="LiveCertHeadRow"):
        verify(good, object())


def test_operational_renewal_must_be_strictly_later_than_the_certification(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    """M10: an earlier or same-instant renewal is refused; one second later is accepted."""
    w = _make_world(sqlite_backend, ev)
    head = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1).row
    certified_at = ev.store.get_json_artifact(ev.subject.gate3_selection_locator)["revalidated_at_utc"]
    assert certified_at == "2026-11-11T04:05:00Z"
    cases = (("2026-11-11T04:00:00Z", "2026-11-11T04:15:00Z", False), (certified_at, "2026-11-11T04:20:00Z", False),
             ("2026-11-11T04:05:01Z", "2026-11-11T04:20:01Z", True))
    for revalidated, until, accepted in cases:
        loc = _renewal(ev, revalidated_at_utc=revalidated, valid_until_utc=until)
        args = dict(store=ev.store, signature_verifier=ev.verifier, renewal_selection_locator=loc, head=head)
        if accepted:
            assert verify_operational_renewal_binding(**args).renewal_selection_locator == loc
            continue
        with pytest.raises(LiveCertHeadError, match="must be later than the certification selection"):
            verify_operational_renewal_binding(**args)


# --- H5: full external 7B verification gates every publication step ---------------------------------------------------


@pytest.mark.parametrize("side", ["candidate", "reference"])
@pytest.mark.parametrize("document", ["effect_proof", "authorization", "reservation", "execution", "consumption", "collection_result"])
def test_unresolved_evidence_blocks_transition_certificate_and_head(sqlite_backend: Backend, ev: SimpleNamespace, side: str, document: str) -> None:
    w = _make_world(sqlite_backend, ev)
    trn, cert = _prepare(w, None, FIN1, ISS1)
    before = set(ev.store._blobs)
    drop_blob(ev, side_documents(ev, side)[document])
    steps = (lambda: _transition(w, None, "2026-11-11T04:20:30Z"),
             lambda: w.service.issue_certificate(transition_locator=trn, issued_at_utc="2026-11-11T04:21:30Z", valid_until_utc=UNTIL),
             lambda: _cas(w, None, trn, cert, PUB1))
    for step in steps:
        with pytest.raises(LiveCertHeadError, match="full external verification failed"):
            step()
    assert set(ev.store._blobs) < before, "a refused step must not store a signed document"
    assert w.heads.read_head(w.identity) is None and w.heads.list_history(w.identity) == ()


@pytest.mark.parametrize("name", LINEAGE)
def test_unresolved_run_context_or_gate2_evidence_blocks_publication(sqlite_backend: Backend, ev: SimpleNamespace, name: str) -> None:
    w = _make_world(sqlite_backend, ev)
    drop_blob(ev, lineage_locators(ev)[name])
    before = set(ev.store._blobs)
    with pytest.raises(LiveCertHeadError, match=r"cert7b_external\[migration_run_context\]: object_store: get_json_artifact failed"):
        _transition(w, None, FIN1)
    assert set(ev.store._blobs) == before and w.heads.read_head(w.identity) is None


def test_record_naming_proofs_that_never_existed_is_refused(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    """The reviewed defect: a validly signed record whose proof locators resolve to nothing reached the live head."""
    w = _make_world(sqlite_backend, ev)
    ghosts = {side: ArtifactLocator.from_digest("smart_ads/effect_proof/v1", sha(d)) for side, d in (("candidate", "7"), ("reference", "8"))}
    body = {**ev.record, **{f"{s}_execution": {**ev.record[f"{s}_execution"], "effect_proof_locator": g.to_dict()} for s, g in ghosts.items()}}
    with pytest.raises(LiveCertHeadError, match="full external verification failed"):
        w.service.publish_transition(
            certification_7b_locator=put_as(ev, body, "certification_7b_record"), candidate_effect_proof_locator=ghosts["candidate"],
            reference_effect_proof_locator=ghosts["reference"], previous_head_locator=None, finalized_at_utc=FIN1)


def test_untrusted_policy_inputs_and_ungranted_signers_block_publication(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    trusted = w.service
    drifted = Gate3CertificationFingerprintContract.from_dict({**ev.fingerprint, "adapter_code_digest": sha("f")})

    def bad_anchor(_registry: Any) -> None:
        raise ClosedValidationError("anchor file /etc/anchor.pem missing")

    for overrides, match in ((dict(expected_fingerprint=drifted), "gate3_certification_fingerprint: expected"),
                             (dict(expected_reference_digests=replace(ev.digests, wheel_digest=sha("f"))), "wheel_digest"),
                             (dict(registry_anchor_check=bad_anchor), "trust anchor check failed")):
        w.service = _service(ev, w.heads, external_7b=policy_for(ev, **overrides))
        with pytest.raises(LiveCertHeadError, match=match) as err:
            _transition(w, None, FIN1)
        assert "/etc/" not in str(err.value)
    for bad in (dict(anchors=object()), dict(expected_fingerprint=ev.fingerprint), dict(registry_anchor_check=None)):
        with pytest.raises(LiveCertHeadError, match="external_7b_policy"):
            policy_for(ev, **bad)
    # Valid signatures by active keys of the trusted registry that hold another role.
    w.service = _service(ev, w.heads, transition_signer=signer_for(ev, HEAD_ROLE))
    with pytest.raises(LiveCertHeadError, match="registry_grants.*live_certification_transition"):
        _transition(w, None, FIN1)
    w.service = trusted
    trn, cert = _prepare(w, None, FIN1, ISS1)
    w.service = _service(ev, w.heads, head_signer=signer_for(ev, TRANSITION_ROLE))
    with pytest.raises(LiveCertHeadError, match="registry_grants.*live_certification_head"):
        _cas(w, None, trn, cert, PUB1)
    foreign = put_as(ev, ev.store.get_json_artifact(trn), HEAD_ROLE)
    w.service = trusted
    with pytest.raises(LiveCertHeadError, match="registry_grants.*live_certification_transition"):
        w.service.issue_certificate(transition_locator=foreign, issued_at_utc=ISS1, valid_until_utc=UNTIL)
    assert w.heads.read_head(w.identity) is None


# --- H6 / H7: the head row and its history entry are one atomic fact --------------------------------------------------


def _advance_sql(w: World, row_digest: str = sha("a")) -> tuple[str, tuple[Any, ...]]:
    head = ArtifactLocator.from_digest("smart_ads/live_certification_head/v1", sha("b"))
    return (f"UPDATE {HEAD_TABLE} SET head_epoch = head_epoch + 1, head_digest = ?, head_locator_json = ?, row_digest = ? WHERE head_identity_digest = ?",
            (head.content_digest, canonicalize_jcs(head.to_dict()).decode("utf-8"), row_digest, w.identity.digest()))


_COMMIT_REFUSED = "live_cert_head_history_mismatch|FOREIGN KEY constraint failed"


def test_head_write_without_its_history_entry_fails_at_commit(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    first = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1).row
    marks = ", ".join("?" * 14)
    statements = (_advance_sql(w), (f"INSERT INTO {HEAD_TABLE} VALUES ({marks})", _row_values(w, 1, sha("d"))))
    for sql, params in statements:
        cx = backend.connect()
        try:
            cur = cx.cursor()
            cur.execute("BEGIN")
            cur.execute(backend.dialect.sql(sql), params)  # accepted: the check is deferred to COMMIT
            with pytest.raises(Exception, match=_COMMIT_REFUSED):
                cur.execute("COMMIT")
        finally:
            cx.close()
    assert w.service.read_current_head(w.identity) == first
    assert [h.head_epoch for h in w.service.list_history(w.identity)] == [1]


@pytest.mark.parametrize("column", ["head_digest", "certified_fingerprint_digest", "published_at_utc", "row_digest"])
def test_history_entry_must_equal_the_head_row_in_every_member(backend: Backend, ev: SimpleNamespace, column: str) -> None:
    w = _make_world(backend, ev)
    first = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1).row
    sql, params = _advance_sql(w)
    entry = {"head_digest": sha("b"), "certified_fingerprint_digest": first.certified_fingerprint_digest, "published_at_utc": PUB1, "row_digest": sha("a")}
    entry[column] = PUB2 if column == "published_at_utc" else sha("e")
    cx = backend.connect()
    try:
        cur = cx.cursor()
        cur.execute("BEGIN")
        cur.execute(backend.dialect.sql(sql), params)
        with pytest.raises(Exception, match="live_cert_history_chain_broken"):
            cur.execute(backend.dialect.sql(f"INSERT INTO {HIST_TABLE} VALUES (?, ?, ?, ?, ?, ?)"), (w.identity.digest(), 2, *entry.values()))
        cur.execute("ROLLBACK")
    finally:
        cx.close()
    assert w.service.read_current_head(w.identity) == first


class _Proxy:
    """Connection / cursor proxy that lets a test drop statements or fake a result."""

    def __init__(self, inner: Any, skip: str) -> None:
        self._inner, self._skip = inner, skip

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def cursor(self) -> Any:
        return _Proxy(self._inner.cursor(), self._skip)

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        if sql.startswith(self._skip):
            return None
        return self._inner.execute(sql, params) if params else self._inner.execute(sql)


def test_store_that_loses_the_history_insert_publishes_nothing(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    trn, cert = _prepare(w, None, FIN1, ISS1)
    lossy = LiveCertHeadStore(lambda: _Proxy(backend.connect(), f"INSERT INTO {HIST_TABLE}"), backend.dialect)
    good, w.service = w.service, _service(ev, lossy)
    with pytest.raises(LiveCertHeadTamperError, match="current head without history"):  # the readback precedes COMMIT
        _cas(w, None, trn, cert, PUB1)
    assert w.heads.read_head(w.identity) is None
    w.service = good
    assert _cas(w, None, trn, cert, PUB1).row.head_epoch == 1


_LOC = ArtifactLocator.from_digest
_BAD_ADVANCES: dict[str, dict[str, Any]] = {
    "head_schema": dict(head_locator=_LOC("smart_ads/live_certification_transition/v1", sha("b"))),
    "head_type": dict(head_locator=None),
    "transition_schema": dict(transition_locator=_LOC("smart_ads/live_certification_head/v1", sha("c"))),
    "certificate_schema": dict(certificate_locator=_LOC("smart_ads/live_certification_transition/v1", sha("d"))),
    "fingerprint": dict(certified_fingerprint_digest="sha256:NOTHEX"),
    "timestamp_shape": dict(published_at_utc="2026-11-11 04:22:00"),
    "timestamp_value": dict(published_at_utc="2026-02-30T00:00:00Z"),
}
_IDENT = LiveCertHeadIdentity("tenant:a", "binding:b", "scope:c", "pipeboard_hosted", sha("1"))


def _advance(tag: str = "b", **overrides: Any) -> HeadAdvance:
    kwargs = dict(head_locator=_LOC("smart_ads/live_certification_head/v1", sha(tag)), transition_locator=_LOC("smart_ads/live_certification_transition/v1", sha("c")),
                  certificate_locator=_LOC("smart_ads/live_certification_certificate/v1", sha("d")), certified_fingerprint_digest=sha("f"), published_at_utc=PUB1)
    return HeadAdvance(**{**kwargs, **overrides})


class _Rewriting(_Proxy):
    """Cursor proxy recording every statement and optionally rewriting the parameters of one of them."""

    def __init__(self, inner: Any, log: list[str], rewrite: tuple[str, Callable[[tuple[Any, ...]], tuple[Any, ...]]] | None = None) -> None:
        super().__init__(inner, "\0")
        self._log, self._rewrite = log, rewrite

    def cursor(self) -> Any:
        return _Rewriting(self._inner.cursor(), self._log, self._rewrite)

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        self._log.append(sql)
        if self._rewrite is not None and sql.startswith(self._rewrite[0]):
            params = self._rewrite[1](params)
        return super().execute(sql, params)


@pytest.mark.parametrize("case", sorted(_BAD_ADVANCES))
def test_unreadable_head_advance_is_refused_before_any_write(backend: Backend, case: str) -> None:
    """The reviewed defect: a wrong schema or timestamp was committed and every later read and CAS rejected it."""
    log: list[str] = []
    store = LiveCertHeadStore(lambda: _Rewriting(backend.connect(), log), backend.dialect)
    store.install_schema()
    for expected, build in ((None, _advance(**_BAD_ADVANCES[case])), (_advance().head_locator, _advance("e", **_BAD_ADVANCES[case]))):
        if expected is not None:
            store.compare_and_set(_IDENT, expected_previous=None, build=lambda *_a: _advance())
        before = store.read_head(_IDENT)
        log.clear()
        with pytest.raises(ClosedValidationError, match="head_advance"):
            store.compare_and_set(_IDENT, expected_previous=expected, build=lambda *_a, adv=build: adv)
        assert not [sql for sql in log if sql.startswith(("INSERT", "UPDATE", "COMMIT"))]
        assert store.read_head(_IDENT) == before
    good = store.compare_and_set(_IDENT, expected_previous=_advance().head_locator, build=lambda *_a: _advance("e"))
    assert good.head_epoch == 2 and store.read_head(_IDENT) == good and len(store.list_history(_IDENT)) == 2


def test_row_that_reads_back_differently_is_rolled_back(backend: Backend) -> None:
    """Whatever alters the row between the statement and the table, COMMIT is never reached."""
    LiveCertHeadStore(backend.connect, backend.dialect).install_schema()
    other = canonicalize_jcs(_LOC("smart_ads/live_certification_certificate/v1", sha("9")).to_dict()).decode("utf-8")
    log: list[str] = []
    rewrite = (f"INSERT INTO {HEAD_TABLE} (", lambda values: (*values[:10], other, *values[11:]))
    store = LiveCertHeadStore(lambda: _Rewriting(backend.connect(), log, rewrite), backend.dialect)
    with pytest.raises(LiveCertHeadTamperError, match="digest mismatch on head readback"):
        store.compare_and_set(_IDENT, expected_previous=None, build=lambda *_a: _advance())
    assert "COMMIT" not in log and "ROLLBACK" in log
    clean = LiveCertHeadStore(backend.connect, backend.dialect)
    assert clean.read_head(_IDENT) is None and clean.list_history(_IDENT) == ()


def test_self_consistent_row_that_is_not_the_published_one_is_rolled_back(sqlite_backend: Backend, monkeypatch: pytest.MonkeyPatch) -> None:
    store = LiveCertHeadStore(sqlite_backend.connect, sqlite_backend.dialect)
    store.install_schema()
    real = LiveCertHeadStore._read_verified

    def other_row(self: Any, cur: Any, identity: Any, *, for_update: bool = False) -> Any:
        head, history = real(self, cur, identity, for_update=for_update)
        return (None if head is None else replace(head, published_at_utc=PUB2)), history

    monkeypatch.setattr(LiveCertHeadStore, "_read_verified", other_row)
    with pytest.raises(LiveCertHeadTamperError, match="persisted row differs"):
        store.compare_and_set(_IDENT, expected_previous=None, build=lambda *_a: _advance())
    monkeypatch.undo()
    assert store.read_head(_IDENT) is None


def test_sqlite_cas_guard_refuses_to_advance_a_head_without_history(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    """H6: a raw writer with foreign keys off can orphan one head, but no further epoch can be built on it."""
    w = _make_world(sqlite_backend, ev)
    _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1)
    sql, params = _advance_sql(w)
    _raw(sqlite_backend, sql, params, enforce=False)
    with pytest.raises(LiveCertHeadTamperError):
        w.heads.read_head(w.identity)
    again = (sha("7"), *params[1:])
    for enforce in (False, True):
        with pytest.raises(sqlite3.IntegrityError, match="live_cert_head_epoch_regression_or_fork"):
            _raw(sqlite_backend, sql, again, enforce=enforce)


@pytest.mark.parametrize("pragmas", ["ON", "OFF"])
def test_sqlite_replace_never_overwrites_a_head_or_history_row(sqlite_backend: Backend, ev: SimpleNamespace, pragmas: str) -> None:
    """``INSERT OR REPLACE`` deletes silently unless recursive_triggers is on; the insert guard must not depend on it."""
    w = _make_world(sqlite_backend, ev)
    second = _two_epochs(w)[1].row
    cx = sqlite_backend.connect()
    try:
        for pragma in SQLITE_PRAGMAS:
            cx.execute(f"PRAGMA {pragma}={pragmas}")
        row = cx.execute(f"SELECT * FROM {HEAD_TABLE}").fetchone()
        genesis, marks = (*row[:6], 1, *row[7:]), ", ".join("?" * 14)
        for verb in ("INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE", "INSERT"):
            with pytest.raises(sqlite3.IntegrityError, match="live_cert_head_replace_forbidden"):
                cx.execute(f"{verb} INTO {HEAD_TABLE} VALUES ({marks})", genesis)
            with pytest.raises(sqlite3.IntegrityError, match="live_cert_head_genesis_epoch_required"):
                cx.execute(f"{verb} INTO {HEAD_TABLE} VALUES ({marks})", row)
        for hist in cx.execute(f"SELECT * FROM {HIST_TABLE}").fetchall():
            with pytest.raises(sqlite3.IntegrityError, match="live_cert_history_chain_broken"):
                cx.execute(f"INSERT OR REPLACE INTO {HIST_TABLE} VALUES (?, ?, ?, ?, ?, ?)", hist)
    finally:
        cx.close()
    assert w.service.read_current_head(w.identity) == second and len(w.service.list_history(w.identity)) == 2


def test_sqlite_insert_guard_also_covers_a_head_row_removed_behind_the_triggers(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    _two_epochs(w)
    _raw(sqlite_backend, "DROP TRIGGER live_cert_head_no_delete")
    _raw(sqlite_backend, f"DELETE FROM {HEAD_TABLE}", enforce=False)
    values = (w.identity.digest(), *_row_values(w, 1, sha("d"))[1:])
    with pytest.raises(sqlite3.IntegrityError, match="live_cert_head_replace_forbidden"):
        _raw(sqlite_backend, f"INSERT INTO {HEAD_TABLE} VALUES ({', '.join('?' * 14)})", values, enforce=False)
    with pytest.raises(LiveCertHeadTamperError, match="history without current head"):
        w.heads.read_head(w.identity)


@pytest.mark.parametrize("backend", ["postgresql"], indirect=True)
def test_postgresql_upsert_cannot_replace_a_head_row(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    second = _two_epochs(w)[1].row
    values = (w.identity.digest(), *_row_values(w, 1, sha("d"))[1:])
    with pytest.raises(Exception, match="live_cert_head_(epoch_regression_or_fork|identity_immutable|epoch_skip)"):
        _raw(backend, f"INSERT INTO {HEAD_TABLE} VALUES ({', '.join('?' * 14)}) ON CONFLICT (head_identity_digest) "
                      "DO UPDATE SET head_epoch = EXCLUDED.head_epoch, head_digest = EXCLUDED.head_digest", values)
    assert w.service.read_current_head(w.identity) == second


def test_readback_refuses_a_head_whose_history_is_missing(backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(backend, ev)
    head = _cas(w, None, *_prepare(w, None, FIN1, ISS1), PUB1).row
    _drop_guard(backend, "live_cert_history_no_delete", HIST_TABLE)
    _raw(backend, f"DELETE FROM {HIST_TABLE}", enforce=False)
    for read in (w.heads.read_head, w.heads.list_history, w.service.read_current_head):
        with pytest.raises(LiveCertHeadTamperError, match="current head without history"):
            read(w.identity)
    with pytest.raises(LiveCertHeadTamperError, match="current head without history"):
        w.heads.compare_and_set(w.identity, expected_previous=head.head_locator, build=lambda *_a: pytest.fail("must not build"))


def test_sqlite_store_enforces_pragmas_on_every_connection(tmp_path: Path) -> None:
    seen: list[dict[str, int]] = []

    class _Recording(_Proxy):
        def close(self) -> None:
            seen.append({p: self._inner.execute(f"PRAGMA {p}").fetchone()[0] for p in SQLITE_PRAGMAS})
            self._inner.close()

    def plain() -> Any:
        return sqlite3.connect(str(tmp_path / "plain.sqlite3"), isolation_level=None)

    store = LiveCertHeadStore(lambda: _Recording(plain(), "\0"), SQLITE_HEAD_DIALECT)
    ident = LiveCertHeadIdentity("tenant:a", "binding:b", "scope:c", "pipeboard_hosted", sha("1"))
    store.install_schema()
    assert store.read_head(ident) is None and store.list_history(ident) == ()
    assert SQLITE_PRAGMAS == ("foreign_keys", "recursive_triggers")
    assert seen == [{"foreign_keys": 1, "recursive_triggers": 1}] * 3
    for pragma in SQLITE_PRAGMAS:
        broken = LiveCertHeadStore(lambda p=pragma: _Proxy(plain(), f"PRAGMA {p} = ON"), SQLITE_HEAD_DIALECT)
        with pytest.raises(LiveCertHeadError, match=f"cannot enforce {pragma}"):
            broken.read_head(ident)


def test_sqlite_schema_verification_compares_trigger_bodies(sqlite_backend: Backend, ev: SimpleNamespace) -> None:
    w = _make_world(sqlite_backend, ev)
    _raw(sqlite_backend, "DROP TRIGGER live_cert_head_insert_guard")
    _raw(sqlite_backend, f"CREATE TRIGGER live_cert_head_insert_guard BEFORE INSERT ON {HEAD_TABLE} BEGIN SELECT 1; END")
    with pytest.raises(LiveCertHeadTamperError, match="tampered sqlite schema"):
        w.heads.verify_schema()


# --- M11: injected callbacks cannot leak through any exception type ---------------------------------------------------


@pytest.mark.parametrize("exc_type", [RuntimeError, ClosedValidationError, LiveCertHeadError, OSError])
def test_callback_exceptions_are_redacted_whatever_their_type(sqlite_backend: Backend, ev: SimpleNamespace, exc_type: type[Exception]) -> None:
    w = _make_world(sqlite_backend, ev)
    secret = "hsm://slot/7 pin=1234"

    def leak(*_a: Any, **_k: Any) -> Any:
        raise exc_type(secret)

    class _LeakyVerifier:
        verify_p1_envelope_signature = staticmethod(leak)

    class _LeakyStore(InMemoryCellObjectStore):
        get_json_artifact = get_bytes = staticmethod(leak)

    for overrides, static in ((dict(transition_signer=leak), "signer failed"), (dict(signature_verifier=_LeakyVerifier()), "signature verification failed"),
                              (dict(store=_LeakyStore()), "object_store"),
                              (dict(external_7b=policy_for(ev, registry_anchor_check=leak)), "trust anchor check failed")):
        w.service = _service(ev, w.heads, **overrides)
        with pytest.raises(ClosedValidationError, match=static) as err:
            _transition(w, None, FIN1)
        seen: BaseException | None = err.value
        while seen is not None:
            assert secret not in str(seen)
            seen = seen.__cause__ or (None if seen.__suppress_context__ else seen.__context__)
    w.service = _service(ev, w.heads)
    trn, cert = _prepare(w, None, FIN1, ISS1)
    w.service = _service(ev, w.heads, head_signer=leak)
    with pytest.raises(LiveCertHeadError) as head_err:
        _cas(w, None, trn, cert, PUB1)
    assert str(head_err.value) == "live_certification_head: signer failed"


def test_store_errors_are_redacted_and_schema_is_required(tmp_path: Path) -> None:
    def leaky() -> Any:
        raise RuntimeError("postgresql://admin:hunter2@db.internal/certs")

    with pytest.raises(LiveCertHeadError, match=r"connection failed \(RuntimeError\)") as exc:
        LiveCertHeadStore(leaky, POSTGRESQL_HEAD_DIALECT).install_schema()
    assert "hunter2" not in str(exc.value)
    store = LiveCertHeadStore(_sqlite_connect(tmp_path / "empty.sqlite3"), SQLITE_HEAD_DIALECT)
    ident = LiveCertHeadIdentity("tenant:a", "binding:b", "scope:c", "pipeboard_hosted", sha("1"))
    with pytest.raises(LiveCertHeadNotInstalledError):
        store.read_head(ident)
    for raw, cls in (("trigger live_cert_head_epoch_skip fired", LiveCertHeadRegressionError),
                     ("UNIQUE constraint failed: x", LiveCertHeadConflictError), ("secret=abc boom", LiveCertHeadError)):
        with pytest.raises(cls) as caught:
            store._raise_redacted(RuntimeError(raw))
        assert raw not in str(caught.value)
    with pytest.raises(LiveCertHeadError):
        LiveCertHeadStore(_sqlite_connect(tmp_path / "x.sqlite3"), object())  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError):
        LiveCertHeadIdentity("tenant:a", "binding:b", "scope:c", "Bad Driver", sha("1"))
    with pytest.raises(ClosedValidationError):
        LiveCertHeadIdentity("account:a", "binding:b", "scope:c", "pipeboard_hosted", sha("1"))


def test_pg_and_sqlite_ddl_declare_every_guard() -> None:
    sql = PG_SQL_PATH.read_text(encoding="utf-8")
    for trigger in PG_TRIGGERS:
        assert f"ENABLE ALWAYS TRIGGER {trigger};" in sql
    assert sql.count("SET search_path = pg_catalog, pg_temp") == 6 and "SECURITY DEFINER" not in sql
    statements = split_sqlite_ddl(SQLITE_DDL)
    created = {m.group(1) for s in statements for m in [re.match(r"\s*CREATE TRIGGER (\w+)", s)] if m}
    assert created == SQLITE_TRIGGERS and len(statements) == 2 + len(SQLITE_TRIGGERS)
    assert SQLITE_TRIGGERS < PG_TRIGGERS and "live_cert_head_history_match" in PG_TRIGGERS - SQLITE_TRIGGERS
    assert "DEFERRABLE INITIALLY DEFERRED" in sql and SQLITE_DDL.count("DEFERRABLE INITIALLY DEFERRED") == 1
