"""NON-PRODUCTION. Ensaio integrado da Rodada 7: piso durável, sucessão, encerramento e reentrada recusada.

Parte do cenário da Rodada 6 (escritor morto após o efeito, origem retirada e restauração conjunta). Depois confere:

* o piso restaurado não recua em nenhuma troca de escritor, mesmo com uma admissão que declara um piso antigo;
* a decisão v3 e o pacote privado são recalculados no head restaurado, e observações de outro checkpoint não valem;
* um incidente encerrado sem conclusão recusa a reentrada, e a reabertura conclusiva permite somente releitura;
* nenhuma recusa ou retomada repete coleta, publicação, chamada ao provedor, marca ou objeto.

O pacote privado contém declarações sintéticas assinadas com chaves efêmeras. Um PASS mostra coerência do ensaio e
não mede custódia, recuperação, provedores ou proteção de branch. Nada aqui certifica ou autoriza execução.

Limites: o caso ``sqlite`` usa o ``FenceShim`` e não comprova gatilhos, bloqueios nem pg_dump/pg_restore. Isso cabe
ao caso ``postgresql``, com dois PostgreSQL 18 descartáveis. Uma cópia antiga não conhece amostras posteriores a ela.
"""
import json
import shutil
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_homologation import prepare_private
from tests.readiness_ops.test_incident_reentry import _request
from tests.readiness_ops.test_operational_executor import TIMES, _iso
from tests.readiness_ops.test_round6_integration import (  # noqa: F401 - fixtures
    _decide, _digests, _heads, _ledger_state, _no_external_effects, _objects, backend, restored, role_keys,
)
from tests.readiness_ops.test_time_floor import _at, _record, _replace_writer, _restarted, _stored
from tools.readiness_ops import diagnose, homologation, operational_executor as op, publication_closure
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.certification_runner import Publication
from tools.readiness_ops.postgres_fence import FenceLostError, FenceTimeFloorError

KILLED_AT, RESUMED_AT, BETWEEN = TIMES[-1], "04:18:10", "04:18:05"


def _expect(actual, expected):
    if type(actual) is not type(expected) or actual != expected:
        pytest.fail(f"expected {expected!r}, got {actual!r}")


def _marks(env):
    """Every start mark and effect of the ceremony, with the generation that wrote it."""
    conn = env.connect()
    try:
        cur = conn.cursor()
        cur.execute("SELECT effect_id, generation FROM ceremony_writer_effect ORDER BY effect_id")
        return [tuple(row) for row in cur.fetchall()]
    finally:
        conn.close()


def _durable(case):
    env = case.env
    return (env.effect(), _marks(env), _heads(env, "live_certification_head_history"), _ledger_state(case),
            _objects(env))


def _blocked(env, *, at=RESUMED_AT, command="resume", **changes):
    """A refusal leaves journal, objects, incident ledger and marks untouched. The floor may only be sampled."""
    def state():
        return _digests(env.contract.journal), _objects(env), _digests(env.closure_ledger), _marks(env)

    before = state()
    args = dict(clock=env.new_clock(at), admission=env.admission(action=command)) | changes
    _expect(env.executor(**args).execute(command), op.Outcome("blocked"))
    _expect(state(), before)


def _inherit_floor(env):
    """A successor of the quarantined writer keeps the floor the killed process never returned."""
    killed = env.lease
    _expect(_stored(env), (1, _at(KILLED_AT)))
    with pytest.raises(FenceLostError):
        _record(env, RESUMED_AT, lease=killed)
    _replace_writer(env)
    _expect(env.floor["instant_us"] < _at(KILLED_AT), True)  # The admitted floor below is stale on purpose.
    with pytest.raises(FenceTimeFloorError):
        _record(env, "04:17:49")
    with pytest.raises(ValueError, match="inconsistent evidence"):
        _restarted(env, "04:17:49")
    _expect(_stored(env), (1, _at(KILLED_AT)))
    _restarted(env, KILLED_AT)  # Control: the same path accepts a sample equal to the floor.
    _expect(_stored(env), (2, _at(KILLED_AT)))


def _private(directory, private_pin):
    inputs = (directory / name for name in ("pins.json", "independent.json", "head.json"))
    with patch("socket.socket") as sock:
        result = homologation.assess(directory, *inputs, diagnose._dependencies, private_pin)
        sock.assert_not_called()
    _expect((result["scope"], result["status"], result["operational"]), ("synthetic", "BLOCKED", "BLOCKED"))
    _expect((result["authorization"], result["dispatch_available"], result["effect_authorized"]),
            ("NOT_GRANTED", False, False))
    return result


def _private_package(case, enrolled):
    """Decision v3 over restored inputs, then a synthetic package that only fits the current checkpoint."""
    directory, stale = case.outside / "decision", case.outside / "stale-package"
    report = _decide(case.env, directory, case.env.head)
    _expect((report["engineering"], report["stage"]), ("PASS", "publication_in_doubt"))
    stale.mkdir(mode=0o700)
    shutil.copy(directory / "packet.json", stale / "packet.json")
    stale_pin = prepare_private(stale, report | {"checkpoint_digest": enrolled["checkpoint_digest"]})
    pin = prepare_private(directory, report)
    result = _private(directory, pin)
    _expect((result["rehearsal"], result["blockers"]), ("PASS", []))
    _expect(result["subject"]["checkpoint_digest"], report["checkpoint_digest"])
    shutil.copy(stale / "private.json", directory / "private.json")
    replayed = _private(directory, pin)["checks"]
    _expect([replayed[role] for role in homologation.ROLES], ["BLOCKED"] * len(homologation.ROLES))
    _expect(_private(directory, stale_pin)["checks"]["trust"], "BLOCKED")


def _incident(env, disposition, tip, *evidence):
    pins = dict(journal_snapshot=env.contract.checkpoint_digest, evidence=[_digest(doc) for doc in evidence], tip=tip)
    result = publication_closure.reconcile(env.contract.journal, env.contract.run_digest, env.closure_ledger,
                                           _request(disposition), list(evidence), pins)
    _expect((result["status"], result.get("disposition")), ("PASS", disposition))
    _expect((result["effect_authorized"], result["dispatch_available"]), (False, False))
    _expect((result["reentry"]["collect"], result["reentry"]["publish"]), ("never", "never"))
    return result


def _readback_evidence(env, head):
    record = json.loads(next(env.contract.journal.glob("*.publish.json")).read_text())["record"]
    return dict(schema="smart_ads/publication_evidence/v2", run=env.contract.run_digest.removeprefix("sha256:"),
                record=record, journal_snapshot=env.contract.checkpoint_digest, source="publication_store_readback",
                observer="principal:auditor", observed_at=_iso("04:18:01"), head=head, history_complete=False,
                writer_fenced=True)


def _closed_then_reopened(env):
    """Closed without conclusion refuses every re-entry. Only conclusive readback evidence reopens it."""
    opened = _incident(env, "insufficient", None)
    closed = _incident(env, "closed_inconclusive", opened["entry_digest"])
    _expect((closed["reentry"]["same_run"], closed["reentry"]["new_ceremony"]), ("closed", "forbidden"))
    with patch.object(Publication, "read_head") as read:
        for tip in (None, opened["entry_digest"], closed["entry_digest"]):
            _blocked(env, admission=env.admission(action="resume", closure_tip=tip))
        read.assert_not_called()
    published = _heads(env, "live_certification_head")[0].removeprefix("sha256:")
    confirmed = _incident(env, "confirmed", closed["entry_digest"], _readback_evidence(env, published))
    _expect(confirmed["reentry"]["same_run"], "readback_only")
    for tip in (None, closed["entry_digest"]):  # Approvals signed before the reopening do not carry over.
        _blocked(env, admission=env.admission(action="resume", closure_tip=tip))
    return confirmed


def _resume(env, confirmed):
    executor = env.executor(admission=env.admission(action="resume", closure_tip=confirmed["entry_digest"]),
                            clock=env.new_clock(RESUMED_AT))
    result = executor.execute("resume")
    _expect((result.status, result.head_digest, result.effect_authorized), ("complete", confirmed["head"], False))
    _expect(result.time_floor["instant_us"], _at(RESUMED_AT))
    return executor


def _readbacks_across_takeover(env, confirmed, stale_floor):
    tip, old_lease = confirmed["entry_digest"], env.lease
    executor = _resume(env, confirmed)
    _expect(executor.execute("resume"), op.Outcome("blocked"))  # The journal moved, the approval is spent.
    _expect(_stored(env), (3, _at(RESUMED_AT)))
    _expect(env.takeover(stale_floor), True)
    admitted = env.admission(action="resume", closure_tip=tip)
    # Above the head and the admitted floor, so only the durable floor can refuse this sample.
    _expect(env.head["checkpoint"]["instant_us"] < _at(BETWEEN) < _stored(env)[1], True)
    _blocked(env, at=BETWEEN, admission=admitted)
    _expect(_stored(env), (3, _at(RESUMED_AT)))
    _blocked(env, custody=op.Custody(env.connect, old_lease),
             admission=env.admission(action="resume", closure_tip=tip, writer_generation=old_lease.generation))
    _blocked(env, command="run", admission=env.admission(closure_tip=tip))
    _resume(env, confirmed)
    _expect(_stored(env), (4, _at(RESUMED_AT)))


def test_floor_closure_and_refused_reentry_after_restore(restored):  # noqa: F811
    env = restored.env
    enrolled, stale_floor = env.head, dict(env.floor)
    before = _durable(restored)
    with _no_external_effects():
        _blocked(env)  # Restored custody stays quarantined until the supervisor replaces the writer.
        _inherit_floor(env)
        _expect(env.takeover(stale_floor), True)
        _expect((env.lease.generation, _stored(env)), (3, (2, _at(KILLED_AT))))
        _private_package(restored, enrolled)
        confirmed = _closed_then_reopened(env)
        _readbacks_across_takeover(env, confirmed, stale_floor)
    _expect(len(restored.state.seen_requests), 1)
    _expect(_durable(restored), before)
