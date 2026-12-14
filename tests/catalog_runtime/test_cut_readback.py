"""Unified read-only cut readback (`observe_cut`) and single-readback recovery invariants."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from smart_ads.contracts import ClosedValidationError
from tests.catalog_runtime._support import cut_kwargs, exec_raw
from tests.catalog_runtime.conftest import DurableEnv
from tests.catalog_runtime.test_publication_readback import _watch_writes
from tools.catalog_runtime.ledger import AmbiguousCutPending, CatalogLedger, LedgerError, LedgerTamperError, LedgerTx
from tools.catalog_runtime.service import CutRequest, CutResult
from tools.runtime_readback import ReadbackOutcome


def _request_digest(kwargs: dict[str, Any]) -> str:
    return CutRequest(**kwargs).validated().digest()


def _fail_once_on(point: str) -> Any:
    seen = {"done": False}

    def hook(reached: str) -> None:
        if reached == point and not seen["done"]:
            seen["done"] = True
            raise OSError("transient write fault")

    return hook


def test_observe_cut_classifies_not_applied_pending_applied_and_divergent_without_writes(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch,
) -> None:
    kwargs = cut_kwargs(env.genesis_args("obs-cut"))
    digest = _request_digest(kwargs)
    service = env.service()

    with _watch_writes(monkeypatch) as seen:
        missing = service.observe_cut(cut_id=kwargs["cut_id"], request_digest=digest)
    assert missing.outcome is ReadbackOutcome.NOT_APPLIED and missing.evidence is None
    assert seen["write_tx"] and not any(seen["write_tx"]) and seen["puts"] == []

    with pytest.raises(AmbiguousCutPending, match=r"is pending \(OSError\)"):
        env.service(hook=_fail_once_on("after_objects")).commit_partition_cut(**kwargs)

    with _watch_writes(monkeypatch) as seen:
        pending = service.observe_cut(cut_id=kwargs["cut_id"], request_digest=digest)
        other_digest = service.observe_cut(cut_id=kwargs["cut_id"], request_digest="sha256:" + "0" * 64)
        tampered_intent = replace(pending.evidence, generation_digest="sha256:" + "f" * 64)
        mismatched = service.observe_cut(
            cut_id=kwargs["cut_id"], request_digest=digest, expected_intent=tampered_intent,
        )
    assert pending.outcome is ReadbackOutcome.PENDING
    assert mismatched.outcome is ReadbackOutcome.DIVERGENT
    assert other_digest.outcome is ReadbackOutcome.DIVERGENT
    assert seen["write_tx"] and not any(seen["write_tx"]) and seen["puts"] == []

    committed: CutResult = env.service().commit_partition_cut(**kwargs)
    with _watch_writes(monkeypatch) as seen:
        applied = service.observe_cut(cut_id=kwargs["cut_id"], request_digest=digest)
    assert applied.outcome is ReadbackOutcome.APPLIED and applied.evidence == committed
    assert seen["write_tx"] and not any(seen["write_tx"]) and seen["puts"] == []


def test_observe_cut_marks_abandoned_divergent_and_propagates_tamper_and_invalid_inputs(env: DurableEnv) -> None:
    kwargs = cut_kwargs(env.genesis_args("obs-abandoned"))
    digest = _request_digest(kwargs)
    with pytest.raises(AmbiguousCutPending, match=r"is pending \(OSError\)"):
        env.service(hook=_fail_once_on("after_objects")).commit_partition_cut(**kwargs)
    env.service().abandon_open_intent(cut_id=kwargs["cut_id"], acknowledge_burn=True)
    assert env.service().observe_cut(cut_id=kwargs["cut_id"], request_digest=digest).outcome is ReadbackOutcome.DIVERGENT

    with pytest.raises(ClosedValidationError, match="cut_id: expected a non-empty string"):
        env.service().observe_cut(cut_id="", request_digest=digest)
    with pytest.raises(ClosedValidationError, match="request_digest: expected a non-empty string"):
        env.service().observe_cut(cut_id=kwargs["cut_id"], request_digest="")


def test_observe_cut_propagates_tamper_on_committed_cut(env: DurableEnv) -> None:
    kwargs2 = cut_kwargs(env.genesis_args("obs-tamper"))
    env.service().commit_partition_cut(**kwargs2)
    exec_raw(env.spec, "UPDATE catalog_cut SET receipt_digest = ? WHERE cut_id = ?", ("sha256:" + "e" * 64, kwargs2["cut_id"]))
    with pytest.raises(LedgerTamperError, match="breaks the hash chain"):
        env.service().observe_cut(cut_id=kwargs2["cut_id"], request_digest=_request_digest(kwargs2))


def test_tx1_lost_ack_with_unreadable_ledger_performs_single_readback_and_raises_ambiguous(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch,
) -> None:
    kwargs = cut_kwargs(env.genesis_args("tx1-dead"))
    service = env.service()
    read_calls: list[str] = []
    armed = {"fail_read": False}
    orig_insert = LedgerTx.insert_cut
    orig_read_cut = CatalogLedger.read_cut

    def drop_conn_on_tx1(*args: Any, **kwargs_inner: Any) -> bool:
        orig_insert(*args, **kwargs_inner)
        armed["fail_read"] = True
        raise OSError("connection dropped around tx1 commit")

    def maybe_fail_read_cut(ledger: CatalogLedger, cut_id: str) -> Any:
        if armed["fail_read"]:
            read_calls.append(cut_id)
            raise OSError("ledger unreachable on readback")
        return orig_read_cut(ledger, cut_id)

    with monkeypatch.context() as patch:
        patch.setattr(LedgerTx, "insert_cut", drop_conn_on_tx1)
        patch.setattr(CatalogLedger, "read_cut", maybe_fail_read_cut)
        with pytest.raises(AmbiguousCutPending, match="unreadable"):
            service.commit_partition_cut(**kwargs)
    assert read_calls == [kwargs["cut_id"]]
