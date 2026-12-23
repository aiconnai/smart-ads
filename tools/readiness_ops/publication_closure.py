"""NON-PRODUCTION. Administrative reconciliation of uncertain publication and collection. Never collects or publishes.

The append-only ledger lives outside the executor journal, which is only read. No callback,
credential, store client or head writer is accepted here.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from tools.governance.decomposition_fs import atomic_write_b2_json_out, validate_dir_nofollow
from tools.governance.journal_fs import _exclusive, _snapshot, durable_ledger
from tools.readiness_ops import ceremony
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.cert7b_cli import _read_regular_json_object
from tools.readiness_ops.certification_runner import CertificationRunner

_SCHEMA = "smart_ads/publication_closure/v2"
_COLLECTION = "smart_ads/collection_closure/v1"
_COLLECTION_FIELDS = frozenset({"schema", "run", "journal_snapshot", "side", "observer", "observed_at",
                                "history_complete", "writer_fenced", "dispatch_observed"})
_EVIDENCE = "smart_ads/publication_evidence/v2"
_SOURCES = ("publication_store_readback", "publication_store_audit")
_FIELDS = frozenset({"schema", "run", "record", "journal_snapshot", "source", "observer", "observed_at", "head",
                     "history_complete", "writer_fenced"})
_NEXT = {
    None: ("confirmed", "proven_absent", "insufficient"),
    "insufficient": ("confirmed", "proven_absent", "insufficient", "closed_inconclusive"),
    "closed_inconclusive": ("confirmed", "proven_absent"),
    "confirmed": (),
    "proven_absent": (),
}


def _rules(same_run, new_ceremony, reconciliation):
    return dict(collect="never", publish="never", same_run=same_run, new_ceremony=new_ceremony,
                reconciliation=reconciliation)


REENTRY = {
    "confirmed": _rules("readback_only", "not_applicable", "final"),
    "proven_absent": _rules("closed", "requires_new_run_and_authorizations", "final"),
    "insufficient": _rules("readback_only", "forbidden", "open"),
    "closed_inconclusive": _rules("closed", "forbidden", "reopen_with_conclusive_evidence"),
}


def _principal(value):
    return type(value) is str and re.fullmatch("principal:[a-z0-9._-]{1,64}", value) is not None


def _hex(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _evidence(doc, trusted_digest, facts, decided_us):
    """Capture one observation whose digest arrived through an independent channel."""
    saved = loads_strict_json(canonicalize_jcs(doc))
    ceremony._require(set(saved) == _FIELDS and saved["schema"] == _EVIDENCE)
    ceremony._require(_digest(saved) == trusted_digest)
    ceremony._require(saved["run"] == facts["run"] and saved["record"] == facts["record"])
    ceremony._require(saved["journal_snapshot"] == facts["journal_snapshot"])
    ceremony._require(saved["source"] in _SOURCES and _principal(saved["observer"]))
    ceremony._require(saved["head"] is None or _hex(saved["head"]))
    ceremony._require(all(type(saved[key]) is bool for key in ("history_complete", "writer_fenced")))
    ceremony._require(ceremony._us(saved["observed_at"]) <= decided_us)
    return saved


def _fenced_history(evidence):
    """A complete audit must postdate every known gap in writer exclusion, including ties."""
    unfenced = [ceremony._us(item["observed_at"]) for item in evidence if not item["writer_fenced"]]
    last_gap = max(unfenced) if unfenced else None
    return any(item["history_complete"] and item["writer_fenced"]
               and (last_gap is None or ceremony._us(item["observed_at"]) > last_gap) for item in evidence)


def _classify(expected_head, evidence):
    """Absence needs complete history and a fenced writer. An empty readback alone proves nothing."""
    seen = [item for item in evidence if item["head"] is not None]
    if not seen:
        fenced = _fenced_history(evidence)
        return "proven_absent" if fenced and expected_head is None else "insufficient"
    heads = {item["head"] for item in seen}
    first = min(ceremony._us(item["observed_at"]) for item in seen)
    vanished = any(item["head"] is None and ceremony._us(item["observed_at"]) >= first for item in evidence)
    agrees = len(heads) == 1 and (expected_head is None or heads == {expected_head})
    return "confirmed" if agrees and not vanished else "insufficient"


def _collection_evidence(doc, trusted_digest, facts, decided_us):
    saved = loads_strict_json(canonicalize_jcs(doc))
    ceremony._require(set(saved) == _COLLECTION_FIELDS and saved["schema"] == "smart_ads/collection_audit/v1")
    ceremony._require(_digest(saved) == trusted_digest)
    ceremony._require(saved["run"] == facts["run"] and saved["journal_snapshot"] == facts["journal_snapshot"])
    ceremony._require(saved["side"] in ("candidate", "reference") and _principal(saved["observer"]))
    ceremony._require(all(type(saved[key]) is bool for key in
                          ("history_complete", "writer_fenced", "dispatch_observed")))
    ceremony._require(ceremony._us(saved["observed_at"]) <= decided_us)
    return saved


def _collection_disposition(facts, evidence):
    # Even one possibly consumed side rules out a fresh run on the basis of absence.
    if facts["record"] is not None or any(item["dispatch_observed"] for item in evidence):
        return "insufficient"
    absent = all(_fenced_history([item for item in evidence if item["side"] == side])
                 for side in ("candidate", "reference"))
    return "proven_absent" if absent else "insufficient"


def _entry(facts, prior, request, documents, digests):
    ceremony._require(set(request) == {"disposition", "responsible", "reason", "decided_at"})
    responsible, reason, disposition = request["responsible"], request["reason"], request["disposition"]
    ceremony._require(_principal(responsible) and type(reason) is str and 0 < len(reason.strip()) <= 500)
    decided = ceremony._us(request["decided_at"])
    last = prior[-1] if prior else None
    ceremony._require(last is None or decided >= ceremony._us(last["decided_at"]))
    collection = facts["journal_state"] == "collection_in_doubt"
    validate = _collection_evidence if collection else _evidence
    new = [validate(doc, digest, facts, decided) for doc, digest in zip(documents, digests, strict=True)]
    # Earlier observations stay in the judgement, so a conflict cannot be dropped later.
    every = [item for entry in prior for item in entry["evidence"]] + new
    ceremony._require(len({_digest(item) for item in every}) == len(every))
    ceremony._require(all(item["observer"] != responsible for item in every))
    computed = _collection_disposition(facts, every) if collection else _classify(facts["expected_head"], every)
    ceremony._require(disposition in _NEXT[last["disposition"] if last else None])
    ceremony._require(disposition == computed or (disposition, computed) == ("closed_inconclusive", "insufficient"))
    if facts["journal_state"] == "recorded":
        ceremony._require(last is not None and disposition == "confirmed")
    head = next(item["head"] for item in every if item["head"]) if disposition == "confirmed" else None
    return dict(schema=_COLLECTION if collection else _SCHEMA, run=facts["run"], record=facts["record"], journal_state=facts["journal_state"],
                journal_snapshot=facts["journal_snapshot"], expected_head=facts["expected_head"],
                sequence=len(prior) + 1, previous=_digest(last) if last else None, disposition=disposition,
                head=head, responsible=responsible, reason=reason, decided_at=request["decided_at"], evidence=new)


def _load(ledger, run):
    """Verify numbering, hash chain and transitions. The caller still has to pin the tip."""
    validate_dir_nofollow(ledger, label="ledger")
    ceremony._require(ledger.lstat().st_mode & 0o777 == 0o700)
    prefix = f"{run}.closure."
    names = {path.name for path in ledger.iterdir() if path.name.startswith(prefix)}
    ceremony._require(names == {f"{prefix}{n}.json" for n in range(1, len(names) + 1)})
    entries, previous, state = [], None, None
    for number in range(1, len(names) + 1):
        doc = _read_regular_json_object(str(ledger / f"{prefix}{number}.json"))
        ceremony._require(doc["schema"] in (_SCHEMA, _COLLECTION) and doc["run"] == run and doc["sequence"] == number)
        ceremony._require(doc["previous"] == previous and doc["disposition"] in _NEXT[state])
        ceremony._require(not entries or doc["record"] == entries[0]["record"])
        _verify_entry(doc, entries)
        entries.append(doc)
        previous, state = _digest(doc), doc["disposition"]
    return entries


def _verify_entry(doc, entries):
    """Re-evaluate history rather than trusting a materialized disposition."""
    collection = doc["schema"] == _COLLECTION
    states = ("collection_in_doubt",) if collection else ("publication_in_doubt", "recorded")
    ceremony._require(doc["journal_state"] in states)
    ceremony._require(not entries or doc["schema"] == entries[0]["schema"])
    if collection:
        ceremony._require(doc["expected_head"] is None)
        ceremony._require(not entries or doc["journal_snapshot"] == entries[0]["journal_snapshot"])
    facts = {k: doc[k] for k in ("run", "journal_snapshot", "journal_state", "record", "expected_head")}
    request = {k: doc[k] for k in ("disposition", "responsible", "reason", "decided_at")}
    evidence = doc["evidence"]
    replayed = _entry(facts, entries, request, evidence, [_digest(item) for item in evidence])
    ceremony._require(canonicalize_jcs(replayed) == canonicalize_jcs(doc))


def _journal(journal, run_digest, collection=False):
    """Read the publish intent and any recorded head. The caller holds the journal lock."""
    runner = CertificationRunner(journal, run_digest)
    state = runner.status().status
    if collection:
        ceremony._require(state == "collection_in_doubt")
        receipt = runner._read("collected", "record")
        return dict(run=runner.run_digest, record=receipt["record"] if receipt else None,
                    journal_state=state, expected_head=None)
    ceremony._require(state in ("publication_in_doubt", "recorded"))
    receipt = runner._read("complete", "record", "head") or runner._read("ack", "record", "head")
    return dict(run=runner.run_digest, record=runner._read("publish", "record")["record"], journal_state=state,
                expected_head=receipt["head"] if receipt else None)


def _append(ledger, facts, request, evidence, pins):
    entries = _load(ledger, facts["run"])
    ceremony._require(not entries or facts["record"] == entries[0]["record"])
    # A retry after interruption finds its own entry right above the pinned tip.
    retry = bool(entries) and entries[-1]["previous"] == pins["tip"]
    prior = entries[:-1] if retry else entries
    ceremony._require((_digest(prior[-1]) if prior else None) == pins["tip"])
    entry = _entry(facts, prior, request, evidence, pins["evidence"])
    _verify_entry(entry, prior)
    if retry:
        ceremony._require(canonicalize_jcs(entry) == canonicalize_jcs(entries[-1]))
    else:
        path = ledger / f"{facts['run']}.closure.{entry['sequence']}.json"
        atomic_write_b2_json_out(path, entry, allow_overwrite=False, private=True)
    return [*prior, entry]


def _result():
    return dict(status="BLOCKED", effect_authorized=False, dispatch_available=False)


def _view(entries):
    entry = entries[-1]
    rules = dict(REENTRY[entry["disposition"]])
    if entry["schema"] == _COLLECTION:
        rules["same_run"] = "closed" if entry["disposition"] != "insufficient" else "administrative_only"
    elif entry["disposition"] == "insufficient":
        # A positive observation judged insufficient necessarily conflicts with another fact.
        # A fenced, complete absence also conflicts with a durable acknowledgement.
        observations = (item for prior in entries for item in prior["evidence"])
        if any(item["head"] is not None or (item["history_complete"] and item["writer_fenced"])
               for item in observations):
            rules["same_run"] = "administrative_only"
    return dict(status="PASS", disposition=entry["disposition"], head=entry["head"], sequence=entry["sequence"],
                entry_digest=_digest(entry), reentry=rules)


def reconcile(journal: Path, run_digest: str, ledger: Path, request: dict, evidence: list, pins: dict) -> dict:
    return _reconcile(journal, run_digest, ledger, request, evidence, pins, collection=False)


def reconcile_collection(journal: Path, run_digest: str, ledger: Path, request: dict, evidence: list, pins: dict) -> dict:
    return _reconcile(journal, run_digest, ledger, request, evidence, pins, collection=True)


def _reconcile(journal, run_digest, ledger, request, evidence, pins, *, collection):
    """Append one durable decision. ``pins`` holds journal_snapshot, evidence digests and ledger tip."""
    result = _result()
    try:
        ceremony._require(set(pins) == {"journal_snapshot", "evidence", "tip"})
        ledger = validate_dir_nofollow(ledger, label="ledger")
        with _exclusive(journal, run_digest) as directory:
            snapshot = _snapshot(directory, run_digest)
            ceremony._require(snapshot == pins["journal_snapshot"])
            facts = dict(_journal(journal, run_digest, collection), journal_snapshot=snapshot)
            with durable_ledger(ledger, directory):
                entries = _append(ledger, facts, request, evidence, pins)
        result.update(_view(entries))
    except Exception:
        pass
    return result


def review(ledger: Path, run_digest: str, *, trusted_tip_digest: str) -> dict:
    """Read the current decision. A truncated or extended chain does not match the pinned tip."""
    result = _result()
    try:
        entries = _load(ledger, run_digest.removeprefix("sha256:"))
        ceremony._require(entries and _digest(entries[-1]) == trusted_tip_digest)
        result.update(_view(entries))
    except Exception:
        pass
    return result


def resume_head(ledger, directory, contract, snapshot, trusted_tip, lower_us):
    """Caller holds the journal lock. Require the approver's independently pinned ledger tip, even for absence."""
    run = contract.run_digest.removeprefix("sha256:")
    with durable_ledger(ledger, directory):
        entries = _load(ledger, run)
        ceremony._require((_digest(entries[-1]) if entries else None) == trusted_tip)
        if not entries:
            return None
        last = entries[-1]
        ceremony._require(ceremony._us(last["decided_at"]) <= lower_us)
        ceremony._require(_view(entries)["reentry"]["same_run"] == "readback_only")
        facts = _journal(contract.journal, contract.run_digest)
        ceremony._require(last["record"] == facts["record"])
        if facts["journal_state"] == "recorded":
            ceremony._require(last["head"] is None or last["head"] == facts["expected_head"])
        else:
            ceremony._require(last["journal_snapshot"] == snapshot)
            ceremony._require(last["expected_head"] == facts["expected_head"])
        return last["head"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("reconcile", "reconcile-collection", "review"))
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--run-digest", required=True)
    parser.add_argument("--journal", type=Path)
    parser.add_argument("--inputs")
    parser.add_argument("--pins")
    parser.add_argument("--tip")
    args = parser.parse_args(argv)
    try:
        if args.command == "review":
            result = review(args.ledger, args.run_digest, trusted_tip_digest=args.tip)
        else:
            inputs = _read_regular_json_object(args.inputs)
            append = reconcile_collection if args.command == "reconcile-collection" else reconcile
            result = append(args.journal, args.run_digest, args.ledger, inputs["request"], inputs["evidence"],
                            _read_regular_json_object(args.pins))
    except Exception:
        result = _result()
    print(canonicalize_jcs(result).decode())
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
