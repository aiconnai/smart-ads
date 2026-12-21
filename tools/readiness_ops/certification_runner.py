"""Restartable offline 7B rehearsal (NON-PRODUCTION). No live provider configuration or effect authority."""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
import re
from typing import Any

from smart_ads.contracts.effects import EffectProof
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort
from smart_ads.reconciliation.bundle_reconcile import Reconciliation7BResult
from tools.governance.decomposition_fs import atomic_write_b2_json_out, validate_dir_nofollow
from tools.readiness_ops.cert7b_cli import _read_regular_json_object
from tools.readiness_ops.cert7b_external_verify import (
    FULL_7B_STATUS, Full7BSubject, Full7BVerdict, run_full_verification_cli, verify_7b_externally,
)
from tools.readiness_ops.live_certification_service import (
    External7BPolicy, LiveCertificationHeadService, load_7b_binding,
)
from tools.readiness_ops.meta_reference_harness import MetaReferenceHarness
from tools.readiness_ops.meta_transport_adapter import (
    Dual7BOutcome, Live7BSide, reconcile_7b_outcomes, run_dual_7b_calls,
)


class PairMismatch(ValueError):
    """A known divergent or substituted pair must never be resumed."""


@dataclass(frozen=True)
class OfflinePair:
    """Bind only isolated doubles of both transports. Seal only a fully reconciled pair."""

    candidate: Live7BSide
    reference: Live7BSide
    harness: MetaReferenceHarness
    tolerance_profiles: Mapping[str, Mapping[str, Any]]
    selection: ArtifactLocator
    scope: str
    run: ArtifactLocator
    seal: Callable[[Dual7BOutcome, Reconciliation7BResult], Full7BSubject]
    store: CellObjectStorePort

    def collect(self) -> Full7BSubject:
        dual = run_dual_7b_calls(candidate=self.candidate, reference=self.reference)
        result = reconcile_7b_outcomes(
            dual, candidate_ledger=self.candidate.ledger, reference_ledger=self.reference.ledger,
            harness=self.harness, tolerance_profiles=self.tolerance_profiles,
            gate3_selection_locator=self.selection,
            canonical_query_contract=self.candidate.bundle.admitted.canonical_query_contract,
            authorized_certification_scope=self.scope, migration_run_context_locator=self.run,
        )
        if result.bundle_outcome != "verified":
            raise PairMismatch("reconciliation failed")
        subject = self.seal(dual, result)
        if subject.gate3_selection_locator != self.selection or subject.migration_run_context_locator != self.run:
            raise PairMismatch("sealed pair mismatch")
        for side, locator in ((dual.candidate, subject.candidate_effect_proof_locator),
                              (dual.reference, subject.reference_effect_proof_locator)):
            proof = EffectProof.from_dict(self.store.get_json_artifact(locator), require_signed=True)
            if (proof.locator() != locator or proof.migration_run_context_locator != self.run
                    or proof.authorization_locator != side.authorization.locator()
                    or proof.reservation_locator != side.reservation_locator
                    or proof.execution_locator != side.finalized.execution_locator
                    or proof.consumption_locator != side.finalized.consumption_locator
                    or proof.action_result_locator != side.outcome.result_locator):
                raise PairMismatch("proof does not bind the consumed pair")
        return subject


@dataclass(frozen=True)
class OfflineSteps:
    """Trusted host bindings. recover and read_head may ONLY read existing evidence."""

    preflight: Callable[[], bool]
    collect: Callable[[], Full7BSubject]
    recover: Callable[[], Full7BSubject | None]
    verify: Callable[[Full7BSubject], Full7BVerdict]
    publish: Callable[[Full7BSubject], str]
    read_head: Callable[[Full7BSubject], str | None]
    prepare_publication: Callable[[Full7BSubject], bool] | None = None
    check_journal: Callable[[bool], None] | None = None


@dataclass(frozen=True)
class Publication:
    """Signed genesis in a disposable store with a dedicated head identity."""

    service: LiveCertificationHeadService
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort
    policy: External7BPolicy
    finalized_at: str
    issued_at: str
    valid_until: str
    published_at: str

    def verify(self, subject: Full7BSubject) -> Full7BVerdict:
        return verify_7b_externally(
            store=self.store, signature_verifier=self.verifier, anchors=self.policy.anchors,
            subject=subject, expected_fingerprint=self.policy.expected_fingerprint,
            expected_reference_digests=self.policy.expected_reference_digests,
            registry_anchor_check=self.policy.check_anchor,
        )

    def publish(self, subject: Full7BSubject) -> str:
        transition = self.service.publish_transition(
            certification_7b_locator=subject.record_locator,
            candidate_effect_proof_locator=subject.candidate_effect_proof_locator,
            reference_effect_proof_locator=subject.reference_effect_proof_locator,
            previous_head_locator=None, finalized_at_utc=self.finalized_at,
        )
        certificate = self.service.issue_certificate(
            transition_locator=transition, issued_at_utc=self.issued_at, valid_until_utc=self.valid_until,
        )
        published = self.service.compare_and_set_head(
            expected_previous_head_locator=None, transition_locator=transition,
            certificate_locator=certificate, published_at_utc=self.published_at,
        )
        return published.row.head_locator.content_digest

    def read_head(self, subject: Full7BSubject) -> str | None:
        binding = load_7b_binding(self.store, self.verifier, subject.record_locator)
        head = self.service.read_current_head(binding.identity)
        if head is None:
            return None
        verdict = self.verify(replace(subject, live_certification_head_locator=head.head_locator))
        if (verdict.status != FULL_7B_STATUS or verdict.effect_authorized is not False
                or verdict.live_certification_head_locator != head.head_locator):
            raise ValueError("head readback differs")
        return head.head_locator.content_digest


@dataclass(frozen=True)
class Report:
    status: str
    effect_authorized: bool = False
    head_digest: str | None = None


def _digest(raw: str) -> str:
    if type(raw) is not str or not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", raw):
        raise ValueError("invalid digest")
    return raw.removeprefix("sha256:")


class CertificationRunner:
    """One journal per trusted offline host. A committed intent is never reissued."""

    def __init__(self, journal: Path, run_digest: str, steps: OfflineSteps | None = None):
        self.journal = journal
        self.run_digest = _digest(run_digest)
        self.steps = steps

    def _file(self, stage: str) -> Path:
        return self.journal / f"{self.run_digest}.{stage}.json"

    def _write(self, stage: str, **data: str) -> None:
        doc = {"run": self.run_digest, "stage": stage, **data}
        atomic_write_b2_json_out(self._file(stage), doc, allow_overwrite=False, private=True)

    def _read(self, stage: str, *keys: str) -> dict[str, str] | None:
        path = self._file(stage)
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        doc = _read_regular_json_object(str(path))
        if set(doc) != {"run", "stage", *keys} or doc["run"] != self.run_digest or doc["stage"] != stage:
            raise ValueError("invalid checkpoint")
        for key in keys:
            if _digest(doc[key]) != doc[key]:
                raise ValueError("invalid checkpoint digest")
        return doc

    def _state(self) -> str:
        validate_dir_nofollow(self.journal, label="journal")
        if self._read("rejected") is not None:
            return "blocked"
        flags = (
            self._read("collect"), self._read("sealed", "record"),
            self._read("publish", "record"), self._read("complete", "record", "head"),
        )
        n = sum(item is not None for item in flags)
        if any(item is None for item in flags[:n]) or len({item["record"] for item in flags[1:n] if item}) > 1:
            raise ValueError("inconsistent journal")
        if self.steps and self.steps.check_journal:
            self.steps.check_journal(n > 0)
        collected = self._read("collected", "record")
        if collected and not n:
            raise ValueError("missing collection intent")
        if n >= 2 and (not collected or collected["record"] != flags[1]["record"]):
            raise ValueError("collected record mismatch")
        ack = self._read("ack", "record", "head")
        if ack and (n < 3 or ack["record"] != flags[2]["record"]
                    or (n == 4 and flags[3]["head"] != ack["head"])):
            raise ValueError("inconsistent publication acknowledgement")
        return ("new", "collection_in_doubt", "sealed", "publication_in_doubt", "recorded")[n]

    def status(self) -> Report:
        try:
            return Report(self._state())
        except Exception:
            return Report("blocked")

    def preflight(self) -> Report:
        try:
            if self._state() == "new" and self.steps and self.steps.preflight() is True:
                return Report("ready")
        except Exception:
            return Report("blocked")
        return Report("blocked")

    def simulate(self) -> Report:
        """Rehearse the decision on current evidence without claiming a side effect."""
        state = self.status().status
        if state == "new":
            return self.preflight()
        return self.verify()

    def run(self) -> Report:
        if self.status().status != "new":
            return self.verify()
        if not self.steps or self.preflight().status != "ready":
            return Report("blocked")
        try:
            self._write("collect")
        except Exception:
            # Another claimant or a failed write. This caller never started collection.
            return self.verify() if self.status().status != "new" else Report("blocked")
        try:
            subject = self.steps.collect()
        except PairMismatch:
            try:
                self._write("rejected")
            except Exception:
                return Report("collection_in_doubt")
            return Report("blocked")
        except Exception:
            return Report("collection_in_doubt")
        return self._finish(subject, mutate=True)

    def resume(self) -> Report:
        return self._recover(mutate=True)

    def verify(self) -> Report:
        return self._recover(mutate=False)

    def _recover(self, *, mutate: bool) -> Report:
        state = self.status().status
        if not self.steps or state in ("new", "blocked"):
            return Report("blocked")
        try:
            subject = self.steps.recover()
        except Exception:
            return Report("blocked")
        if subject is None:
            return Report("collection_in_doubt" if state == "collection_in_doubt" else "blocked")
        return self._finish(subject, mutate=mutate)

    def _check(self, subject: Full7BSubject, steps: OfflineSteps) -> str:
        if type(subject) is not Full7BSubject or subject.live_certification_head_locator is not None:
            raise ValueError("expected sealed subject")
        if _digest(subject.migration_run_context_locator.content_digest) != self.run_digest:
            raise ValueError("run mismatch")
        result = steps.verify(subject)
        if (type(result) is not Full7BVerdict or result.status != FULL_7B_STATUS
                or result.effect_authorized is not False or result.record_locator != subject.record_locator
                or result.gate3_selection_locator != subject.gate3_selection_locator
                or result.candidate_effect_proof_locator != subject.candidate_effect_proof_locator
                or result.reference_effect_proof_locator != subject.reference_effect_proof_locator):
            raise ValueError("full verification required")
        return _digest(subject.record_locator.content_digest)

    @staticmethod
    def _can_publish(steps: OfflineSteps, subject: Full7BSubject) -> bool:
        if steps.prepare_publication is not None and steps.prepare_publication(subject) is not True:
            return False
        return steps.preflight() is True and steps.read_head(subject) is None

    def _finish(self, subject: Full7BSubject, *, mutate: bool) -> Report:
        try:
            steps = self.steps
            if not steps:
                return Report("blocked")
            state = self._state()
            if state in ("new", "blocked"):
                return Report("blocked")
            # Bind the exact result before a verifier failure can interrupt sealing.
            record = _digest(subject.record_locator.content_digest)
            pinned = self._read("collected", "record")
            if pinned and pinned["record"] != record:
                return Report("blocked")
            if state == "collection_in_doubt" and not pinned and mutate:
                self._write("collected", record=record)
            if self._check(subject, steps) != record:
                return Report("blocked")
            if state == "collection_in_doubt":
                if not mutate:
                    return Report("verified")
                self._write("sealed", record=record)
                state = "sealed"
            if self._read("sealed", "record")["record"] != record:
                return Report("blocked")
            if state == "sealed":
                if not mutate:
                    return Report("verified")
                if not self._can_publish(steps, subject):
                    return Report("blocked")
                self._write("publish", record=record)
                try:
                    expected = _digest(steps.publish(subject))
                    self._write("ack", record=record, head=expected)
                except Exception:
                    return Report("publication_in_doubt")
            else:
                receipt = self._read("complete", "record", "head") or self._read("ack", "record", "head")
                expected = receipt["head"] if receipt else None
            observed = steps.read_head(subject)
            if observed is None:
                return Report("blocked" if state == "recorded" else "publication_in_doubt")
            head = _digest(observed)
            if expected is not None and head != expected:
                return Report("blocked")
            if state != "recorded" and mutate:
                self._write("complete", record=record, head=head)
            return Report("complete", head_digest=head)
        except Exception:
            return Report("blocked")


def _inspect(runner: CertificationRunner, args: argparse.Namespace) -> Report:
    """Standalone read-only replay of signed fixture evidence. No credentials, calls or head publication."""
    if args.command not in ("preflight", "simulate", "verify") or not args.params or not args.store:
        return Report("blocked")
    params = _read_regular_json_object(args.params)
    subject = params["subject"]
    if _digest(subject["migration_run_context_locator"]["content_digest"]) != runner.run_digest:
        return Report("blocked")
    state = runner._state()
    if state == "blocked" or (args.command == "preflight" and state != "new"):
        return Report("blocked")
    if state != "new":
        sealed = runner._read("sealed", "record")
        if not sealed or sealed["record"] != _digest(subject["record_locator"]["content_digest"]):
            return Report("blocked")
    if state in ("recorded", "publication_in_doubt"):
        receipt = runner._read("complete", "record", "head") or runner._read("ack", "record", "head")
        head = subject.get("live_certification_head_locator")
        if not head or (receipt and receipt["head"] != _digest(head["content_digest"])):
            return Report("blocked")
    verdict = run_full_verification_cli(params, store_dir=args.store)
    if verdict["status"] != FULL_7B_STATUS or verdict["effect_authorized"] is not False:
        return Report("blocked")
    return Report("fixture_ready" if args.command == "preflight" else "verified")


def main(argv: Sequence[str] | None = None, *, steps: OfflineSteps | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = ("preflight", "simulate", "run", "resume", "verify", "status")
    parser.add_argument("command", choices=commands)
    parser.add_argument("--journal", required=True, type=Path)
    parser.add_argument("--run-digest", required=True)
    parser.add_argument("--params")
    parser.add_argument("--store")
    args = parser.parse_args(argv)
    try:
        _digest(args.run_digest)
    except ValueError:
        parser.error("invalid run digest")
    inspect = args.params is not None or args.store is not None
    if inspect and (not args.params or not args.store or steps is not None
                    or args.command not in ("preflight", "simulate", "verify")):
        parser.error("offline inspection requires --params and --store without a host")
    try:
        runner = CertificationRunner(args.journal, args.run_digest, steps)
        report = _inspect(runner, args) if inspect else getattr(runner, args.command)()
    except Exception:
        report = Report("blocked")
    print(canonicalize_jcs(asdict(report)).decode())
    return int(report.status in {"blocked", "collection_in_doubt", "publication_in_doubt"})


if __name__ == "__main__":
    raise SystemExit(main())
