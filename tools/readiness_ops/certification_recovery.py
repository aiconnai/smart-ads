"""Read-only recovery for an isolated, quiescent 7B rehearsal (NON-PRODUCTION).

Use a dedicated strongly consistent enumerable evidence namespace. The local
selection is an optional cross-check, never a source of authority or a tie-breaker.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, EffectProof, ExecutionReceipt
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.ports.storage import EnumerableCellObjectStorePort
from smart_ads.reconciliation.bundle_common import CERTIFICATION_7B_RECORD_SCHEMA
from tools.provider_runtime.reservation_ledger import ReservationLedger
from tools.provider_runtime.reservation_rows import ReservationKey
from tools.readiness_ops.cert7b_cli import _read_regular_json_object
from tools.readiness_ops.cert7b_external_verify import FULL_7B_STATUS, Full7BSubject, Full7BVerdict


@dataclass(frozen=True)
class ConsumedSide:
    """The authorization locator must be pinned before either dispatch."""

    ledger: ReservationLedger
    authorization: ArtifactLocator

    def matches(self, proof: EffectProof, run: ArtifactLocator) -> bool:
        row = self.ledger.get(proof.reservation_locator)
        if row is None:
            return False
        if (row.state != "consumed" or row.authorization.locator() != self.authorization
                or row.authorization.migration_run_context_locator != run
                or row.reservation_locator != proof.reservation_locator
                or row.key != ReservationKey(self.authorization.content_digest, row.authorization.single_use_nonce)):
            raise ValueError("missing consumed reservation")
        stored = self.ledger.get_consumption(row.key)
        if stored is None:
            raise ValueError("missing consumption")
        execution = ExecutionReceipt.from_dict(loads_strict_json(stored.execution_json), require_signed=True)
        consumption = AuthorizationConsumptionRecord.from_dict(loads_strict_json(stored.consumption_json), require_signed=True)
        if (proof.migration_run_context_locator != run or proof.authorization_locator != self.authorization
                or execution.locator() != proof.execution_locator or consumption.locator() != proof.consumption_locator
                or execution.action_result_locator != proof.action_result_locator):
            raise ValueError("proof differs from consumed receipts")
        return True


@dataclass(frozen=True)
class ConsumedPairRecovery:
    """Recover only a unique, fully verified record bound to both durable consumptions."""

    store: EnumerableCellObjectStorePort
    run: ArtifactLocator
    selection: ArtifactLocator
    candidate: ConsumedSide
    reference: ConsumedSide
    verify: Callable[[Full7BSubject], Full7BVerdict]
    checkpoint: Path | None = None

    def _records(self) -> Iterator[tuple[ArtifactLocator, dict[str, Any]]]:
        for ref in self.store.iter_object_refs():
            raw = self.store.get_bytes(ref)
            # The isolated cell may also hold opaque non-JSON artifacts.
            if not raw.startswith(b"{"):
                continue
            try:
                record = loads_strict_json(raw)
            except ClosedValidationError:
                # A canonical 7B envelope always carries this literal schema.
                # Quarantine damaged candidates, ignore unrelated opaque blobs.
                if CERTIFICATION_7B_RECORD_SCHEMA.encode("ascii") in raw:
                    raise
                continue
            if record.get("$schema") != CERTIFICATION_7B_RECORD_SCHEMA:
                continue
            if (record["migration_run_context_locator"] != self.run.to_dict()
                    or record["gate3_selection_locator"] != self.selection.to_dict()):
                continue
            locator = ArtifactLocator.for_canonical_bytes(CERTIFICATION_7B_RECORD_SCHEMA, raw)
            if locator.object_ref != ref or canonicalize_jcs(record) != raw:
                raise ValueError("invalid recovery object")
            yield locator, record

    def _match(self, loc: ArtifactLocator, doc: dict[str, Any]) -> Full7BSubject | None:
        proofs = []
        matches = []
        for key, side in (("candidate_execution", self.candidate), ("reference_execution", self.reference)):
            proof_loc = ArtifactLocator.from_dict(doc[key]["effect_proof_locator"], expected_type=EffectProof.SCHEMA)
            proof = EffectProof.from_dict(self.store.get_json_artifact(proof_loc), require_signed=True)
            if proof.locator() != proof_loc:
                raise ValueError("proof locator mismatch")
            matches.append(side.matches(proof, self.run))
            proofs.append(proof_loc)
        if not any(matches):
            return None
        if not all(matches):
            raise ValueError("incomplete consumed pair")
        return Full7BSubject(loc, proofs[0], proofs[1], self.run, self.selection)

    def _checkpoint(self) -> dict[str, Any] | None:
        if self.checkpoint is None:
            return None
        try:
            self.checkpoint.lstat()
        except FileNotFoundError:
            return None
        doc = _read_regular_json_object(str(self.checkpoint))
        if set(doc) != {"record_locator", "candidate_effect_proof_locator", "reference_effect_proof_locator"}:
            raise ValueError("incomplete or unexpected rehearsal evidence")
        return doc

    def recover(self) -> Full7BSubject | None:
        checkpoint = self._checkpoint()
        selected = None
        for locator, doc in self._records():
            match = self._match(locator, doc)
            if match is not None:
                if selected is not None and selected != match:
                    raise ValueError("ambiguous consumed pair")
                selected = match
        if selected is None:
            if checkpoint is not None:
                raise ValueError("missing consumed reservation")
            return None
        if checkpoint is not None and any(getattr(selected, k).to_dict() != v for k, v in checkpoint.items()):
            raise ValueError("proof differs from checkpoint")
        verdict = self.verify(selected)
        if (type(verdict) is not Full7BVerdict or verdict.status != FULL_7B_STATUS or verdict.effect_authorized is not False
                or verdict.record_locator != selected.record_locator or verdict.gate3_selection_locator != self.selection
                or verdict.candidate_effect_proof_locator != selected.candidate_effect_proof_locator
                or verdict.reference_effect_proof_locator != selected.reference_effect_proof_locator):
            raise ValueError("unverified consumed pair")
        return selected
