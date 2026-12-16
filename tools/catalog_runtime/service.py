"""Durable catalog transaction service bound to the real ``GlobalDatasetCatalogService`` (NON-PRODUCTION).

Every cut is executed by a FRESH real ``GlobalDatasetCatalogService`` seeded from the ledger head, so the
envelope construction, CAS preconditions, genesis rules and receipt bytes are the in-memory service's own.
This module adds only durability and cross-process linearization:

1. plan   - run the real service against a staging store (no durable side effect) and pin the receipt digest;
2. tx1    - lock the cell row, re-check the head, claim cut/linearization/genesis ids, record the intent;
3. write  - replay the staged immutable objects on the shared durable store (idempotent);
4. tx2    - lock again, re-check head and intent, swap the head, consume the genesis, mark the cut committed.

``effect_authorized`` behaviour of the surrounding system is untouched: this service never authorizes any
provider effect. It can publish a snapshot only from a previously committed cut.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, fields, replace
from enum import Enum
import hashlib
from typing import Any, Final, Literal

from smart_ads.application.curation_pipeline import (
    GlobalDatasetCatalogService, _load_p1, _verify_catalog_heads, _verify_cut_receipt_metadata,
    _verify_generation_for_cas, _verify_generation_manifest_memo, _verify_single_cut_step,
)
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.operational_evidence import SanitizedCandidateFactSet
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.schemas import AnalyticsLandingRow
from smart_ads.domain.catalog import DatasetCatalog, DatasetCatalogCutReceipt, DatasetSnapshot, GenerationManifest
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort
from tools.catalog_runtime.ledger import (
    AmbiguousCutPending, CasConflict, CatalogLedger, CellRow, CutRow, LedgerError, LedgerNotInstalled,
    LedgerTamperError, PublicationPending, PublicationRow, TxEventRecorder, next_chain, verify_cell_chain, verify_tail,
)
from tools.catalog_runtime.staging import StagedPut, StagingCellObjectStore
from tools.runtime_readback import ReadbackObservation, ReadbackOutcome, observe_once

FaultHook = Callable[[str], None]
CutResult = tuple[DatasetCatalog, ArtifactLocator, DatasetCatalogCutReceipt, ArtifactLocator]
_ERR_STALE: Final[str] = "dataset_catalog_cas: stale expected_old_catalog_locator or expected_old_catalog_epoch"


@dataclass
class _SnapshotMemo:
    """Share verified dependencies only within one read of the immutable cut history."""

    curations: dict[str, tuple[SanitizedCandidateFactSet, DatasetCatalog, tuple[GenerationManifest, ...]]] = field(default_factory=dict)
    rows: dict[str, tuple[AnalyticsLandingRow, ...]] = field(default_factory=dict)


class _NotInstalled:
    """Falsy sentinel returned instead of falling back to any local or in-memory adapter."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "NOT_INSTALLED"

    def __bool__(self) -> bool:
        return False


NOT_INSTALLED: Final[_NotInstalled] = _NotInstalled()


def _no_fault(point: str) -> None:
    return None


@dataclass(frozen=True, slots=True)
class CutRequest:
    """Exact ``commit_partition_cut`` arguments; its digest pins a cut across retries and restarts."""

    cut_id: str
    cas_linearization_id: str
    committed_at_utc: str
    expected_old_catalog_locator: ArtifactLocator
    expected_old_catalog_epoch: int
    generation_manifest_locator: ArtifactLocator
    new_catalog_id: str
    genesis_record_locator: ArtifactLocator | None = None
    consumption_integrity: P1Integrity | None = None
    catalog_integrity: P1Integrity | None = None
    receipt_integrity: P1Integrity | None = None

    def validated(self) -> CutRequest:
        """Reject wrongly typed fields before anything is hashed; the real service validates the grammar."""
        for name in ("cut_id", "cas_linearization_id", "committed_at_utc", "new_catalog_id"):
            if type(getattr(self, name)) is not str:
                raise ClosedValidationError(f"dataset_catalog_cas: {name} must be str")
        if type(self.expected_old_catalog_epoch) is not int:
            raise ClosedValidationError("dataset_catalog_cas: expected_old_catalog_epoch must be int")
        for name in ("expected_old_catalog_locator", "generation_manifest_locator"):
            if not isinstance(getattr(self, name), ArtifactLocator):
                raise ClosedValidationError(f"dataset_catalog_cas: {name} must be ArtifactLocator")
        if self.genesis_record_locator is not None and not isinstance(self.genesis_record_locator, ArtifactLocator):
            raise ClosedValidationError("dataset_catalog_cas: genesis_record_locator must be ArtifactLocator or None")
        for name in ("consumption_integrity", "catalog_integrity", "receipt_integrity"):
            if getattr(self, name) is not None and not isinstance(getattr(self, name), P1Integrity):
                raise ClosedValidationError(f"dataset_catalog_cas: {name} must be P1Integrity or None")
        return self

    def kwargs(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    def digest(self) -> str:
        body = {
            name: (value.to_dict() if hasattr(value, "to_dict") else value) for name, value in self.kwargs().items()
        }
        return "sha256:" + hashlib.sha256(canonicalize_jcs(body)).hexdigest()


@dataclass(frozen=True, slots=True)
class _CutPlan:
    request: CutRequest
    request_digest: str
    cell: CellRow
    new_catalog: DatasetCatalog
    new_catalog_locator: ArtifactLocator
    receipt: DatasetCatalogCutReceipt
    receipt_locator: ArtifactLocator
    staged: tuple[StagedPut, ...]

    def result(self) -> CutResult:
        return self.new_catalog, self.new_catalog_locator, self.receipt, self.receipt_locator

    def intent_row(self) -> CutRow:
        req, gen = self.request, self.request.genesis_record_locator
        return CutRow(
            req.cut_id, self.cell.cell_ref, req.cas_linearization_id, self.receipt_locator.content_digest,
            None if gen is None else gen.content_digest, self.cell.head_digest, self.cell.head_epoch,
            self.new_catalog_locator.content_digest, self.new_catalog.catalog_epoch,
            req.generation_manifest_locator.content_digest, self.request_digest, "intent", None,
        )

    def pinned_locators(self) -> tuple[ArtifactLocator, ...]:
        cons = self.receipt.genesis_consumption_locator
        return tuple(loc for loc in (self.new_catalog_locator, cons, self.receipt_locator) if loc is not None)


@dataclass(frozen=True, slots=True)
class _IntentAttempt:
    plan: _CutPlan
    tx1_exc: Exception | None = None


@dataclass(frozen=True, slots=True)
class ReconcileReport:
    """Outcome of ``reconcile()``; it never mutates the ledger."""

    cell_ref: str
    head_digest: str
    head_epoch: int
    committed_cuts: int
    status: Literal["clean", "intent_pending"]
    open_cut_id: str | None = None
    objects_present: bool | None = None
    guidance: str = ""


class PublicationState(Enum):
    """Durable state of one cut's snapshot publication, as seen by ``observe_publication()``."""

    NOT_PINNED = "not_pinned"
    PINNED_OBJECT_ABSENT = "pinned_object_absent"
    PUBLISHED_VERIFIED = "published_verified"


_TO_PUBLICATION_STATE: Final[dict[ReadbackOutcome, PublicationState]] = {
    ReadbackOutcome.NOT_APPLIED: PublicationState.NOT_PINNED,
    ReadbackOutcome.PENDING: PublicationState.PINNED_OBJECT_ABSENT,
    ReadbackOutcome.APPLIED: PublicationState.PUBLISHED_VERIFIED,
}
_FROM_PUBLICATION_STATE: Final[dict[PublicationState, ReadbackOutcome]] = {
    pub: shared for shared, pub in _TO_PUBLICATION_STATE.items()
}


@dataclass(frozen=True, slots=True)
class PublicationObservation:
    """Outcome of ``observe_publication()``; it never writes to the ledger or the store."""

    cut_id: str
    state: PublicationState
    snapshot_locator: ArtifactLocator | None = None

    @property
    def outcome(self) -> ReadbackOutcome:
        """Shared read-only outcome corresponding to ``self.state``."""
        return _FROM_PUBLICATION_STATE[self.state]


def _describe(exc: BaseException) -> str:
    """Redacted description: driver and OS errors may embed connection details, so only their type is kept."""
    if isinstance(exc, ClosedValidationError):
        return f"{type(exc).__name__}: {exc}"
    return type(exc).__name__


class DurableCatalogTransactionService:
    """Cross-process, restart-safe catalog CAS with the ``GlobalDatasetCatalogService`` commit signature."""

    def __init__(
        self, ledger: CatalogLedger, store: CellObjectStorePort, initial_catalog_locator: ArtifactLocator, *,
        parquet_codec: ParquetLandingCodecPort | None = None, require_signed: bool = False,
        fault_hook: FaultHook | None = None, tx_event_recorder: TxEventRecorder | None = None,
    ) -> None:
        if not isinstance(ledger, CatalogLedger):
            raise ClosedValidationError("ledger: expected CatalogLedger")
        if tx_event_recorder is not None:
            ledger = ledger.with_event_recorder(tx_event_recorder)
        if not isinstance(store, CellObjectStorePort):
            raise ClosedValidationError("store: expected CellObjectStorePort")
        if type(require_signed) is not bool:
            raise ClosedValidationError("require_signed: expected bool")
        if fault_hook is not None and not callable(fault_hook):
            raise ClosedValidationError("fault_hook: expected callable or None")
        if not isinstance(initial_catalog_locator, ArtifactLocator) or initial_catalog_locator.artifact_type != DatasetCatalog.SCHEMA:
            raise ClosedValidationError("initial_catalog_locator: expected dataset_catalog locator")
        genesis = _load_p1(store, initial_catalog_locator, DatasetCatalog, field_name="initial_catalog_locator", require_signed=require_signed)
        if genesis.catalog_epoch != 0 or genesis.partition_heads:
            raise ClosedValidationError("initial_catalog_locator: genesis catalog must be the empty epoch-0 catalog")
        self._ledger, self._store, self._codec = ledger, store, parquet_codec
        self._require_signed, self._fault = require_signed, fault_hook or _no_fault
        self._cell_ref, self._genesis_digest = genesis.cell_ref, initial_catalog_locator.content_digest

    @property
    def cell_ref(self) -> str:
        return self._cell_ref

    # ------------------------------------------------------------------ genesis / head
    def install_genesis(self) -> bool:
        """Register this cell's epoch-0 catalog.  Same bytes again is a no-op; other bytes are rejected."""
        with self._ledger.transaction(write=True) as tx:
            created = tx.insert_cell(self._cell_ref, self._genesis_digest)
            cell = tx.get_cell(self._cell_ref, lock=True)
            self._require_cell(cell)
            if cell is not None:
                verify_tail(tx, cell)
        return created

    def _require_cell(self, cell: CellRow | None) -> CellRow:
        if cell is None:
            raise LedgerNotInstalled("catalog_ledger: genesis is not installed for this cell")
        if cell.genesis_digest != self._genesis_digest:
            raise LedgerError("catalog_ledger: installed genesis differs from the supplied genesis catalog")
        return cell

    def current_head(self) -> tuple[ArtifactLocator, DatasetCatalog]:
        """Return the durable ``(catalog_locator, DatasetCatalog)`` head, re-verified against the store."""
        cell = self._require_cell(self._ledger.read_cell(self._cell_ref))
        locator = ArtifactLocator.from_digest(DatasetCatalog.SCHEMA, cell.head_digest)
        catalog = _load_p1(self._store, locator, DatasetCatalog, field_name="ledger.head", require_signed=self._require_signed)
        if (catalog.cell_ref, catalog.catalog_epoch) != (cell.cell_ref, cell.head_epoch):
            raise LedgerTamperError("catalog_ledger: head object diverges from the ledger head row")
        return locator, catalog

    # ------------------------------------------------------------------ commit & cut readback
    def _read_cut_bundle(
        self, cut_id: str, request_digest: str | None = None,
    ) -> tuple[CutRow | None, tuple[CellRow | None, list[CutRow], dict[str, str]] | None]:
        with self._ledger.transaction(write=False) as tx:
            row = tx.get_cut(cut_id)
            if (
                row is not None
                and row.state == "committed"
                and row.cell_ref == self._cell_ref
                and (request_digest is None or row.request_digest == request_digest)
            ):
                snap = (tx.get_cell(self._cell_ref), tx.committed_cuts(self._cell_ref), tx.consumption(self._cell_ref))
                return row, snap
            return row, None

    def observe_cut(
        self, *, cut_id: str, request_digest: str, expected_intent: CutRow | None = None,
    ) -> ReadbackObservation[CutRow | CutResult | None]:
        """Classify a cut by ``cut_id`` and ``request_digest`` via one read-only check; never writes."""
        if type(cut_id) is not str or not cut_id:
            raise ClosedValidationError("cut_id: expected a non-empty string")
        if type(request_digest) is not str or not request_digest:
            raise ClosedValidationError("request_digest: expected a non-empty string")
        return observe_once(
            lambda: self._read_cut_bundle(cut_id, request_digest),
            lambda bundle: self._classify_cut_bundle(bundle, request_digest, expected_intent),
        )

    def _classify_cut_bundle(
        self,
        bundle: tuple[CutRow | None, tuple[CellRow | None, list[CutRow], dict[str, str]] | None],
        request_digest: str,
        expected_intent: CutRow | None,
    ) -> ReadbackObservation[CutRow | CutResult | None]:
        row, snapshot = bundle
        if row is None:
            return ReadbackObservation(ReadbackOutcome.NOT_APPLIED, None)
        if row.request_digest != request_digest or row.state == "abandoned":
            return ReadbackObservation(ReadbackOutcome.DIVERGENT, row)
        if row.state == "intent":
            if row.cell_ref != self._cell_ref:
                raise LedgerTamperError("catalog_ledger: intent cut belongs to another cell")
            if expected_intent is not None and row != expected_intent:
                return ReadbackObservation(ReadbackOutcome.DIVERGENT, row)
            return ReadbackObservation(ReadbackOutcome.PENDING, row)
        if row.state == "committed":
            return ReadbackObservation(ReadbackOutcome.APPLIED, self._verified_committed_cut(row, snapshot))
        raise LedgerTamperError("catalog_ledger: unexpected cut state")

    def _observe_cut_after_failure(
        self, cut_id: str, request_digest: str, exc: BaseException, *, expected_intent: CutRow | None = None,
    ) -> ReadbackObservation[CutRow | CutResult | None]:
        def read_or_pending() -> tuple[CutRow | None, tuple[CellRow | None, list[CutRow], dict[str, str]] | None]:
            try:
                return self._read_cut_bundle(cut_id, request_digest)
            except Exception:  # noqa: BLE001 - redact driver/OS readback failure behind AmbiguousCutPending
                raise AmbiguousCutPending(
                    f"dataset_catalog_cas: cut {cut_id} outcome unknown ({_describe(exc)}) and the ledger is "
                    "unreadable; restore the ledger, then run reconcile()"
                ) from None

        return observe_once(
            read_or_pending,
            lambda bundle: self._classify_cut_bundle(bundle, request_digest, expected_intent),
        )

    def commit_partition_cut(
        self, *, cut_id: str, cas_linearization_id: str, committed_at_utc: str,
        expected_old_catalog_locator: ArtifactLocator, expected_old_catalog_epoch: int,
        generation_manifest_locator: ArtifactLocator, new_catalog_id: str,
        genesis_record_locator: ArtifactLocator | None = None, consumption_integrity: P1Integrity | None = None,
        catalog_integrity: P1Integrity | None = None, receipt_integrity: P1Integrity | None = None,
    ) -> CutResult:
        """Durably and atomically verify and commit a single-partition global catalog CAS cut."""
        request = CutRequest(
            cut_id, cas_linearization_id, committed_at_utc, expected_old_catalog_locator, expected_old_catalog_epoch,
            generation_manifest_locator, new_catalog_id, genesis_record_locator, consumption_integrity,
            catalog_integrity, receipt_integrity,
        ).validated()
        digest = request.digest()
        entry = self.observe_cut(cut_id=request.cut_id, request_digest=digest)
        if entry.outcome is ReadbackOutcome.APPLIED:
            return entry.evidence  # type: ignore[return-value]
        if entry.outcome is ReadbackOutcome.NOT_APPLIED:
            # An intent pinned before the recorder was bound must stay completable; its event uses a safe reference.
            self._ledger.require_recordable_ref(request.cut_id)
        prep = self._plan_and_attempt_intent(request, digest)
        if not isinstance(prep, _IntentAttempt):
            return prep
        plan, tx1_exc = prep.plan, prep.tx1_exc
        if tx1_exc is not None:
            resumed = self._resolve_tx1_uncertain(plan, tx1_exc)
            if resumed is not None:
                return resumed
        self._fault("after_intent")
        try:
            self._write_objects(plan)
            self._commit_head(plan)
        except Exception as exc:  # noqa: BLE001 - every failure after the intent is resolved against the ledger
            return self._resolve(plan, exc)
        return plan.result()

    def _plan_and_attempt_intent(
        self, request: CutRequest, digest: str,
    ) -> _IntentAttempt | CutResult:
        try:
            plan = self._plan(request, digest)
            self._fault("after_dry_run")
            try:
                self._intent_transaction(plan)
            except LedgerError:
                raise
            except Exception as exc:  # noqa: BLE001 - unknown tx1 outcome: confirm once outside the race catch
                return _IntentAttempt(plan, exc)
        except ClosedValidationError:
            # Another process may have completed the exact cut since our first read.
            obs = self.observe_cut(cut_id=request.cut_id, request_digest=digest)
            if obs.outcome is ReadbackOutcome.APPLIED:
                return obs.evidence  # type: ignore[return-value]
            raise
        return _IntentAttempt(plan)

    def _resolve_tx1_uncertain(self, plan: _CutPlan, exc: BaseException) -> CutResult | None:
        obs = self._observe_cut_after_failure(
            plan.request.cut_id, plan.request_digest, exc, expected_intent=plan.intent_row(),
        )
        if obs.outcome is ReadbackOutcome.PENDING:
            return None
        if obs.outcome is ReadbackOutcome.APPLIED:
            return obs.evidence  # type: ignore[return-value]
        raise LedgerError(
            f"dataset_catalog_cas: cut {plan.request.cut_id} was not recorded ({_describe(exc)}); safe to retry"
        ) from None

    def _verified_committed_cut(
        self, row: CutRow, snapshot: tuple[CellRow | None, list[CutRow], dict[str, str]] | None = None,
    ) -> CutResult:
        if row.cell_ref != self._cell_ref:
            raise LedgerTamperError("catalog_ledger: committed cut belongs to another cell")
        if snapshot is None:
            cell, cuts, consumption, _ = self._ledger.snapshot(self._cell_ref)
        else:
            cell, cuts, consumption = snapshot
        verify_cell_chain(self._require_cell(cell), cuts, consumption)
        if row not in cuts:
            raise LedgerTamperError("catalog_ledger: committed cut missing from verified chain")
        return self._verify_cut_objects(row, _SnapshotMemo())

    def _plan(self, request: CutRequest, digest: str) -> _CutPlan:
        cell = self._require_cell(self._ledger.read_cell(self._cell_ref))
        head_loc = ArtifactLocator.from_digest(DatasetCatalog.SCHEMA, cell.head_digest)
        burned = self._ledger.burned_genesis(exclude_cut_id=request.cut_id)
        staging = StagingCellObjectStore(self._store)
        real = GlobalDatasetCatalogService(
            staging, head_loc, parquet_codec=self._codec, consumed_genesis_digests=set(burned),
            require_signed=self._require_signed,
        )
        if real.current_head()[1].catalog_epoch != cell.head_epoch:
            raise LedgerTamperError("catalog_ledger: head object epoch diverges from the ledger head row")
        catalog, cat_loc, receipt, receipt_loc = real.commit_partition_cut(**request.kwargs())
        return _CutPlan(request, digest, cell, catalog, cat_loc, receipt, receipt_loc, staging.staged)

    def _intent_transaction(self, plan: _CutPlan) -> None:
        intent = plan.intent_row()
        with self._ledger.transaction(write=True) as tx:
            cell = self._require_cell(tx.get_cell(self._cell_ref, lock=True))
            verify_tail(tx, cell)
            if (cell.head_digest, cell.head_version) != (plan.cell.head_digest, plan.cell.head_version):
                raise CasConflict(f"{_ERR_STALE} (head moved since planning)")
            existing = tx.get_cut(intent.cut_id)
            if existing is not None:
                if existing == intent:
                    return
                raise LedgerError("dataset_catalog_cas: duplicate cut_id or cas_linearization_id")
            self._claim_ids(tx, intent)
            if not tx.insert_cut(intent):
                raise LedgerError("dataset_catalog_cas: intent rejected by ledger constraints")

    def _claim_ids(self, tx: Any, intent: CutRow) -> None:
        others = tx.conflicting_cuts(intent)
        if others:
            if intent.genesis_digest is not None and any(o.genesis_digest == intent.genesis_digest for o in others):
                raise LedgerError("dataset_catalog_cas: genesis record is single-use and already reserved or consumed")
            raise LedgerError("dataset_catalog_cas: duplicate cut_id or cas_linearization_id")
        pending = tx.open_intent(intent.cell_ref)
        if pending is not None:
            raise CasConflict(f"dataset_catalog_cas: open intent {pending.cut_id!r} pins this cell (pending cut)")

    def _write_objects(self, plan: _CutPlan) -> None:
        for index, put in enumerate(plan.staged, start=1):
            put.apply(self._store)
            self._fault(f"after_object_{index}")
        self._fault("after_objects")

    def _verify_readback(self, plan: _CutPlan) -> None:
        for locator in plan.pinned_locators():
            if not self._store.has_object(locator.object_ref):
                raise LedgerError("dataset_catalog_cas: pinned cut object missing from the durable store")
            raw = self._store.get_json_artifact(locator)
            if ArtifactLocator.for_canonical_bytes(locator.artifact_type, canonicalize_jcs(raw)) != locator:
                raise LedgerError("dataset_catalog_cas: stored cut object digest differs from the pinned digest")

    def _commit_head(self, plan: _CutPlan) -> None:
        self._fault("before_tx2")
        self._verify_readback(plan)
        intent = plan.intent_row()
        with self._ledger.transaction(write=True) as tx:
            cell = self._require_cell(tx.get_cell(self._cell_ref, lock=True))
            verify_tail(tx, cell)
            cut = tx.get_cut(intent.cut_id)
            if cut is not None and cut.state == "committed" and cut.request_digest == plan.request_digest:
                return
            if cut != intent:
                raise LedgerError("dataset_catalog_cas: pinned intent is no longer open")
            if (cell.head_digest, cell.head_version) != (intent.old_digest, plan.cell.head_version):
                raise CasConflict(f"{_ERR_STALE} (head moved while intent open)")
            chain = next_chain(cell.chain_digest, replace(intent, state="committed"))
            if not tx.cas_head(cell, intent.new_digest, intent.new_epoch, chain):
                raise CasConflict(f"{_ERR_STALE} (head compare-and-swap lost)")
            if intent.genesis_digest is not None and not tx.insert_consumption(intent.genesis_digest, cell.cell_ref, intent.cut_id):
                raise LedgerError("dataset_catalog_cas: genesis record is single-use and already reserved or consumed")
            if not tx.mark_committed(intent.cut_id, chain):
                raise LedgerError("dataset_catalog_cas: intent could not be marked committed")
            tx.record_event("catalog_cut_committed", intent.cut_id, plan.request.committed_at_utc)
            self._fault("tx2_before_commit")
        self._fault("after_commit")

    def _resolve(self, plan: _CutPlan, exc: BaseException) -> CutResult:
        obs = self._observe_cut_after_failure(
            plan.request.cut_id, plan.request_digest, exc, expected_intent=plan.intent_row(),
        )
        if obs.outcome is ReadbackOutcome.APPLIED:
            return obs.evidence  # type: ignore[return-value]
        if obs.outcome is ReadbackOutcome.PENDING:
            raise AmbiguousCutPending(
                f"dataset_catalog_cas: cut {plan.request.cut_id} is pending ({_describe(exc)}); retry with identical cut "
                "bytes or abandon it after reconcile()"
            ) from None
        raise LedgerError(f"dataset_catalog_cas: cut {plan.request.cut_id} failed ({_describe(exc)})") from None

    # ------------------------------------------------------------------ snapshot publication
    def _publication_cut(self, cut_id: str) -> tuple[CutRow, CutResult]:
        if type(cut_id) is not str or not cut_id:
            raise ClosedValidationError("publication.cut_id: expected a non-empty string")
        cut, snapshot = self._read_cut_bundle(cut_id)
        if cut is None or cut.state != "committed":
            raise LedgerError("catalog_ledger: snapshot publication requires a committed cut")
        return cut, self._verified_committed_cut(cut, snapshot)

    def publish_dataset_snapshot(
        self, *, cut_id: str, snapshot_id: str, created_at: str, integrity: P1Integrity | None = None,
    ) -> tuple[DatasetSnapshot, ArtifactLocator]:
        """Pin one immutable publication for a committed cut. Identical calls converge after restart."""
        cut, (catalog, catalog_loc, _, receipt_loc) = self._publication_cut(cut_id)
        snapshot = DatasetSnapshot(
            snapshot_id, catalog.catalog_epoch, catalog_loc, receipt_loc, created_at, catalog.partition_heads,
            integrity=integrity,
        )
        snapshot = DatasetSnapshot.from_dict(snapshot.to_dict(), require_signed=self._require_signed)
        request = PublicationRow(canonicalize_jcs(snapshot.to_dict()).decode("utf-8"), snapshot.locator().content_digest)
        try:
            self._ledger.pin_publication(cut, request)
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - the pin transaction may have lost its commit acknowledgement
            raise PublicationPending(
                f"catalog_ledger: publication pin unconfirmed ({_describe(exc)}); check by cut_id",
                cut_id=cut.cut_id, stage="pin",
            ) from None
        self._fault("after_publication_pin")
        return self._ensure_snapshot(cut.cut_id, request, snapshot)

    def resume_dataset_snapshot(self, *, cut_id: str) -> tuple[DatasetSnapshot, ArtifactLocator]:
        """Recover by cut id alone. Never substitute the current head, timestamp or signing material."""
        verified = self._publication_cut(cut_id)[1]
        request = self._ledger.read_publication(cut_id)
        return self._ensure_snapshot(cut_id, request, self._pinned_snapshot(request, verified))

    def observe_publication(self, *, cut_id: str) -> PublicationObservation:
        """Classify a committed cut's publication. Read-only: no pin, write, CAS or abandonment."""
        def read() -> tuple[CutResult, PublicationRow | None]:
            verified = self._publication_cut(cut_id)[1]
            return verified, self._ledger.find_publication(cut_id)

        def classify(data: tuple[CutResult, PublicationRow | None]) -> ReadbackObservation[ArtifactLocator | None]:
            verified, request = data
            if request is None:
                return ReadbackObservation(ReadbackOutcome.NOT_APPLIED, None)
            loc = self._pinned_snapshot(request, verified).locator()
            if not self._store.has_object(loc.object_ref):
                return ReadbackObservation(ReadbackOutcome.PENDING, loc)
            self._stored_snapshot(loc)
            return ReadbackObservation(ReadbackOutcome.APPLIED, loc)

        obs = observe_once(read, classify)
        return PublicationObservation(cut_id, _TO_PUBLICATION_STATE[obs.outcome], obs.evidence)

    def _pinned_snapshot(self, request: PublicationRow, verified: CutResult) -> DatasetSnapshot:
        catalog, catalog_loc, _, receipt_loc = verified
        snapshot = DatasetSnapshot.from_dict(
            loads_strict_json(request.snapshot_json), require_signed=self._require_signed,
        )
        if (
            snapshot.locator().content_digest != request.object_digest
            or canonicalize_jcs(snapshot.to_dict()) != request.snapshot_json.encode("utf-8")
            or snapshot.catalog_cut_receipt_locator != receipt_loc or snapshot.dataset_catalog_locator != catalog_loc
            or snapshot.catalog_epoch != catalog.catalog_epoch or snapshot.partition_heads != catalog.partition_heads
        ):
            raise LedgerTamperError("catalog_ledger: pinned snapshot does not match the verified cut or object digest")
        return snapshot

    def _stored_snapshot(self, loc: ArtifactLocator) -> DatasetSnapshot:
        return _load_p1(self._store, loc, DatasetSnapshot, field_name="ledger.snapshot", require_signed=self._require_signed)

    def _ensure_snapshot(
        self, cut_id: str, request: PublicationRow, snapshot: DatasetSnapshot,
    ) -> tuple[DatasetSnapshot, ArtifactLocator]:
        loc = snapshot.locator()
        try:
            if not self._store.has_object(loc.object_ref):
                if self._store.put_json_artifact(DatasetSnapshot.SCHEMA, snapshot.to_dict()) != loc:
                    raise LedgerTamperError("catalog_ledger: unexpected snapshot locator on write")
                self._fault("after_snapshot_put")
            # A previous write may have succeeded even if the client never received its acknowledgement.
            stored = self._stored_snapshot(loc)
        except Exception as exc:  # noqa: BLE001 - filesystem errors may be wrapped after an atomic link
            if isinstance(exc, ClosedValidationError) and not isinstance(exc.__cause__, OSError):
                raise  # integrity mismatch, not an ambiguous I/O failure
            error = type(exc.__cause__ if isinstance(exc, ClosedValidationError) else exc).__name__
            raise PublicationPending(
                f"catalog_ledger: publication unconfirmed ({error}); resume by cut_id", cut_id=cut_id, stage="object",
            ) from None
        self._confirm_object(cut_id, request)
        return stored, loc

    def _confirm_object(self, cut_id: str, request: PublicationRow) -> None:
        """Record the verified object. On failure the object stays stored and resuming confirms it once."""
        try:
            self._ledger.confirm_publication(cut_id, request)
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - the confirmation may have lost its commit acknowledgement
            raise PublicationPending(
                f"catalog_ledger: object confirmation unconfirmed ({_describe(exc)}); resume by cut_id",
                cut_id=cut_id, stage="object",
            ) from None

    # ------------------------------------------------------------------ restart / recovery
    def verify_ledger(self) -> int:
        """Replay the hash chain and re-verify every committed cut against the store; returns the cut count."""
        return self._verified_snapshot()[1]

    def _verified_snapshot(self) -> tuple[CellRow, int, CutRow | None]:
        cell, cuts, consumption, open_cut = self._ledger.snapshot(self._cell_ref)
        cell = self._require_cell(cell)
        verify_cell_chain(cell, cuts, consumption)
        if not cuts:
            self.current_head()
        memo = _SnapshotMemo()
        for cut in cuts:
            self._verify_cut_objects(cut, memo, historical=cut.new_epoch != cell.head_epoch)
        return cell, len(cuts), open_cut

    def _verify_cut_objects(self, cut: CutRow, memo: _SnapshotMemo, *, historical: bool = False) -> CutResult:
        loc = ArtifactLocator.from_digest(DatasetCatalogCutReceipt.SCHEMA, cut.receipt_digest)
        receipt = _load_p1(self._store, loc, DatasetCatalogCutReceipt, field_name="ledger.receipt", require_signed=self._require_signed)
        got = (
            receipt.cut_id, receipt.cas_linearization_id, receipt.old_catalog_digest, receipt.new_catalog_digest,
            receipt.old_catalog_epoch, receipt.new_catalog_epoch, receipt.cell_ref,
            receipt.genesis_record_digest, receipt.cas_request_projection.generation_manifest_locator.content_digest,
        )
        expected = (
            cut.cut_id, cut.linearization_id, cut.old_digest, cut.new_digest, cut.old_epoch, cut.new_epoch,
            cut.cell_ref, cut.genesis_digest, cut.generation_digest,
        )
        if got != expected:
            raise LedgerTamperError(f"catalog_ledger: stored receipt diverges from committed cut {cut.cut_id!r}")
        # Walk the full receipt lineage once at the snapshot head. Historical
        # cuts still need their own generation checked if it was superseded.
        if historical:
            _, catalog, generation, _ = _verify_single_cut_step(
                receipt, store=self._store, require_signed=self._require_signed,
            )
            if self._codec is None:
                _verify_generation_for_cas(
                    generation, store=self._store, parquet_codec=None, require_signed=self._require_signed,
                    cur_memo=memo.curations,
                )
            else:
                _verify_generation_manifest_memo(
                    generation, store=self._store, parquet_codec=self._codec, require_signed=self._require_signed,
                    memo=memo.rows, visiting=frozenset(), cur_memo=memo.curations,
                )
        else:
            _, catalog, _ = _verify_cut_receipt_metadata(
                receipt, store=self._store, require_signed=self._require_signed,
            )
            _verify_catalog_heads(
                catalog, store=self._store, parquet_codec=self._codec, require_signed=self._require_signed,
                memo=memo.rows, cur_memo=memo.curations,
            )
        return catalog, receipt.new_catalog_locator, receipt, loc

    def reconcile(self) -> ReconcileReport:
        """Restart reconciliation.  Read-only: verifies the chain and objects and classifies the open intent."""
        cell, count, open_cut = self._verified_snapshot()
        if open_cut is None:
            return ReconcileReport(cell.cell_ref, cell.head_digest, cell.head_epoch, count, "clean")
        if open_cut.new_digest == cell.head_digest or (cell.head_digest, cell.head_epoch) != (open_cut.old_digest, open_cut.old_epoch):
            raise LedgerTamperError("catalog_ledger: open intent is inconsistent with the head; refusing to guess")
        present = all(
            self._store.has_object(f"cell-object:{digest}") for digest in (open_cut.new_digest, open_cut.receipt_digest)
        )
        return ReconcileReport(
            cell.cell_ref, cell.head_digest, cell.head_epoch, count, "intent_pending", open_cut.cut_id, present,
            "retry commit_partition_cut with the identical arguments, or abandon_open_intent(...) "
            "(abandoning permanently burns the cut id, linearization id and genesis record)",
        )

    def abandon_open_intent(self, *, cut_id: str, acknowledge_burn: bool) -> None:
        """Release the cell's open intent.  Burns its cut id, linearization id, receipt digest and genesis record."""
        if acknowledge_burn is not True:
            raise LedgerError("dataset_catalog_cas: abandoning permanently burns ids; pass acknowledge_burn=True")
        with self._ledger.transaction(write=True) as tx:
            cell = self._require_cell(tx.get_cell(self._cell_ref, lock=True))
            verify_tail(tx, cell)
            cut = tx.get_cut(cut_id)
            if cut is None or cut.cell_ref != cell.cell_ref or cut.state != "intent":
                raise LedgerError("dataset_catalog_cas: no open intent with this cut_id (committed cuts cannot be abandoned)")
            if (cell.head_digest, cell.head_epoch) != (cut.old_digest, cut.old_epoch):
                raise LedgerTamperError("catalog_ledger: open intent is inconsistent with the head; refusing to abandon")
            if not tx.mark_abandoned(cut_id):
                raise LedgerError("dataset_catalog_cas: intent could not be abandoned")


def build_durable_catalog_service(
    *, ledger: CatalogLedger | None, store: CellObjectStorePort | None, initial_catalog_locator: ArtifactLocator | None,
    parquet_codec: ParquetLandingCodecPort | None = None, require_signed: bool = False,
    fault_hook: FaultHook | None = None, tx_event_recorder: TxEventRecorder | None = None,
) -> DurableCatalogTransactionService | _NotInstalled:
    """Return the service, or ``NOT_INSTALLED`` when a port, the schema or the genesis is missing.

    There is deliberately no fallback to an in-memory service or a local adapter.
    """
    if ledger is None or store is None or initial_catalog_locator is None:
        return NOT_INSTALLED
    if isinstance(ledger, CatalogLedger) and not ledger.schema_installed():
        return NOT_INSTALLED
    service = DurableCatalogTransactionService(
        ledger, store, initial_catalog_locator, parquet_codec=parquet_codec, require_signed=require_signed,
        fault_hook=fault_hook, tx_event_recorder=tx_event_recorder,
    )
    if ledger.read_cell(service.cell_ref) is None:
        return NOT_INSTALLED
    return service


__all__ = [
    "CutRequest", "DurableCatalogTransactionService", "NOT_INSTALLED", "PublicationObservation", "PublicationState",
    "ReconcileReport", "build_durable_catalog_service",
]
