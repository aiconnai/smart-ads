"""Migration run context, Gate-2 evidence and registry epochs behind a full 7B verification (NON-PRODUCTION).

``check_run_context`` resolves the run context and the Gate-2 receipt, authority policy and protected merge evidence
it derives from (ADR-0001 section 12.2). Each is signature-verified, grant-checked and compared with the others, and
the merge evidence must show what Gate 2 approved: every CI check passed, every review approves the exact reviewed
head and one of them comes from a principal the authority policy designates.

The documents may name an older registry snapshot than the trusted one. ``check_registry_chain`` then orders all the
named snapshots and the trusted one by epoch: one trust anchor, one snapshot per epoch, issuance never going back,
and every step carrying each key and grant of the step before forward unchanged.

This module imports nothing from ``cert7b_external_verify``, which builds on it. ``effect_authorized`` stays ``False``.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
import re
from typing import Any, Final, Protocol

from smart_ads.application.predecessor_validators import (
    _GATE2_POLICY_CORE_KEYS,
    _MERGE_EV_CORE_KEYS,
    _branch_matches_ref,
    _load_verified_p1_dict,
    _validate_ci_and_review_lists,
    verify_stored_migration_run_context,
)
from smart_ads.contracts.effects import _safe_int, _strict_id
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json, sort_utf8_strings
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    parse_timestamp_utc_micros,
    require_exact_keys,
    validate_hex40,
    validate_sha256_prefixed,
)
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort
import tools.governance.p1 as gov_p1
from tools.governance.decomposition_governance import _continues

KEY_REGISTRY_SCHEMA: Final[str] = "smart_ads/key_authorization_registry/v1"
RUN_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
GATE2_RECEIPT_SCHEMA: Final[str] = "smart_ads/gate2_approval_receipt/v1"
GATE2_POLICY_SCHEMA: Final[str] = "smart_ads/gate2_authority_policy/v1"
MERGE_SCHEMA: Final[str] = "smart_ads/protected_merge_evidence/v1"
_GATE2_RECEIPT_KEYS: Final[frozenset[str]] = frozenset(
    "$schema approved_adr_git_identity legacy_source_identity protected_merge_evidence_locator protected_merge_sha"
    " gate2_authority_policy_locator approval_status approver_principal_ref approved_at_utc".split())
# Entry members of the merge evidence committed under docs/governance, which say more than the contract form
# ``{check, status}`` / ``{reviewer, reviewed_head_sha, state}`` that ``_validate_ci_and_review_lists`` accepts.
_RECORDED_CI_KEYS: Final[frozenset[str]] = frozenset("check_run_id completed_at head_sha name result".split())
_RECORDED_REVIEW_KEYS: Final[frozenset[str]] = frozenset("evidence_path evidence_sha256 method reviewer sha verdict".split())
_RECORDED_APPROVAL: Final[re.Pattern[str]] = re.compile(r"APPROVE 0 blocking / (?:0|[1-9][0-9]*) non-blocking")
_PREDECESSOR: Final[str] = "predecessor_key_registry"


class External7BVerificationError(ClosedValidationError):
    """Full 7B verification failed closed at a named stage."""


class RegistryGrants(Protocol):
    """Grant checks under one registry snapshot (``cert7b_external_verify._GrantChecks``)."""

    registry: Mapping[str, Any]
    trusted: ArtifactLocator

    def under(self, registry: Mapping[str, Any], loc: ArtifactLocator) -> RegistryGrants: ...

    def check_resolved(self, envelope: Mapping[str, Any]) -> None: ...


def raw_doc(store: CellObjectStorePort, loc: ArtifactLocator, label: str) -> dict[str, Any]:
    doc = store.get_json_artifact(loc)
    if not isinstance(doc, Mapping) or ArtifactLocator.for_canonical_bytes(loc.artifact_type, canonicalize_jcs(doc)) != loc:
        raise External7BVerificationError(f"{label}: Layer-3 digest mismatch against locator")
    return dict(doc)


def envelope_time(envelope: Mapping[str, Any], time_field: str, label: str) -> int:
    return parse_timestamp_utc_micros(envelope[time_field], field_name=f"{label}.{time_field}", allow_whole_seconds=True)


def load_trusted_registry(
    store: CellObjectStorePort, loc: ArtifactLocator, *, anchor_check: Callable[[Mapping[str, Any]], None] | None = None,
    label: str = "trusted_key_registry",
) -> dict[str, Any]:
    """Load the pinned registry snapshot: trusted by its content-addressed locator, plus the optional anchor signature check."""
    doc = raw_doc(store, loc, label)
    if doc.get("$schema") != KEY_REGISTRY_SCHEMA or not isinstance(doc.get("entries"), list):
        raise External7BVerificationError(f"{label}: expected key_authorization_registry/v1 with entries")
    if anchor_check is not None:
        try:
            anchor_check(doc)
        except Exception:  # noqa: BLE001 - never leak anchor verifier internals, whatever the exception type
            raise External7BVerificationError(f"{label}: trust anchor check failed") from None
    return doc


def check_registry_chain(predecessors: Collection[Mapping[str, Any]], tip: Mapping[str, Any]) -> None:
    """All ``predecessors`` and the trusted ``tip`` form one continuous history in epoch order.

    Epochs nothing refers to may be missing: the evidence names only the snapshots it was signed under.
    """
    anchor = (tip.get("trust_anchor_id"), tip["integrity"].get("key_id"))
    for doc in predecessors:
        if any(type(value) is not str for value in anchor) or (doc.get("trust_anchor_id"), doc["integrity"].get("key_id")) != anchor:
            raise External7BVerificationError(f"{_PREDECESSOR}: trust anchor differs from the trusted key registry")
        epochs = (doc.get("epoch"), tip.get("epoch"))
        if any(type(epoch) is not int for epoch in epochs) or not 1 <= epochs[0] < epochs[1]:
            raise External7BVerificationError(f"{_PREDECESSOR}: epoch must be lower than the trusted key registry epoch")
    chain = [*sorted(predecessors, key=lambda doc: doc["epoch"]), tip]
    for snap in chain:
        seen_kids: set[str] = set()
        for entry in snap.get("entries", ()):
            kid = entry.get("key_id") if isinstance(entry, Mapping) else None
            if type(kid) is not str or not kid or kid in seen_kids:
                raise External7BVerificationError(
                    f"{_PREDECESSOR}: duplicate or malformed key_id; keys or grants are not carried forward unchanged"
                )
            seen_kids.add(kid)
    for older, newer in zip(chain, chain[1:], strict=False):
        successor = "the trusted key registry" if newer is tip else "the next referenced epoch"
        if older["epoch"] == newer["epoch"]:
            raise External7BVerificationError(f"{_PREDECESSOR}: two distinct snapshots share epoch {older['epoch']}")
        if envelope_time(older, "issued_at_utc", _PREDECESSOR) > envelope_time(newer, "issued_at_utc", "key_registry"):
            raise External7BVerificationError(f"{_PREDECESSOR}: issued after {successor}")
        try:
            _continues(dict(older), dict(newer))
        except (AttributeError, KeyError, TypeError, ValueError):
            raise External7BVerificationError(
                f"{_PREDECESSOR}: keys or grants are not carried forward unchanged into {successor}") from None


class RunLineage(P1SignatureVerifierPort):
    """Loads the run context and its Gate-2 predecessors, each verified under the registry snapshot it names.

    That is the trusted snapshot (injected verifier) or a valid predecessor of it. An injected verifier may be
    pinned to the trusted snapshot, so signatures under a predecessor are verified here, with the key bytes the
    anchor-signed predecessor lists.
    """

    def __init__(self, store: CellObjectStorePort, verifier: P1SignatureVerifierPort, grants: RegistryGrants,
                 anchor_check: Callable[[Mapping[str, Any]], None] | None) -> None:
        self._store, self._verifier, self._anchor_check, self._tip = store, verifier, anchor_check, grants
        self._predecessors: dict[ArtifactLocator, RegistryGrants] = {}

    @property
    def observed_epochs(self) -> list[int]:
        return sorted(grants.registry["epoch"] for grants in (*self._predecessors.values(), self._tip))

    def _grants_for(self, envelope: Mapping[str, Any]) -> RegistryGrants:
        loc = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True).key_registry_snapshot_locator
        if loc == self._tip.trusted:
            return self._tip
        if loc not in self._predecessors:
            if self._anchor_check is None:
                raise External7BVerificationError(f"{_PREDECESSOR}: registry_anchor_check is required to trust it")
            old = load_trusted_registry(self._store, loc, anchor_check=self._anchor_check, label=_PREDECESSOR)
            # Every snapshot named so far, not only this one: each alone may agree with the tip and still contradict another.
            check_registry_chain([*(grants.registry for grants in self._predecessors.values()), old], self._tip.registry)
            self._predecessors[loc] = self._tip.under(old, loc)
        return self._predecessors[loc]

    def signer_entry(self, envelope: Mapping[str, Any]) -> Mapping[str, Any]:
        matches = [e for e in self._grants_for(envelope).registry["entries"] if e.get("key_id") == envelope["integrity"]["key_id"]]
        if len(matches) != 1:
            raise External7BVerificationError(f"{envelope['$schema']}: signer must match exactly one key registry entry")
        return matches[0]

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        if self._grants_for(envelope) is self._tip:
            self._verifier.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
            return
        try:
            raw32 = gov_p1.decode_public_key_entry(dict(self.signer_entry(envelope)), "registry_entry")
            gov_p1.verify_envelope(loads_strict_json(canonicalize_jcs(dict(envelope))), domain_prefix, raw32)
        except External7BVerificationError:
            raise
        except (KeyError, TypeError, ValueError):
            raise External7BVerificationError(f"{envelope['$schema']}: Ed25519 P1 signature verification failed") from None

    def load_run(self, loc: ArtifactLocator) -> dict[str, Any]:
        run = verify_stored_migration_run_context(self._store, loc, signature_verifier=self)
        self._grants_for(run).check_resolved(run)
        return run

    def load(self, raw_loc: object, schema: str, core_keys: frozenset[str]) -> dict[str, Any]:
        doc = _load_verified_p1_dict(self._store, ArtifactLocator.from_dict(raw_loc, expected_type=schema), expected_schema=schema,
                                     core_keys=core_keys, signature_verifier=self, require_signed=True, label=schema.split("/")[1])
        self._grants_for(doc).check_resolved(doc)
        return doc


def _require(holds: bool, member: str, reason: str) -> None:
    if not holds:
        raise External7BVerificationError(f"gate2_lineage.{member}: {reason}")


def _has_entries(raw: object, keys: frozenset[str]) -> bool:
    return type(raw) is list and bool(raw) and all(isinstance(entry, Mapping) and set(entry) == keys for entry in raw)


def _contract_form(ci: object, reviews: object, head: str, approved_us: int) -> tuple[object, object]:
    """CI results and reviews as ``_validate_ci_and_review_lists`` reads them.

    The recorded form is translated after checking the members the contract form has no place for. Anything else,
    a mix of both forms included, is returned untouched for that closed validator to judge.
    """
    if not (_has_entries(ci, _RECORDED_CI_KEYS) and _has_entries(reviews, _RECORDED_REVIEW_KEYS)):
        return ci, reviews
    for idx, entry in enumerate(ci):
        member = f"required_ci_results[{idx}]"
        _safe_int(entry["check_run_id"], field_name=f"{member}.check_run_id", minimum=1)
        _require(entry["head_sha"] == head, member, "CI ran on another commit than the reviewed head")
        _require(envelope_time(entry, "completed_at", member) <= approved_us, member, "CI completed after the Gate-2 approval")
    for idx, entry in enumerate(reviews):
        member = f"exact_head_review_evidence[{idx}]"
        for name in ("method", "evidence_path"):
            _strict_id(entry[name], field_name=f"{member}.{name}")
        validate_sha256_prefixed(entry["evidence_sha256"], field_name=f"{member}.evidence_sha256")
        _require(type(entry["verdict"]) is str and _RECORDED_APPROVAL.fullmatch(entry["verdict"]) is not None, member,
                 "verdict is not an approval without blocking findings")
    return ([{"check": entry["name"], "status": entry["result"]} for entry in ci],
            [{"reviewer": entry["reviewer"], "reviewed_head_sha": entry["sha"], "state": "APPROVED"} for entry in reviews])


def _check_gate2_semantics(policy: Mapping[str, Any], merge: Mapping[str, Any], approved_us: int) -> None:
    """The policy is well formed and the merged change passed its CI and a designated review of the exact head."""
    principals = policy["designated_principals"]
    ordered = sort_utf8_strings(principals, field_name="policy.designated_principals",
                                validator=lambda s: _strict_id(s, field_name="policy.designated_principals[]"))
    _require(tuple(principals) == ordered, "designated_principals", "must be sorted and unique")
    validate_sha256_prefixed(policy["ci_review_policy_digest"], field_name="policy.ci_review_policy_digest")
    require_exact_keys(merge["branch_protection_policy"], frozenset({"locator", "digest"}), label="branch_protection_policy")
    _safe_int(merge["pr_number"], field_name="protected_merge_evidence.pr_number", minimum=1)
    head = validate_hex40(merge["reviewed_head_sha"], field_name="protected_merge_evidence.reviewed_head_sha")
    _require(head != merge["protected_merge_sha"], "protected_merge_sha", "names the pull request head, not its protected merge")
    ci, reviews = _contract_form(merge["required_ci_results"], merge["exact_head_review_evidence"], head, approved_us)
    _validate_ci_and_review_lists(ci, reviews, expected_reviewed_head_sha=head)
    _require(any(review["reviewer"] in principals for review in reviews), "exact_head_review_evidence",
             "no approving reviewer is a designated principal of the authority policy")


def check_run_context(lineage: RunLineage, run_loc: ArtifactLocator) -> None:
    """Run context -> Gate-2 receipt -> authority policy and protected merge evidence (ADR-0001 section 12.2)."""
    run = lineage.load_run(run_loc)
    receipt = lineage.load(run["gate2_receipt_locator"], GATE2_RECEIPT_SCHEMA, _GATE2_RECEIPT_KEYS)
    policy = lineage.load(receipt["gate2_authority_policy_locator"], GATE2_POLICY_SCHEMA, _GATE2_POLICY_CORE_KEYS)
    merge = lineage.load(receipt["protected_merge_evidence_locator"], MERGE_SCHEMA, _MERGE_EV_CORE_KEYS)
    adr, approver, principals = run["approved_adr_git_identity"], receipt["approver_principal_ref"], policy["designated_principals"]
    applied = merge["branch_protection_policy"]
    approved_us, created_us = envelope_time(receipt, "approved_at_utc", "gate2"), envelope_time(run, "created_at_utc", "run")
    links = {
        "approval_status": receipt["approval_status"] == "approved" and approved_us <= created_us,
        "approved_adr_git_identity": adr == receipt["approved_adr_git_identity"] == merge["adr_git_identity"],
        "legacy_source_identity": run["legacy_source_identity"] == receipt["legacy_source_identity"],
        "protected_merge_sha": adr["commit_sha"] == receipt["protected_merge_sha"] == merge["protected_merge_sha"],
        "repository": adr["repository"] == policy["repository"] == merge["repository"] and adr["path"] == policy["adr_path"],
        "protected_ref": _branch_matches_ref(merge["protected_branch"], policy["protected_ref"]),
        "branch_protection_policy": applied["locator"] == receipt["gate2_authority_policy_locator"]
        and applied["digest"] == policy["ci_review_policy_digest"],
        "approver_principal_ref": type(principals) is list and approver in principals
        and approver == lineage.signer_entry(receipt).get("principal"),
    }
    for name, holds in links.items():
        _require(holds, name, "run context, receipt, policy and merge evidence disagree")
    _check_gate2_semantics(policy, merge, approved_us)
