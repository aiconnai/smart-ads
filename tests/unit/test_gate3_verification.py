"""Unit tests for the Gate-3 selection chain and clock monotonicity verifiers."""
from __future__ import annotations

import ast
import base64
from collections.abc import Mapping
from dataclasses import dataclass, replace
import hashlib
import hmac
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.application.gate3_verification import (
    PINNED_UPSTREAM_COMMIT_SHA, PINNED_UPSTREAM_PATH, PINNED_UPSTREAM_REPOSITORY, VerifiedGate3SelectionChain,
    authenticate_clock_attestation, verify_clock_monotonicity, verify_gate3_selection_chain,
)
from smart_ads.contracts.gate3 import (
    EVIDENCE_PACKET_SCHEMA, FRESHNESS_PROFILE_SCHEMA, SELECTION_RECEIPT_SCHEMA, Gate3ReferenceClientIdentity,
    official_source_locators_digest, supported_versions_observed_digest,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance
from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256, p1_content_digest,
    p1_signing_message,
)
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.storage import CellObjectStorePort

_KEY_ID = "key:ed25519:" + ("7" * 64)
_SECRET = b"gate3-verification-test-secret"
_KEY_REG_SCHEMA = "smart_ads/key_authorization_registry/v1"
_KEY_REG_BODY = {"$schema": _KEY_REG_SCHEMA, "keys": [_KEY_ID]}
_KEY_REG_LOC = ArtifactLocator.for_canonical_bytes(_KEY_REG_SCHEMA, canonicalize_jcs(_KEY_REG_BODY))
_CLOCK_PREFIX = ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA]
_RUN_SCHEMA = "smart_ads/migration_run_context/v1"
_DRIVER_SCHEMA = "smart_ads/pipeboard_phase1_contract/v1"
_GIT_SCHEMA = GitArtifactProvenance.SCHEMA
_MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/application/gate3_verification.py"

_RUN_LOC = ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b'{"run":"gate3"}')
_DRIVER_LOC = ArtifactLocator.for_canonical_bytes(_DRIVER_SCHEMA, b'{"driver":"pipeboard"}')
_QUERY_DIGEST = "sha256:" + "1" * 64
_SCHEMA_BUNDLE = "sha256:" + "2" * 64
_RESOURCE_MAPPING = "sha256:" + "3" * 64
_SCOPE = "scope:meta-insights"
_CLIENT = Gate3ReferenceClientIdentity("facebook-python-business-sdk", "21.0.0", "sha256:" + "4" * 64)
_CERT_AT, _CERT_UNTIL = "2026-11-20T10:00:00Z", "2026-11-20T10:15:00Z"
_RENEW_AT, _RENEW_UNTIL = "2026-11-20T10:30:00Z", "2026-11-20T10:45:00Z"


def _expect(condition: bool, message: str = "expectation failed") -> None:
    if not condition:
        raise AssertionError(message)


class _HmacVerifier:
    """Domain-separated P1 verifier over an HMAC stand-in for Ed25519."""

    def __init__(self) -> None:
        self.verified: list[str] = []

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        schema_id = envelope.get("$schema")
        if type(schema_id) is not str or ADR_P1_DOMAIN_PREFIXES.get(schema_id) != domain_prefix:
            raise ClosedValidationError(f"verifier: domain mismatch for {schema_id!r}")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        if integ.key_id not in store.get_json_artifact(integ.key_registry_snapshot_locator).get("keys", ()):
            raise ClosedValidationError("verifier: unauthorized key")
        if integ.signature_base64 != _mac(envelope, domain_prefix):
            raise ClosedValidationError("verifier: signature mismatch")
        self.verified.append(schema_id)


def _mac(envelope: Mapping[str, Any], domain_prefix: str) -> str:
    mac32 = hmac.new(_SECRET, p1_signing_message(envelope, domain_prefix), hashlib.sha256).digest()
    return base64.b64encode(mac32 + mac32).decode("ascii")


@dataclass
class _World:
    store: InMemoryCellObjectStore
    key_reg: ArtifactLocator
    verifier: _HmacVerifier

    def put(self, unsigned: Mapping[str, Any], *, sign: bool = True, bad_sig: bool = False) -> ArtifactLocator:
        schema = str(unsigned["$schema"])
        if not sign:
            return self.store.put_json_artifact(schema, dict(unsigned))
        base = {**dict(unsigned), "integrity": P1Integrity(_KEY_ID, self.key_reg).to_dict()}
        sig = _mac(base, ADR_P1_DOMAIN_PREFIXES[schema])
        if bad_sig:
            sig = base64.b64encode(b"\x00" * 64).decode("ascii")
        integ = P1Integrity(_KEY_ID, self.key_reg, p1_content_digest(base), sig)
        return self.store.put_json_artifact(schema, {**base, "integrity": integ.to_dict()})


def _new_world() -> _World:
    store = InMemoryCellObjectStore()
    key_reg = store.put_json_artifact(_KEY_REG_SCHEMA, _KEY_REG_BODY)
    _expect(key_reg == _KEY_REG_LOC, "key registry locator must be deterministic")
    return _World(store, key_reg, _HmacVerifier())


def _git(repository: str, commit: str, path: str, content: str) -> dict[str, Any]:
    return {
        "$schema": _GIT_SCHEMA, "repository": repository, "commit_sha": commit, "path": path,
        "git_blob_oid": "a" * 40, "file_content_sha256": content, "resolved_at_utc": "2026-11-19T00:00:00Z",
    }


def _upstream_git() -> dict[str, Any]:
    return _git(PINNED_UPSTREAM_REPOSITORY, PINNED_UPSTREAM_COMMIT_SHA, PINNED_UPSTREAM_PATH, "sha256:" + "5" * 64)


def _client_git() -> dict[str, Any]:
    return _git(
        "facebook/" + _CLIENT.client_name, "b" * 40, "facebook_business/api.py", _CLIENT.package_or_binary_digest
    )


def _sorted_locs(locs: list[ArtifactLocator]) -> list[ArtifactLocator]:
    return sorted(locs, key=lambda loc: canonicalize_jcs(loc.to_dict()))


def _profile() -> dict[str, Any]:
    return {
        "$schema": FRESHNESS_PROFILE_SCHEMA, "profile_id": "gate3-default", "policy_owner": "principal:gate3-owner",
        "maximum_age_seconds": 900, "maximum_clock_uncertainty_ms": 1000,
        "maximum_provider_dispatch_deadline_seconds": 60,
        "issued_at_utc": "2026-11-01T00:00:00Z", "valid_until_utc": "2026-12-31T00:00:00Z",
    }


def _packet(profile_loc: ArtifactLocator, l_off: list[ArtifactLocator], at: str, until: str) -> dict[str, Any]:
    versions = ["v21.0", "v22.0"]
    return {
        "$schema": EVIDENCE_PACKET_SCHEMA, "migration_run_context_locator": _RUN_LOC.to_dict(),
        "freshness_profile_locator": profile_loc.to_dict(), "authorized_certification_scope": _SCOPE,
        "canonical_query_digest": _QUERY_DIGEST, "candidate_driver_contract_locator": _DRIVER_LOC.to_dict(),
        "candidate_driver_contract_digest": _DRIVER_LOC.content_digest,
        "official_source_locators": [loc.to_dict() for loc in l_off],
        "official_source_locators_digest": official_source_locators_digest(tuple(l_off)),
        "supported_versions": versions, "supported_versions_observed_digest": supported_versions_observed_digest(tuple(versions)),
        "revalidated_at_utc": at, "valid_until_utc": until, "verifier_principal_ref": "principal:gate3-verifier",
    }


def _fingerprint(
    l_off_digest: str, version: str = "v22.0", client: Gate3ReferenceClientIdentity = _CLIENT
) -> dict[str, str]:
    return {
        "selected_meta_api_version": version, "reference_client_identity_digest": client.digest(),
        "official_source_locators_digest": l_off_digest, "candidate_driver_contract_digest": _DRIVER_LOC.content_digest,
        "canonical_query_digest": _QUERY_DIGEST, "parser_code_digest": "sha256:" + "6" * 64,
        "adapter_code_digest": "sha256:" + "7" * 64, "mapping_rules_digest": "sha256:" + "8" * 64,
        "schema_bundle_digest": _SCHEMA_BUNDLE, "resource_mapping_contract_digest": _RESOURCE_MAPPING,
        "authorized_certification_scope": _SCOPE,
    }


def _receipt(
    packet: dict[str, Any], packet_loc: ArtifactLocator, client: Gate3ReferenceClientIdentity = _CLIENT, **over: Any
) -> dict[str, Any]:
    out = {
        "$schema": SELECTION_RECEIPT_SCHEMA, "migration_run_context_locator": _RUN_LOC.to_dict(),
        "selected_meta_api_version": "v22.0", "implementation_kind": "official_sdk",
        "reference_client_identity": client.to_dict(), "selection_status": "selected",
        "selection_role": "certification", "certification_selection_locator": None,
        "certification_fingerprint": _fingerprint(packet["official_source_locators_digest"], client=client),
        "revalidated_at_utc": packet["revalidated_at_utc"], "maximum_age_seconds": 900,
        "valid_until_utc": packet["valid_until_utc"], "freshness_profile_locator": packet["freshness_profile_locator"],
        "candidate_driver_contract_locator": _DRIVER_LOC.to_dict(),
        "candidate_driver_contract_digest": _DRIVER_LOC.content_digest, "canonical_query_digest": _QUERY_DIGEST,
        "authorized_certification_scope": _SCOPE, "evidence_packet_locator": packet_loc.to_dict(),
        "supported_versions_observed_digest": packet["supported_versions_observed_digest"],
    }
    return {**out, **over}


def _chain(
    world: _World, *, sources: list[dict[str, Any]] | None = None, at: str = _CERT_AT, until: str = _CERT_UNTIL,
    packet_over: Mapping[str, Any] | None = None, receipt_over: Mapping[str, Any] | None = None,
    client: Gate3ReferenceClientIdentity = _CLIENT,
) -> tuple[ArtifactLocator, dict[str, Any]]:
    raw_sources = [_upstream_git(), _client_git()] if sources is None else sources
    l_off = _sorted_locs([world.put(s) for s in raw_sources])
    profile_loc = world.put(_profile())
    packet = {**_packet(profile_loc, l_off, at, until), **(packet_over or {})}
    packet_loc = world.put(packet)
    receipt = _receipt(packet, packet_loc, client, **(receipt_over or {}))
    return world.put(receipt), receipt


def _renewal(world: _World, **receipt_over: Any) -> ArtifactLocator:
    cert_loc, _ = _chain(world)
    over = {"selection_role": "operational_renewal", "certification_selection_locator": cert_loc.to_dict(), **receipt_over}
    loc, _ = _chain(world, at=_RENEW_AT, until=_RENEW_UNTIL, receipt_over=over)
    return loc


def _clock(
    now: str = "2026-11-20T10:05:00.000000Z", unc: int = 500, cid: str = "clock:a", *,
    issued: str = "2026-11-20T09:50:00Z", signed: bool = True, bad_sig: bool = False,
) -> ClockAttestation:
    """Clock attestation signed under ``SMART-ADS:CLOCK:V1`` by the test key (unless ``signed=False``)."""
    clock = ClockAttestation(cid, now, unc, issued, "2026-11-20T11:00:00Z", 3600)
    if not signed:
        return clock
    base = replace(clock, integrity=P1Integrity(_KEY_ID, _KEY_REG_LOC)).to_dict()
    sig = base64.b64encode(b"\x00" * 64).decode("ascii") if bad_sig else _mac(base, _CLOCK_PREFIX)
    return replace(clock, integrity=P1Integrity(_KEY_ID, _KEY_REG_LOC, p1_content_digest(base), sig))


def _verify(world: _World, loc: ArtifactLocator, **kwargs: Any) -> VerifiedGate3SelectionChain:
    return verify_gate3_selection_chain(store=world.store, selection_locator=loc, signature_verifier=world.verifier, **kwargs)


def _rejects(world: _World, loc: ArtifactLocator, match: str | None, **kwargs: Any) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        _verify(world, loc, **kwargs)


def test_certification_chain_verifies_and_projects_resolved_state() -> None:
    world = _new_world()
    loc, receipt = _chain(world)
    result = _verify(
        world, loc, expected_run_context_locator=_RUN_LOC, expected_driver_contract_locator=_DRIVER_LOC,
        expected_canonical_query_digest=_QUERY_DIGEST, expected_scope_ref=_SCOPE,
        expected_schema_bundle_digest=_SCHEMA_BUNDLE, expected_resource_mapping_digest=_RESOURCE_MAPPING,
        clock=_clock(),
    )
    state = result.resolved_state
    _expect(state.locator == loc and state.selection_role == "certification")
    _expect(state.certification_fingerprint_digest == jcs_sha256(receipt["certification_fingerprint"]))
    _expect(state.schema_bundle_digest == _SCHEMA_BUNDLE and state.maximum_age_seconds == 900)
    _expect(result.certification_receipt is None and len(result.official_sources) == 2)
    _expect(result.evidence_packet.locator() == result.selection_receipt.evidence_packet_locator)
    _expect(world.verifier.verified.count(_GIT_SCHEMA) == 2)
    _expect(SELECTION_RECEIPT_SCHEMA in world.verifier.verified)


def test_operational_renewal_loads_certification_receipt() -> None:
    world = _new_world()
    result = _verify(world, _renewal(world), clock=_clock("2026-11-20T10:35:00.000000Z"))
    _expect(result.resolved_state.selection_role == "operational_renewal")
    cert = result.certification_receipt
    _expect(cert is not None and cert.selection_role == "certification")
    _expect(cert.certification_fingerprint == result.selection_receipt.certification_fingerprint)


def test_unsigned_chain_accepted_when_signatures_not_required() -> None:
    world = _new_world()
    l_off = _sorted_locs([world.put(s, sign=False) for s in (_upstream_git(), _client_git())])
    profile_loc = world.put(_profile(), sign=False)
    packet = _packet(profile_loc, l_off, _CERT_AT, _CERT_UNTIL)
    loc = world.put(_receipt(packet, world.put(packet, sign=False)), sign=False)
    result = verify_gate3_selection_chain(store=world.store, selection_locator=loc, require_signed=False)
    _expect(result.selection_receipt.integrity is None)


@pytest.mark.parametrize("tamper,match", [("ghost", "official_source_locators"), ("bad_sig", "signature")])
def test_unresolved_or_tampered_official_source_rejects(tamper: str, match: str) -> None:
    world = _new_world()
    ghost = ArtifactLocator.for_canonical_bytes(_GIT_SCHEMA, b'{"ghost":true}')
    locs = [world.put(_upstream_git(), bad_sig=tamper == "bad_sig"), world.put(_client_git())]
    l_off = _sorted_locs(locs + ([ghost] if tamper == "ghost" else []))
    packet = _packet(world.put(_profile()), l_off, _CERT_AT, _CERT_UNTIL)
    _rejects(world, world.put(_receipt(packet, world.put(packet))), match)


@pytest.mark.parametrize(
    "field,value", [("repository", "pipeboard-co/other"), ("commit_sha", "c" * 40), ("path", "meta_ads_mcp/core/ads.py")]
)
def test_missing_pinned_upstream_rejects(field: str, value: str) -> None:
    world = _new_world()
    loc, _ = _chain(world, sources=[{**_upstream_git(), field: value}, _client_git()])
    _rejects(world, loc, "pinned upstream")


@pytest.mark.parametrize("name,repo,ok", [
    ("facebook-python-business-sdk", "facebook/other-sdk", False),
    ("unknown-bare-sdk", "someone/unknown-bare-sdk", False),
    ("facebook/facebook-python-business-sdk", "evil/facebook-python-business-sdk", False),
    ("facebook/facebook-python-business-sdk", "facebook/facebook-python-business-sdk", True),
    ("facebook-business", "facebook/facebook-python-business-sdk", True),
    ("facebook-business", "attacker/facebook-business", False),
    ("facebook-business", "other/unrelated-sdk", False),
])
def test_client_source_binds_reference_identity_by_repository(name: str, repo: str, ok: bool) -> None:
    """The package digest is never compared to a single file digest; the repository identity is."""
    world = _new_world()
    client = Gate3ReferenceClientIdentity(name, "21.0.0", "sha256:" + "4" * 64)
    source = {**_client_git(), "repository": repo, "file_content_sha256": "sha256:" + "9" * 64}
    loc, _ = _chain(world, sources=[_upstream_git(), source], client=client)
    if ok:
        _expect(_verify(world, loc).selection_receipt.reference_client_identity == client)
        return
    _rejects(world, loc, "reference_client_identity")


def test_upstream_alone_does_not_satisfy_client_identity() -> None:
    world = _new_world()
    loc, _ = _chain(world, sources=[_upstream_git()])
    _rejects(world, loc, "reference_client_identity")


def test_selected_version_must_be_supported() -> None:
    world = _new_world()
    over = {"selected_meta_api_version": "v23.0"}
    l_off_digest = official_source_locators_digest(
        tuple(_sorted_locs([world.put(_upstream_git()), world.put(_client_git())]))
    )
    over["certification_fingerprint"] = _fingerprint(l_off_digest, "v23.0")
    loc, _ = _chain(world, receipt_over=over)
    _rejects(world, loc, "supported_versions")


@pytest.mark.parametrize("chain_kw,match", [
    ({"packet_over": {"canonical_query_digest": "sha256:" + "e" * 64}}, "canonical_query_digest"),
    ({"packet_over": {"authorized_certification_scope": "scope:other"}}, "authorized_certification_scope"),
    ({"packet_over": {"migration_run_context_locator": ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b"{}").to_dict()}},
     "migration_run_context_locator"),
    ({"receipt_over": {"revalidated_at_utc": "2026-11-20T10:01:00Z", "valid_until_utc": "2026-11-20T10:16:00Z"}},
     "revalidated_at_utc"),
    ({"receipt_over": {"certification_fingerprint": _fingerprint("sha256:" + "f" * 64)}}, "official_source_locators_digest"),
    ({"at": "2026-10-31T23:50:00Z", "until": "2026-11-01T00:05:00Z"}, "freshness_profile.issued_at_utc"),
])
def test_packet_receipt_profile_mismatch_rejects(chain_kw: dict[str, Any], match: str) -> None:
    world = _new_world()
    _rejects(world, _chain(world, **chain_kw)[0], match)


def test_tampered_selection_receipt_signature_rejects() -> None:
    world = _new_world()
    _, receipt = _chain(world)
    _rejects(world, world.put(receipt, bad_sig=True), "signature")


def test_unresolved_selection_locator_rejects() -> None:
    world = _new_world()
    ghost = ArtifactLocator.for_canonical_bytes(SELECTION_RECEIPT_SCHEMA, b"{}")
    _rejects(world, ghost, None)


@pytest.mark.parametrize("kwarg,value", [
    ("expected_run_context_locator", ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b"{}")),
    ("expected_driver_contract_locator", ArtifactLocator.for_canonical_bytes(_DRIVER_SCHEMA, b"{}")),
    ("expected_canonical_query_digest", "sha256:" + "0" * 64),
    ("expected_scope_ref", "scope:other"),
    ("expected_schema_bundle_digest", "sha256:" + "0" * 64),
    ("expected_resource_mapping_digest", "sha256:" + "0" * 64),
])
def test_expected_binding_mismatch_rejects(kwarg: str, value: object) -> None:
    world = _new_world()
    loc, _ = _chain(world)
    _rejects(world, loc, "expected", **{kwarg: value})


def test_invalid_arguments_reject() -> None:
    world = _new_world()
    loc, _ = _chain(world)
    with pytest.raises(ClosedValidationError, match="signature_verifier"):
        verify_gate3_selection_chain(store=world.store, selection_locator=loc)
    _rejects(world, _RUN_LOC, "selection_locator")
    _rejects(world, loc, "expected_scope_ref", expected_scope_ref="principal:x")
    _rejects(world, loc, "pre_dispatch_check", pre_dispatch_check=1)
    _rejects(world, loc, "previous_clock", previous_clock=_clock())


def test_renewal_with_non_certification_predecessor_rejects() -> None:
    world = _new_world()
    renewal = _renewal(world)
    over = {"selection_role": "operational_renewal", "certification_selection_locator": renewal.to_dict()}
    loc, _ = _chain(world, at="2026-11-20T11:00:00Z", until="2026-11-20T11:15:00Z", receipt_over=over)
    _rejects(world, loc, "expected 'certification'")


def test_renewal_must_postdate_certification() -> None:
    world = _new_world()
    cert_loc, _ = _chain(world)
    over = {"selection_role": "operational_renewal", "certification_selection_locator": cert_loc.to_dict()}
    loc, _ = _chain(world, receipt_over=over)
    _rejects(world, loc, "later than certification")


def test_renewal_implementation_kind_must_match() -> None:
    world = _new_world()
    _rejects(world, _renewal(world, implementation_kind="direct_rest"), "implementation_kind")


def test_renewal_fingerprint_must_match() -> None:
    world = _new_world()
    cert_loc, cert = _chain(world)
    fp = {**cert["certification_fingerprint"], "parser_code_digest": "sha256:" + "d" * 64}
    over = {
        "selection_role": "operational_renewal", "certification_selection_locator": cert_loc.to_dict(),
        "certification_fingerprint": fp,
    }
    loc, _ = _chain(world, at=_RENEW_AT, until=_RENEW_UNTIL, receipt_over=over)
    _rejects(world, loc, "certification_fingerprint")


def test_renewal_with_unresolved_certification_rejects() -> None:
    world = _new_world()
    ghost = ArtifactLocator.for_canonical_bytes(SELECTION_RECEIPT_SCHEMA, b'{"ghost":1}')
    over = {"selection_role": "operational_renewal", "certification_selection_locator": ghost.to_dict()}
    loc, _ = _chain(world, at=_RENEW_AT, until=_RENEW_UNTIL, receipt_over=over)
    _rejects(world, loc, "certification_selection")


@pytest.mark.parametrize("cert_over,match", [
    ({"migration_run_context_locator": ArtifactLocator.for_canonical_bytes(_RUN_SCHEMA, b"{}").to_dict()},
     "certification_selection.migration_run_context_locator"),
    ({"canonical_query_digest": "sha256:" + "e" * 64}, "certification_selection: .*canonical_query_digest"),
])
def test_renewal_certification_run_and_own_evidence_checked(cert_over: dict[str, Any], match: str) -> None:
    world = _new_world()
    run_only = "migration_run_context_locator" in cert_over
    cert_loc, _ = _chain(world, packet_over=cert_over, receipt_over=cert_over if run_only else None)
    over = {"selection_role": "operational_renewal", "certification_selection_locator": cert_loc.to_dict()}
    loc, _ = _chain(world, at=_RENEW_AT, until=_RENEW_UNTIL, receipt_over=over)
    _rejects(world, loc, match)


@pytest.mark.parametrize("clock,match", [
    (_clock(unc=1001), "gate3_clock_uncertainty_exceeded"),
    (_clock("2026-11-20T10:00:00.400000Z"), "gate3_selection_not_yet_valid"),
    (_clock("2026-11-20T10:14:59.800000Z"), "expired_gate3_selection"),
    (_clock("2026-11-20T10:14:30.000000Z"), "gate3_dispatch_deadline_exceeds_validity"),
])
def test_freshness_rejections(clock: ClockAttestation, match: str) -> None:
    world = _new_world()
    loc, _ = _chain(world)
    _rejects(world, loc, match, clock=clock)


def test_dispatch_deadline_only_enforced_pre_dispatch() -> None:
    world = _new_world()
    loc, _ = _chain(world)
    clock = _clock("2026-11-20T10:14:30.000000Z")
    result = _verify(world, loc, clock=clock, pre_dispatch_check=False)
    _expect(result.resolved_state.locator == loc)


def test_freshness_boundaries_are_inclusive() -> None:
    world = _new_world()
    loc, _ = _chain(world)
    _verify(world, loc, clock=_clock("2026-11-20T10:00:00.500000Z"))
    _verify(world, loc, clock=_clock("2026-11-20T10:13:59.500000Z"))
    _verify(world, loc, clock=_clock("2026-11-20T10:14:59.500000Z"), pre_dispatch_check=False)


def test_corrupted_in_memory_clock_rejects() -> None:
    world = _new_world()
    loc, _ = _chain(world)
    clock = _clock()
    object.__setattr__(clock, "uncertainty_ms", True)
    _rejects(world, loc, None, clock=clock)


def test_clock_monotonicity_accepts_forward_progress() -> None:
    previous = _clock("2026-11-20T10:01:00.000000Z", cid="clock:a")
    current = _clock("2026-11-20T10:02:00.000000Z", cid="clock:b")
    verify_clock_monotonicity(previous, current)
    verify_clock_monotonicity(previous, previous)
    world = _new_world()
    loc, _ = _chain(world)
    _verify(world, loc, clock=current, previous_clock=previous)


@pytest.mark.parametrize("previous,current,match", [
    (_clock("2026-11-20T10:02:00.000000Z"), _clock("2026-11-20T10:01:00.000000Z", cid="clock:b"), "now_utc"),
    (_clock(unc=10), _clock(unc=20, cid="clock:b"), "lower bound"),
    (_clock(), _clock(cid="clock:b", issued="2026-11-20T09:49:00Z"), "issued_at_utc"),
    (_clock(), _clock("2026-11-20T10:06:00.000000Z"), "attestation_id reused"),
])
def test_clock_monotonicity_rejects_regression(previous: ClockAttestation, current: ClockAttestation, match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        verify_clock_monotonicity(previous, current)


def test_clock_monotonicity_rejects_non_clock_and_chain_regression() -> None:
    with pytest.raises(ClosedValidationError, match="expected ClockAttestation"):
        verify_clock_monotonicity({"now_utc": "x"}, _clock())  # type: ignore[arg-type]
    world = _new_world()
    loc, _ = _chain(world)
    previous = _clock("2026-11-20T10:06:00.000000Z", cid="clock:z")
    _rejects(world, loc, "regresses", clock=_clock(), previous_clock=previous)


@pytest.mark.parametrize("kw,match", [
    ({"clock": _clock(signed=False)}, "clock"),
    ({"clock": _clock(bad_sig=True)}, "clock: verifier: signature mismatch"),
    ({"clock": _clock(), "previous_clock": _clock("2026-11-20T10:01:00.000000Z", cid="clock:p", bad_sig=True)},
     "previous_clock: verifier: signature mismatch"),
])
def test_clock_signature_is_authenticated(kw: dict[str, Any], match: str) -> None:
    world = _new_world()
    loc, _ = _chain(world)
    _rejects(world, loc, match, **kw)


def test_authenticate_clock_unsigned_mode_and_signed_without_verifier() -> None:
    world = _new_world()
    auth = {"field_name": "clock", "store": world.store, "signature_verifier": None, "require_signed": False}
    _expect(authenticate_clock_attestation(_clock(signed=False), **auth).integrity is None)
    with pytest.raises(ClosedValidationError, match="signature_verifier required"):
        authenticate_clock_attestation(_clock(), **auth)
    signed = authenticate_clock_attestation(_clock(), **{**auth, "signature_verifier": world.verifier})
    _expect(world.verifier.verified == [ClockAttestation.SCHEMA] and signed == _clock())


def test_module_structural_constraints() -> None:
    for path in (_MODULE_PATH, Path(__file__).resolve()):
        source = path.read_text(encoding="utf-8")
        _expect(len(source.splitlines()) <= 550, f"{path.name}: exceeds 550 lines")
        _expect("\n\n\n\n" not in source, f"{path.name}: triple blank lines")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = node.end_lineno - node.lineno + 1  # type: ignore[operator]
                _expect(span <= 49, f"{path.name}:{node.name} spans {span} lines")
    module_tree = ast.parse(_MODULE_PATH.read_text(encoding="utf-8"))
    _expect(not any(isinstance(n, ast.Assert) for n in ast.walk(module_tree)), "ast.Assert in module")
