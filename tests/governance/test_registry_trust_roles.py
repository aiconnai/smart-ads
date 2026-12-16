"""Ratified signer roles, timeless signer validity and registry lineage of the registry-pinned verifier."""
from __future__ import annotations

import ast
from collections.abc import Callable
import copy
from functools import partial
from pathlib import Path
import re
from typing import Any

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tests.governance._pr45_fixtures import RECEIPT_ACTIONS, RECEIPT_SCHEMAS, REPO_ROOT, build_key_registry_entry
from tests.governance._registry_trust_fixtures import EFFECT_ROLE, REGISTRY_PREFIX, REGISTRY_SCHEMA, SCHEMA_ROLE
from tests.governance.test_registry_trust_multikey import _CLOCK, _Chain, ns  # noqa: F401  (`ns` is a fixture)
from tools.governance import p1
from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES
from tools.governance.pr45_worker_retirement_ops import WORKER_RETIREMENT_OPS_SOURCE

_AUTH, _EXEC = "smart_ads/authorization_receipt/v1", "smart_ads/execution_receipt/v1"
_STEP2 = "smart_ads/legacy_step2_implementation_evidence/v1"
_CALENDAR = {"$schema": "smart_ads/business_calendar/v1", "calendar_id": "calendar:x"}
_REG_ISSUED = "2026-09-01T00:00:00Z"
# ADR prose names that the ratified registries and the post-cutover worker already spell differently.
_ADR_ALIASES = {
    "gate2_authority_policy": "trust_anchor", "protected_merge_evidence": "trust_anchor", "migration_run_context": "trust_anchor",
    "delivery_mode_decision_receipt": "gate2_approver", "clock_attestation": "clock", "certification_7b_record": "certification_7b_record",
    "gate4_verification_record": "gate4_verifier", "smart_ads_live_read_activation_receipt": "live_read_activator",
    "decomposition_fork_adjudication": "decomposition_adjudicator", "daily_acceptance_token": "shadow_operator",
    "weekly_acceptance_token": "shadow_operator", "pipeboard_phase1_contract": "provider_port_policy_owner",
}


def _adr_roles() -> dict[str, str]:
    """`schema name -> snake_case signer role` from the ADR-0001 12.7 profile table."""
    text = (REPO_ROOT / "docs/adr/ADR-0001-smart-ads-read-gateway.md").read_text(encoding="utf-8")
    table = text.split("### 12.7 Schema-Specific Verification Profiles", 1)[1].split("\n## 13.", 1)[0]
    rows = re.findall(r"^\| `([a-z0-9_]+)/v1` \| [^|]+ \| ([^|]+) \|", table, re.MULTILINE)
    return {name: re.sub(r"[^a-z0-9]+", "_", re.sub(r"gate-(\d)", r"gate\1", role.strip().lower())) for name, role in rows}


def _post_cutover_maps() -> dict[str, Any]:
    """Execute only the role-map statements of the post-cutover and retirement worker source."""
    wanted = {
        "_SA", "_ACTIONS_ALL", "_AUTH_ROLES", "_EXEC_ROLES", "_POST_CUTOVER_EFFECT_ROLES", "_POST_CUTOVER_MODE_ROLES",
        "_POST_CUTOVER_SIGN_ROLES", "_HISTORICAL_ROLE_ACTIONS",
    }

    def target(node: ast.stmt) -> str | None:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            return node.targets[0].id
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute):
            return getattr(node.value.func.value, "id", None)  # `_MAP.update({...})`
        return None

    body = [node for node in ast.parse(WORKER_RETIREMENT_OPS_SOURCE).body if target(node) in wanted]
    namespace: dict[str, Any] = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), "role_maps", "exec"), namespace)
    return namespace


def test_role_map_covers_every_cli_schema_with_the_ratified_role(ns: dict[str, Any]) -> None:  # noqa: F811
    by_schema, by_action, adr = ns["_TRUST_SCHEMA_ROLES"], ns["_TRUST_ACTION_ROLES"], _adr_roles()
    assert set(by_action) == RECEIPT_SCHEMAS == ns["_EXACT_ACTION_SCHEMAS"]
    assert all(set(actions) == set(RECEIPT_ACTIONS) for actions in by_action.values())
    assert set(by_action) == {_AUTH, _EXEC} and not set(by_action) & set(by_schema)
    assert set(by_schema) | set(by_action) == set(PR45_CLI_P1_DOMAIN_PREFIXES)
    for schema, roles in by_schema.items():
        name = schema.split("/")[1]
        expected = {_ADR_ALIASES.get(name, adr[name])} | ({"trust_anchor"} if schema == _STEP2 else set())
        assert roles == expected, schema


def test_role_map_agrees_with_the_post_cutover_worker(ns: dict[str, Any]) -> None:  # noqa: F811
    by_schema, maps = ns["_TRUST_SCHEMA_ROLES"], _post_cutover_maps()
    single = {**maps["_POST_CUTOVER_SIGN_ROLES"], **maps["_POST_CUTOVER_MODE_ROLES"],
              **{schema: role for schema, (role, _) in maps["_HISTORICAL_ROLE_ACTIONS"].items()}}
    compared = [schema for schema in single if schema in by_schema]
    assert len(compared) > 50 and all(single[schema] in by_schema[schema] for schema in compared)
    for (schema, action), role in maps["_POST_CUTOVER_EFFECT_ROLES"].items():
        assert ns["_trust_required_roles"]({"$schema": schema, "action": action}) == {role}, (schema, action)


def test_seeded_fixture_roles_match_the_ratified_map(ns: dict[str, Any]) -> None:  # noqa: F811
    for schema, role in SCHEMA_ROLE.items():
        if schema not in (_AUTH, _EXEC):
            assert role in ns["_TRUST_SCHEMA_ROLES"][schema], schema
    for (schema, action), role in EFFECT_ROLE.items():
        assert ns["_trust_required_roles"]({"$schema": schema, "action": action}) == {role}


@pytest.mark.parametrize(
    "role,body,accepted",
    [
        ("clock", _CLOCK, True), ("action_authorizer", _CLOCK, False), ("Clock", _CLOCK, False),
        ("trust_anchor", {"$schema": _STEP2, "resolved_at_utc": "2026-09-07T01:00:00Z"}, True),
        ("legacy_evidence_verifier", {"$schema": _STEP2, "resolved_at_utc": "2026-09-07T01:00:00Z"}, True),
        ("gate2_approver", {"$schema": _STEP2, "resolved_at_utc": "2026-09-07T01:00:00Z"}, False),
        ("cutover_authorizer", {"$schema": _AUTH, "action": "cutover_execution", "issued_at_utc": "2026-09-07T01:00:00Z"}, True),
        ("action_authorizer", {"$schema": _AUTH, "action": "cutover_execution", "issued_at_utc": "2026-09-07T01:00:00Z"}, False),
        ("action_authorizer", {"$schema": _AUTH, "action": "shadow_mode_enable", "issued_at_utc": "2026-09-07T01:00:00Z"}, True),
    ],
)
def test_signer_with_a_matching_grant_still_needs_the_ratified_role(
    role: str, body: dict[str, Any], accepted: bool, ns: dict[str, Any], tmp_path: Path  # noqa: F811
) -> None:
    chain = _Chain(tmp_path, entry={"role": role})  # the entry is granted every schema, so only the role can reject
    if accepted:
        assert chain.verify(ns, chain.registry(), body).signer_report()[0]["role"] == role
        return
    with pytest.raises(ClosedValidationError, match="cannot sign"):
        chain.verify(ns, chain.registry(), body)


@pytest.mark.parametrize(
    "action,needle",
    [(None, "lacks allowed_actions"), ("", "lacks allowed_actions"), (["cutover_execution"], "lacks allowed_actions"),
     ("unknown_effect", "no ratified signer role")],
)
def test_unprofiled_effect_action_fails_closed(
    action: object, needle: str, ns: dict[str, Any], tmp_path: Path  # noqa: F811
) -> None:
    # The registry grants the very action of the envelope, so a well-formed unknown one can only fail the role map.
    chain = _Chain(tmp_path, entry={"role": "action_authorizer", "allowed_actions": [{"schema": _AUTH, "action": action}]})
    body = {"$schema": _AUTH, "action": action, "issued_at_utc": "2026-09-07T01:00:00Z"}
    with pytest.raises(ClosedValidationError, match=needle):
        chain.verify(ns, chain.registry(), body)
    with pytest.raises(ClosedValidationError, match="no ratified signer role"):
        ns["_trust_required_roles"](body)


@pytest.mark.parametrize("schema,role", [(_AUTH, "action_authorizer"), (_EXEC, "action_executor"), (_AUTH, "shadow_operator")])
@pytest.mark.parametrize("granted", ["rollback_toggle", "sign", "shadow_mode_enable "])
def test_receipt_signer_needs_the_grant_of_the_envelope_action(
    schema: str, role: str, granted: str, ns: dict[str, Any], tmp_path: Path  # noqa: F811
) -> None:
    """A grant for the same schema but another action never signs a `shadow_mode_enable` receipt, whatever the role."""
    body = {"$schema": schema, "action": "shadow_mode_enable", "issued_at_utc": "2026-09-07T01:00:00Z"}
    wrong = {"schema": schema, "action": granted}
    other_schema = {"schema": _EXEC if schema == _AUTH else _AUTH, "action": "shadow_mode_enable"}
    chain = _Chain(tmp_path, entry={"role": role, "allowed_actions": [wrong, other_schema]})
    with pytest.raises(ClosedValidationError, match="lacks allowed_actions entry .*shadow_mode_enable"):
        chain.verify(ns, chain.registry(), body)
    chain.entry["allowed_actions"].append({"schema": schema, "action": "shadow_mode_enable"})
    if role == "shadow_operator":  # ADR-0001 12.7 ratifies this role for acceptance tokens only, never for receipts
        with pytest.raises(ClosedValidationError, match="cannot sign"):
            chain.verify(ns, chain.registry(), body)
        return
    assert chain.verify(ns, chain.registry(), body).signer_report()[0]["role"] == role


def test_single_key_verifier_also_needs_the_exact_receipt_grant(ns: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    """The check lives in the shared verifier, so the mode without a registry pin cannot bypass it."""
    chain = _Chain(tmp_path, entry={"allowed_actions": [{"schema": _AUTH, "action": "rollback_toggle"}]})
    loc, prefix = chain.store.put_json_artifact(REGISTRY_SCHEMA, chain.registry()), PR45_CLI_P1_DOMAIN_PREFIXES[_AUTH]
    for action, accepted in (("rollback_toggle", True), ("shadow_mode_enable", False)):
        env = p1.sign_envelope({
            "$schema": _AUTH, "action": action, "issued_at_utc": "2026-09-07T01:00:00Z",
            "integrity": {"key_id": chain.kid, "key_registry_snapshot_locator": loc.to_dict()}}, prefix, chain.priv)
        verify = partial(ns["OpenSslP1SignatureVerifier"]().verify_p1_envelope_signature, envelope=env, domain_prefix=prefix)
        if accepted:
            verify(store=chain.store)
            continue
        with pytest.raises(ClosedValidationError, match="lacks allowed_actions"):
            verify(store=chain.store)


@pytest.mark.parametrize(
    "valid_from,valid_until,accepted",
    [
        ("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z", True),
        (_REG_ISSUED, "2027-01-01T00:00:00Z", True),
        ("2026-01-01T00:00:00Z", "2026-08-01T00:00:00Z", False),
        ("2026-10-01T00:00:00Z", "2027-01-01T00:00:00Z", False),
    ],
    ids=["covers", "starts_at_issuance", "expired", "not_yet_valid"],
)
def test_timeless_artifact_signer_must_be_valid_when_its_registry_was_issued(
    valid_from: str, valid_until: str, accepted: bool, ns: dict[str, Any], tmp_path: Path  # noqa: F811
) -> None:
    assert _CALENDAR["$schema"] in ns["_TRUST_TIMELESS_SCHEMAS"]
    chain = _Chain(tmp_path, entry={"role": "calendar_authority", "validity": {"from": valid_from, "until": valid_until}})
    if accepted:
        chain.verify(ns, chain.registry(), _CALENDAR)
        return
    with pytest.raises(ClosedValidationError, match="outside signer validity"):
        chain.verify(ns, chain.registry(), _CALENDAR)


def test_timeless_artifact_signer_still_needs_the_schema_grant(ns: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    chain = _Chain(tmp_path, entry={
        "role": "calendar_authority", "allowed_actions": [{"schema": "smart_ads/acceptance_profile/v1", "action": "sign"}]})
    with pytest.raises(ClosedValidationError, match="lacks allowed_actions"):
        chain.verify(ns, chain.registry(), _CALENDAR)


@pytest.mark.parametrize("epoch", [None, 0, -1, True, "1", 1.0], ids=repr)
def test_pinned_registry_needs_a_valid_epoch_even_on_the_exact_digest(
    epoch: object, ns: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    chain = _Chain(tmp_path)
    registry = chain.registry()
    # JCS cannot sign a float, so the loader is stubbed: the check under test reads the already verified document.
    document = {k: v for k, v in registry.items() if k != "epoch"} if epoch is None else {**registry, "epoch": epoch}
    monkeypatch.setitem(ns, "_load_verified_registry", lambda *_a, **_kw: document)
    with pytest.raises(ClosedValidationError, match="pinned key registry epoch"):
        chain.verify(ns, registry, _CLOCK)


@pytest.mark.parametrize("case", ["duplicate", "malformed", "missing", "not_an_object"])
def test_pinned_tip_rejects_a_bad_unused_entry_without_any_predecessor(
    case: str, ns: dict[str, Any], tmp_path: Path  # noqa: F811
) -> None:
    """The anchor signs the tip as it is and the signer entry is sound: only the unused entries can be rejected."""
    unused = _entry(7, "gate3_selector")
    extra: dict[str, list[Any]] = {
        "duplicate": [unused, copy.deepcopy(unused)], "malformed": [{**unused, "key_id": "key:x"}],
        "missing": [{k: v for k, v in unused.items() if k != "key_id"}], "not_an_object": ["x"],
    }
    chain = _Chain(tmp_path)

    def tip(entries: list[Any]) -> dict[str, Any]:
        unsigned = {**chain.registry(), "entries": [chain.entry, *entries]}
        unsigned["integrity"] = {"key_id": chain.anchor_kid, "key_registry_snapshot_locator": None}
        return p1.sign_envelope(unsigned, REGISTRY_PREFIX, chain.anchor_priv)

    chain.verify(ns, tip([unused]), _CLOCK)
    with pytest.raises(ClosedValidationError, match="pinned key registry has duplicate or malformed key_id"):
        chain.verify(ns, tip(extra[case]), _CLOCK)


# --- Lineage between a historical snapshot and the pinned tip ---


def _entry(seed: int, role: str) -> dict[str, Any]:
    raw = bytes([seed]) * 32
    return build_key_registry_entry(key_id=p1.key_id_for(raw), raw32=raw, actions=[(_STEP2, "sign")], role=role)


def _lineage() -> tuple[dict[str, Any], dict[str, Any]]:
    old, new = _entry(1, "legacy_evidence_verifier"), _entry(2, "clock")
    grown = copy.deepcopy(old)
    grown["allowed_actions"].append({"schema": "smart_ads/clock_attestation/v1", "action": "sign"})
    base = {"trust_anchor_id": "anchor:x"}
    return (
        {**base, "epoch": 3, "issued_at_utc": "2026-09-07T00:00:00Z", "entries": [old]},
        {**base, "epoch": 6, "issued_at_utc": "2026-12-15T00:00:00Z", "entries": [grown, new]},
    )


def _mutate(which: int, change: Callable[[dict[str, Any]], Any]) -> Callable[[tuple[dict[str, Any], dict[str, Any]]], None]:
    def apply(pair: tuple[dict[str, Any], dict[str, Any]]) -> None:
        change(pair[which])

    return apply


def _both_drop_epoch(pair: tuple[dict[str, Any], dict[str, Any]]) -> None:
    for doc in pair:
        del doc["epoch"]


_LINEAGE_NEGATIVES: dict[str, tuple[Callable[[tuple[dict[str, Any], dict[str, Any]]], None], str]] = {
    "hist_duplicate_key": (_mutate(0, lambda d: d["entries"].append(copy.deepcopy(d["entries"][0]))), "historical .*duplicate or malformed"),
    "hist_malformed_key": (_mutate(0, lambda d: d["entries"][0].update(key_id="key:x")), "historical .*duplicate or malformed"),
    "hist_missing_key": (_mutate(0, lambda d: d["entries"][0].pop("key_id")), "historical .*duplicate or malformed"),
    "hist_entry_not_object": (_mutate(0, lambda d: d["entries"].append("x")), "historical .*duplicate or malformed"),
    "tip_duplicate_key": (_mutate(1, lambda d: d["entries"].append(copy.deepcopy(d["entries"][1]))), "pinned .*duplicate or malformed"),
    "hist_omits_principal": (_mutate(0, lambda d: d["entries"][0].pop("principal")), "fields differ"),
    "hist_omits_tenant": (_mutate(0, lambda d: d["entries"][0].pop("tenant")), "fields differ"),
    "tip_omits_principal": (_mutate(1, lambda d: d["entries"][0].pop("principal")), "fields differ"),
    "hist_extra_field": (_mutate(0, lambda d: d["entries"][0].update(note="x")), "fields differ"),
    "hist_alters_tenant": (_mutate(0, lambda d: d["entries"][0].update(tenant="tenant:other")), "alters entry field 'tenant'"),
    "hist_omits_actions": (_mutate(0, lambda d: d["entries"][0].pop("allowed_actions")), "action withdrawn"),
    "tip_withdraws_action": (_mutate(1, lambda d: d["entries"][0].update(allowed_actions=[])), "action withdrawn"),
    "hist_epoch_bool": (_mutate(0, lambda d: d.update(epoch=True)), "historical key registry epoch must be"),
    "no_epochs": (_both_drop_epoch, "epoch must be"),
}


def test_lineage_accepts_a_tip_that_only_adds_keys_and_actions(ns: dict[str, Any]) -> None:  # noqa: F811
    ns["_check_registry_lineage"](*_lineage())


@pytest.mark.parametrize("case", sorted(_LINEAGE_NEGATIVES))
def test_lineage_rejects_malformed_or_altered_snapshots(case: str, ns: dict[str, Any]) -> None:  # noqa: F811
    mutate, needle = _LINEAGE_NEGATIVES[case]
    pair = _lineage()
    mutate(pair)
    with pytest.raises(ClosedValidationError, match=needle):
        ns["_check_registry_lineage"](*pair)


def test_ratified_registry_epochs_form_one_continuous_lineage(ns: dict[str, Any]) -> None:  # noqa: F811
    """The published snapshots (epochs 1-5) keep schema parity, so the stricter entry check accepts them."""
    docs = [loads_strict(path.read_text(encoding="utf-8")) for path in (REPO_ROOT / "docs/governance/cell-objects/sha256").glob("*.json")]
    epochs = {doc["epoch"]: doc for doc in docs if doc.get("$schema") == REGISTRY_SCHEMA}
    assert {1, 2, 3, 4, 5} <= set(epochs)
    tip = max(epochs)
    for epoch in sorted(set(epochs) - {tip}):
        ns["_check_registry_lineage"](epochs[epoch], epochs[tip])
    for entry in epochs[tip]["entries"]:
        for grant in entry["allowed_actions"]:
            if grant["schema"] in ns["_TRUST_SCHEMA_ROLES"]:
                assert entry["role"] in ns["_TRUST_SCHEMA_ROLES"][grant["schema"]], grant["schema"]


def test_retention_verifier_preserves_role_diagnostics_and_enforces_exact_receipt_grants(
    ns: dict[str, Any], tmp_path: Path  # noqa: F811
) -> None:
    from tools.governance.pr45_worker_pr4_ops import WORKER_PR4_OPS_SOURCE

    ret_ns = dict(ns)
    exec(WORKER_PR4_OPS_SOURCE, ret_ns)
    inner = ret_ns["OpenSslP1SignatureVerifier"]()
    prefix = PR45_CLI_P1_DOMAIN_PREFIXES[_AUTH]

    cut_chain = _Chain(tmp_path / "cut", entry={"role": "cutover_authorizer"})
    inc_reg_loc = cut_chain.store.put_json_artifact(REGISTRY_SCHEMA, cut_chain.registry())
    inc_env = p1.sign_envelope(
        {
            "$schema": _AUTH,
            "action": "incident_rollback",
            "issued_at_utc": "2026-12-06T00:00:00Z",
            "integrity": {"key_id": cut_chain.kid, "key_registry_snapshot_locator": inc_reg_loc.to_dict()},
        },
        prefix,
        cut_chain.priv,
    )
    ret_verifier = ret_ns["_RetentionP1Verifier"](inner)
    with pytest.raises(ClosedValidationError, match="!= 'incident_rollback_authorizer'"):
        ret_verifier.verify_p1_envelope_signature(envelope=inc_env, domain_prefix=prefix, store=cut_chain.store)

    no_grant_chain = _Chain(
        tmp_path / "ng",
        entry={"role": "incident_rollback_authorizer", "allowed_actions": [{"schema": _AUTH, "action": "cutover_execution"}]},
    )
    ng_loc = no_grant_chain.store.put_json_artifact(REGISTRY_SCHEMA, no_grant_chain.registry())
    ng_env = p1.sign_envelope(
        {
            "$schema": _AUTH,
            "action": "incident_rollback",
            "issued_at_utc": "2026-12-06T00:00:00Z",
            "integrity": {"key_id": no_grant_chain.kid, "key_registry_snapshot_locator": ng_loc.to_dict()},
        },
        prefix,
        no_grant_chain.priv,
    )
    with pytest.raises(ClosedValidationError, match="lacks grant"):
        ret_verifier.verify_p1_envelope_signature(envelope=ng_env, domain_prefix=prefix, store=no_grant_chain.store)

    shadow_chain = _Chain(
        tmp_path / "sh",
        entry={"role": "action_authorizer", "allowed_actions": [{"schema": _AUTH, "action": "rollback_toggle"}]},
    )
    sh_loc = shadow_chain.store.put_json_artifact(REGISTRY_SCHEMA, shadow_chain.registry())
    sh_env = p1.sign_envelope(
        {
            "$schema": _AUTH,
            "action": "shadow_mode_enable",
            "issued_at_utc": "2026-12-06T00:00:00Z",
            "integrity": {"key_id": shadow_chain.kid, "key_registry_snapshot_locator": sh_loc.to_dict()},
        },
        prefix,
        shadow_chain.priv,
    )
    with pytest.raises(ClosedValidationError, match="lacks allowed_actions entry"):
        ret_verifier.verify_p1_envelope_signature(envelope=sh_env, domain_prefix=prefix, store=shadow_chain.store)
