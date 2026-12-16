"""Registry-pinned multi-key verification of the Gate 3 and shadow CLIs (trust anchor -> registry -> role signer)."""
from __future__ import annotations

import argparse
import ast
import base64
from collections.abc import Callable
import copy
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore, InMemoryCellObjectStore
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from tests.governance import _s13_cli_fixtures as s13, test_gate3_cli as g3
from tests.governance._pr45_fixtures import (
    REPO_ROOT, all_pr45_actions, build_clean_wheel, build_key_registry_entry, make_ed25519_keypair,
)
from tests.governance._registry_trust_fixtures import (
    REGISTRY_PREFIX, REGISTRY_SCHEMA, SUPPORT_ROLE, make_role_signers, roles_of,
)
from tests.governance.test_p1 import _worker_core_namespace
from tools.governance import cli as gov_cli, gate3_cli, p1, pr45_registry_trust as trust, shadow_cli
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.pr45_worker_gate4_ops import WORKER_GATE4_OPS_SOURCE
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

_GATE3 = sorted(gate3_cli.GATE3_CLI_COMMANDS)
_SHADOW = sorted(shadow_cli.SHADOW_CLI_COMMANDS)
_S = "smart_ads/{}/v1"
# Schemas whose dedicated role signer must show up in the report of each command.
_EXPECTED_SCHEMAS = {
    "verify-gate3-selection": ("clock_attestation", "gate3_freshness_profile", "gate3_evidence_packet", "gate3_selection_receipt"),
    "verify-live-read-activation": ("clock_attestation", "smart_ads_live_read_activation_receipt", "legacy_step2_implementation_evidence"),
    "verify-reservation-reconciliation": ("reservation_reconciliation_record", "authorization_reservation_record", "authorization_receipt"),
    "verify-fork-adjudication": ("decomposition_fork_adjudication",),
    "verify-shadow-activation": ("clock_attestation", "shadow_mode_activation_result", "authorization_receipt", "effect_proof"),
    "verify-daily-acceptance-chain": ("acceptance_profile", "business_calendar", "daily_acceptance_token"),
    "verify-weekly-acceptance-chain": ("acceptance_profile", "weekly_acceptance_token"),
    "verify-operational-read-proof-set": ("operational_read_proof_set", "daily_acceptance_token", "weekly_acceptance_token"),
    "verify-shadow-acceptance": ("shadow_acceptance_record", "shadow_mode_activation_result", "effect_proof"),
}


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("trust_whl"))


@pytest.fixture(scope="module")
def gate3_world(wheel: Path, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return g3._seed_world(tmp_path_factory.mktemp("g3_multi"), wheel, make_signer=make_role_signers)


@pytest.fixture(scope="module")
def shadow_world(tmp_path_factory: pytest.TempPathFactory) -> s13.S13World:
    return s13.seed_s13_world(tmp_path_factory.mktemp("s13_multi"), make_signer=make_role_signers)


def _run(
    cmd: str, wheel: Path, root: Path, params: dict[str, Any], tmp: Path, *, anchor: str | None, digest: str | None,
    extra: tuple[str, ...] = (),
) -> tuple[int, Path]:
    tmp.mkdir(parents=True, exist_ok=True)
    params_path, out = tmp / "params.json", tmp / "result.json"
    params_path.write_bytes(canonicalize(params))
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(root), "--params", str(params_path), "--out", str(out), *extra]
    argv += [] if anchor is None else ["--pubkey-raw-base64", anchor]
    argv += [] if digest is None else ["--key-registry-snapshot-digest", digest]
    return gov_cli.main(argv), out


def _check_signers(cmd: str, data: dict[str, Any], signer: dict[str, Any]) -> None:
    assert data["status"] == "PASS" and data["require_signed"] is True
    assert data["registry_pinned"] is True and data["pinned_registry_digest"] == signer["registry_digest"]
    assert data["pubkey_pinned"] is True and data["pinned_key_id"] == signer["anchor_key_id"]
    seen: dict[str, set[str]] = {}
    for row in data["registry_signers"]:
        assert row["role"] in roles_of(row["schema"]) and row["key_id"] == signer["role_key_ids"][row["role"]], row
        seen.setdefault(row["schema"], set()).add(row["role"])
    assert {_S.format(name) for name in _EXPECTED_SCHEMAS[cmd]} <= set(seen)
    roles = set().union(*seen.values())
    assert SUPPORT_ROLE not in roles and len({signer["role_key_ids"][r] for r in roles}) == len(roles)


@pytest.mark.parametrize("cmd", _GATE3)
def test_gate3_resolves_distinct_role_signers(cmd: str, gate3_world: dict[str, Any], wheel: Path, tmp_path: Path) -> None:
    signer = gate3_world["signer"]
    rc, out = _run(cmd, wheel, gate3_world["root"], gate3_world["ok"][cmd], tmp_path,
                   anchor=signer["anchor_pub"], digest=signer["registry_digest"])
    assert rc == 0
    _check_signers(cmd, loads_strict(out.read_text(encoding="utf-8")), signer)


@pytest.mark.parametrize("cmd", _SHADOW)
def test_shadow_resolves_distinct_role_signers(cmd: str, shadow_world: s13.S13World, wheel: Path, tmp_path: Path) -> None:
    signer = shadow_world.signer
    rc, out = _run(cmd, wheel, shadow_world.root, shadow_world.params_for(cmd), tmp_path,
                   anchor=signer["anchor_pub"], digest=signer["registry_digest"])
    assert rc == 0
    _check_signers(cmd, loads_strict(out.read_text(encoding="utf-8")), signer)


def _world_run(
    family: str, gate3_world: dict[str, Any], shadow_world: s13.S13World
) -> tuple[str, dict[str, Any], Path, dict[str, Any]]:
    if family == "gate3":
        cmd = "verify-gate3-selection"
        return cmd, gate3_world["signer"], gate3_world["root"], gate3_world["ok"][cmd]
    cmd = "verify-shadow-activation"
    return cmd, shadow_world.signer, shadow_world.root, shadow_world.params_for(cmd)


@pytest.mark.parametrize("family", ["gate3", "shadow"])
def test_real_wheel_rejects_wrong_digest_wrong_anchor_and_single_key(
    family: str, gate3_world: dict[str, Any], shadow_world: s13.S13World, wheel: Path, tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cmd, signer, root, params = _world_run(family, gate3_world, shadow_world)
    cases = [
        (signer["anchor_pub"], "sha256:" + "0" * 64, "does not match the pinned digest"),
        (signer["pubkey_b64"], signer["registry_digest"], "not signed by the pinned trust anchor"),
        (signer["anchor_pub"], None, "key_id mismatch against pubkey"),  # one key can never verify a role-separated chain
    ]
    for idx, (anchor, digest, needle) in enumerate(cases):
        rc, out = _run(cmd, wheel, root, params, tmp_path / str(idx), anchor=anchor, digest=digest)
        assert rc == 1 and not out.exists()
        assert needle in capsys.readouterr().err


def _flip_signature(registry: dict[str, Any]) -> dict[str, Any]:
    forged = copy.deepcopy(registry)
    sig = bytearray(base64.b64decode(forged["integrity"]["signature_base64"]))
    sig[0] ^= 0x01
    forged["integrity"]["signature_base64"] = base64.b64encode(bytes(sig)).decode("ascii")
    return forged


def _seed_reconciliation(tmp: Path, **signer_kwargs: Any) -> tuple[dict[str, Any], Path, dict[str, Any]]:
    store = FilesystemCellObjectStore(tmp / "store")
    signer = make_role_signers(tmp / "keys", store, **signer_kwargs)
    run = g3._loc("smart_ads/migration_run_context/v1", "run")
    rec = g3._seed_reconciliation(store, signer, run)
    return signer, tmp / "store", {"reconciliation_locator": rec["recon"].to_dict(), "replacement_authorization": rec["good"]}


@pytest.mark.parametrize(
    "kwargs,needle",
    [
        ({"mutate_signed_registry": _flip_signature}, "trust-anchor signature rejected"),
        ({"mutate_signed_registry": lambda r: {**r, "epoch": 6}}, "integrity.content_digest mismatch"),
        ({"swap_roles": {"reconciliation_authority": "readiness_authorizer"}}, "lacks allowed_actions"),
        ({"swap_roles": {"reconciliation_authority": "readiness_authorizer"},
          "extra_grants": {"readiness_authorizer": "smart_ads/reservation_reconciliation_record/v1"}}, "cannot sign"),
    ],
    ids=["tampered_signature", "tampered_body", "signer_of_another_role", "granted_signer_of_another_role"],
)
def test_real_wheel_rejects_forged_registry_even_when_its_digest_is_pinned(
    kwargs: dict[str, Any], needle: str, wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    signer, root, params = _seed_reconciliation(tmp_path, **kwargs)
    rc, out = _run("verify-reservation-reconciliation", wheel, root, params, tmp_path / "run",
                   anchor=signer["anchor_pub"], digest=signer["registry_digest"])
    assert rc == 1 and not out.exists()
    assert needle in capsys.readouterr().err


# --- CLI trust flags ---


@pytest.mark.parametrize("module,cmd", [(gate3_cli, "verify-gate3-selection"), (shadow_cli, "verify-shadow-activation")])
def test_cli_rejects_contradictory_trust_flags_before_the_worker(
    module: Any, cmd: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(module, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    dummy = tmp_path / "dummy.whl"
    dummy.write_bytes(b"x")
    (tmp_path / "store").mkdir()
    anchor, digest = base64.b64encode(b"\x07" * 32).decode("ascii"), "sha256:" + "a" * 64
    run = partial(_run, cmd, dummy, tmp_path / "store")
    cases: list[tuple[dict[str, Any], dict[str, Any], str]] = [
        ({}, {"anchor": None, "digest": digest}, "requires the trust anchor"),
        ({}, {"anchor": "PUB", "digest": digest}, "base64"),
        ({}, {"anchor": base64.b64encode(b"short").decode(), "digest": digest}, "32-byte"),
        ({}, {"anchor": anchor, "digest": "sha256:" + "A" * 64}, "64_lowercase_hex"),
        ({}, {"anchor": anchor, "digest": digest, "extra": ("--allow-unpinned",)}, "--allow-unpinned contradicts"),
        ({}, {"anchor": anchor, "digest": digest, "extra": ("--allow-unsigned",)}, "--allow-unsigned contradicts"),
        ({"_cli_pinned_registry_digest": digest}, {"anchor": anchor, "digest": None}, "CLI-owned names forbidden"),
        ({"allow_unpinned": False}, {"anchor": anchor, "digest": digest}, "allow_unpinned is forbidden"),
    ]
    for params, kwargs, needle in cases:
        rc, _ = run(params, tmp_path, **kwargs)
        assert rc == 1 and needle in capsys.readouterr().err, needle


@pytest.mark.parametrize("module,cmd", [(gate3_cli, "verify-fork-adjudication"), (shadow_cli, "verify-shadow-acceptance")])
def test_cli_hands_the_pin_and_the_anchor_to_the_worker(
    module: Any, cmd: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(module, "invoke_pr45_worker", lambda **kw: seen.update(kw) or {"status": "PASS"})
    dummy = tmp_path / "dummy.whl"
    dummy.write_bytes(b"x")
    (tmp_path / "store").mkdir()
    anchor, digest = base64.b64encode(b"\x07" * 32).decode("ascii"), "sha256:" + "a" * 64
    assert _run(cmd, dummy, tmp_path / "store", {"x": 1}, tmp_path, anchor=anchor, digest=digest)[0] == 0
    assert seen["params"] == {"x": 1, trust.PINNED_REGISTRY_PARAM: digest}
    assert seen["pubkey_raw_base64"] == anchor and seen["require_signed"] is True


def test_single_key_shadow_run_cannot_smuggle_allow_unpinned_through_params(
    shadow_world: s13.S13World, wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    params = {**shadow_world.params_for("verify-shadow-activation"), "allow_unpinned": True}
    rc, out = _run("verify-shadow-activation", wheel, shadow_world.root, params, tmp_path,
                   anchor=shadow_world.signer["pubkey_b64"], digest=None)
    assert rc == 1 and not out.exists()
    assert "allow_unpinned contradicts the pinned" in capsys.readouterr().err


# --- Embedded verifier, in process ---


@pytest.fixture(scope="module")
def ns() -> dict[str, Any]:
    namespace = _worker_core_namespace()
    exec(trust.WORKER_REGISTRY_TRUST_SOURCE, namespace)
    return namespace


class _Chain:
    """One signed clock under a registry whose body and integrity each test can reshape."""

    def __init__(self, tmp: Path, *, entry: dict[str, Any] | None = None) -> None:
        self.anchor_priv, anchor_raw, self.anchor_kid = make_ed25519_keypair(tmp, "anchor")
        self.priv, raw32, self.kid = make_ed25519_keypair(tmp, "clock")
        self.anchor_pub = base64.b64encode(anchor_raw).decode("ascii")
        self.store = InMemoryCellObjectStore()
        self.entry = {**build_key_registry_entry(
            key_id=self.kid, raw32=raw32, actions=all_pr45_actions(), role="clock",
        ), **(entry or {})}

    def registry(self, key: Path | None = None, kid: str | None = None) -> dict[str, Any]:
        return p1.sign_envelope({
            "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:x", "epoch": 1, "issued_at_utc": "2026-09-01T00:00:00Z",
            "entries": [self.entry], "integrity": {"key_id": kid or self.anchor_kid, "key_registry_snapshot_locator": None},
        }, REGISTRY_PREFIX, key or self.anchor_priv)

    def verify(self, ns: dict[str, Any], registry: dict[str, Any], body: dict[str, Any]) -> Any:
        loc: ArtifactLocator = self.store.put_json_artifact(REGISTRY_SCHEMA, registry)
        prefix = PR45_CLI_P1_DOMAIN_PREFIXES[body["$schema"]]
        env = p1.sign_envelope(
            {**body, "integrity": {"key_id": self.kid, "key_registry_snapshot_locator": loc.to_dict()}}, prefix, self.priv)
        verifier = ns["_RegistryRoleVerifier"](self.anchor_pub, loc.content_digest)
        verifier.verify_p1_envelope_signature(envelope=env, domain_prefix=prefix, store=self.store)
        return verifier


_CLOCK = {"$schema": "smart_ads/clock_attestation/v1", "now_utc": "2026-11-10T00:00:00Z"}


def _drop_signature(chain: _Chain) -> dict[str, Any]:
    reg = chain.registry()
    return {**reg, "integrity": {k: v for k, v in reg["integrity"].items() if k in ("key_id", "key_registry_snapshot_locator")}}


def _self_signed(chain: _Chain) -> dict[str, Any]:
    return chain.registry(chain.priv, chain.kid)


def _self_signed_as_anchor(chain: _Chain) -> dict[str, Any]:
    return chain.registry(chain.priv, chain.anchor_kid)


def _self_referencing(chain: _Chain) -> dict[str, Any]:
    reg = copy.deepcopy(chain.registry())
    reg["integrity"]["key_registry_snapshot_locator"] = g3._loc(REGISTRY_SCHEMA, "other").to_dict()
    return reg


@pytest.mark.parametrize(
    "forge,needle",
    [
        (_drop_signature, "unsigned or malformed"), (_self_referencing, "unsigned or malformed"),
        (_self_signed, "not signed by the pinned trust anchor"), (_self_signed_as_anchor, "trust-anchor signature rejected"),
    ],
)
def test_registry_must_carry_the_external_anchor_signature(
    forge: Callable[[_Chain], dict[str, Any]], needle: str, ns: dict[str, Any], tmp_path: Path
) -> None:
    chain = _Chain(tmp_path)
    assert chain.verify(ns, chain.registry(), _CLOCK).signer_report() == [
        {"schema": _CLOCK["$schema"], "role": "clock", "key_id": chain.kid}]
    with pytest.raises(ClosedValidationError, match=needle):
        chain.verify(ns, forge(chain), _CLOCK)


def test_every_envelope_instant_is_bounded_by_the_signer_validity(ns: dict[str, Any], tmp_path: Path) -> None:
    chain = _Chain(tmp_path, entry={
        "role": "consumer_routing_verifier", "validity": {"from": "2026-10-01T00:00:00Z", "until": "2026-11-01T00:00:00Z"}})
    body = {"$schema": "smart_ads/shadow_mode_activation_result/v1", "activated_at_utc": "2026-10-15T00:00:00.000000Z",
            "shadow_authorization_expires_at_utc": "2026-12-31T00:00:00Z"}
    chain.verify(ns, chain.registry(), body)
    for bad in ("2026-11-02T00:00:00.000000Z", "2026-08-01T00:00:00.000000Z"):
        with pytest.raises(ClosedValidationError, match="outside signer validity|after envelope timestamp"):
            chain.verify(ns, chain.registry(), {**body, "activated_at_utc": bad})
    with pytest.raises(ClosedValidationError, match="no recognized timestamp"):
        chain.verify(ns, chain.registry(), {"$schema": body["$schema"]})


@pytest.mark.parametrize(
    "entry,needle", [({"role": " "}, "has no role"), ({"lifecycle_state": "revoked"}, "not active")])
def test_signer_entry_must_be_active_and_name_a_role(
    entry: dict[str, Any], needle: str, ns: dict[str, Any], tmp_path: Path
) -> None:
    chain = _Chain(tmp_path, entry=entry)
    with pytest.raises(ClosedValidationError, match=needle):
        chain.verify(ns, chain.registry(), _CLOCK)


def test_pin_and_anchor_are_inseparable_in_the_worker(ns: dict[str, Any]) -> None:
    anchor, digest = base64.b64encode(b"\x07" * 32).decode("ascii"), "sha256:" + "a" * 64
    for kwargs in ({"registry_anchor_b64": anchor}, {"pinned_registry_digest": digest}):
        with pytest.raises(ClosedValidationError, match="required together"):
            ns["OpenSslP1SignatureVerifier"](**kwargs)
    base = {"params": {trust.PINNED_REGISTRY_PARAM: digest}, "require_signed": True, "verifier": None}
    with pytest.raises(ClosedValidationError, match="required together"):
        ns["_resolve_worker_trust"]({**base, "req": {}})
    with pytest.raises(ClosedValidationError, match="contradicts unsigned mode"):
        ns["_resolve_worker_trust"]({**base, "require_signed": False, "req": {"pubkey_raw_base64": anchor}})


def test_trust_source_stays_in_lockstep_with_gate4_and_the_ast_budget(ns: dict[str, Any]) -> None:
    gate4 = {
        node.targets[0].id: node.value for node in ast.parse(WORKER_GATE4_OPS_SOURCE).body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
    }

    def constant(name: str) -> Any:
        value = gate4[name]
        return ast.literal_eval(value.args[0] if isinstance(value, ast.Call) else value)

    assert ns["_TRUST_TIMELESS_SCHEMAS"] == constant("_GATE4_TIMELESS_SCHEMAS")
    assert ns["_TRUST_TS_EXCLUDED"] == constant("_GATE4_TS_EXCLUDED") and ns["_TRUST_NESTED_TS"] == constant("_GATE4_NESTED_TS")
    assert {f for f in constant("_GATE4_TS_FIELDS") if not f.endswith("_at_utc")} == set(ns["_TRUST_TS_FIELDS"])
    for tree in (ast.parse(trust.WORKER_REGISTRY_TRUST_SOURCE), ast.parse(Path(trust.__file__).read_text(encoding="utf-8"))):
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert)
            if isinstance(node, ast.FunctionDef):
                assert (node.end_lineno or node.lineno) - node.lineno < 49, node.name


def test_flags_are_registered_for_all_nine_commands() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    gate3_cli.register_gate3_subparsers(sub)
    shadow_cli.register_shadow_subparsers(sub)
    for cmd in (*_GATE3, *_SHADOW):
        args = parser.parse_args([cmd, "--wheel", "w", "--store-root", "s", "--params", "p"])
        assert args.key_registry_snapshot_digest is None and args.require_signed is True
    assert (REPO_ROOT / "tools/governance/pr45_registry_trust.py").is_file()


def test_pinned_tip_accepts_continuous_anchor_signed_historical_registry_only(
    ns: dict[str, Any], tmp_path: Path
) -> None:
    anchor_priv, anchor_raw, anchor_kid = make_ed25519_keypair(tmp_path, "hist_anchor")
    anchor_pub = base64.b64encode(anchor_raw).decode("ascii")
    s3_priv, s3_raw, s3_kid = make_ed25519_keypair(tmp_path, "step2")
    s6_priv, s6_raw, s6_kid = make_ed25519_keypair(tmp_path, "clock6")
    other_priv, _, _ = make_ed25519_keypair(tmp_path, "other_anchor")
    store = InMemoryCellObjectStore()
    e3 = build_key_registry_entry(
        key_id=s3_kid, raw32=s3_raw,
        actions=[("smart_ads/legacy_step2_implementation_evidence/v1", "legacy_step2_evidence_resolve")],
        role="legacy_evidence_verifier",
    )
    e6 = build_key_registry_entry(
        key_id=s6_kid, raw32=s6_raw, actions=[("smart_ads/clock_attestation/v1", "sign")], role="clock",
    )
    reg3 = p1.sign_envelope({
        "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:x", "epoch": 3, "issued_at_utc": "2026-09-07T00:00:00Z",
        "entries": [e3], "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
    }, REGISTRY_PREFIX, anchor_priv)
    loc3 = store.put_json_artifact(REGISTRY_SCHEMA, reg3)
    reg6 = p1.sign_envelope({
        "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:x", "epoch": 6, "issued_at_utc": "2026-12-15T00:00:00Z",
        "entries": [e3, e6], "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
    }, REGISTRY_PREFIX, anchor_priv)
    loc6 = store.put_json_artifact(REGISTRY_SCHEMA, reg6)
    step2_env = p1.sign_envelope({
        "$schema": "smart_ads/legacy_step2_implementation_evidence/v1",
        "resolved_at_utc": "2026-09-07T01:00:00Z",
        "integrity": {"key_id": s3_kid, "key_registry_snapshot_locator": loc3.to_dict()},
    }, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"], s3_priv)
    verifier = ns["_RegistryRoleVerifier"](anchor_pub, loc6.content_digest)
    verifier.verify_p1_envelope_signature(
        envelope=step2_env,
        domain_prefix=PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"],
        store=store,
    )
    assert verifier.signer_report() == [{
        "schema": "smart_ads/legacy_step2_implementation_evidence/v1",
        "role": "legacy_evidence_verifier",
        "key_id": s3_kid,
    }]
    # Epoch 7 > pinned Epoch 6, mismatched anchor signature, or dropped key must still fail closed.
    reg7 = p1.sign_envelope({
        "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:x", "epoch": 7, "issued_at_utc": "2026-12-16T00:00:00Z",
        "entries": [e3, e6], "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
    }, REGISTRY_PREFIX, anchor_priv)
    loc7 = store.put_json_artifact(REGISTRY_SCHEMA, reg7)
    step2_e7 = p1.sign_envelope({
        "$schema": "smart_ads/legacy_step2_implementation_evidence/v1",
        "resolved_at_utc": "2026-12-16T01:00:00Z",
        "integrity": {"key_id": s3_kid, "key_registry_snapshot_locator": loc7.to_dict()},
    }, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"], s3_priv)
    with pytest.raises(ClosedValidationError, match="not strictly before pinned tip"):
        verifier.verify_p1_envelope_signature(
            envelope=step2_e7,
            domain_prefix=PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"],
            store=store,
        )
    reg3_bad_sig = p1.sign_envelope({
        "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:x", "epoch": 3, "issued_at_utc": "2026-09-07T00:00:00Z",
        "entries": [e3], "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
    }, REGISTRY_PREFIX, other_priv)
    loc3_bad = store.put_json_artifact(REGISTRY_SCHEMA, reg3_bad_sig)
    step2_bad_hist = p1.sign_envelope({
        "$schema": "smart_ads/legacy_step2_implementation_evidence/v1",
        "resolved_at_utc": "2026-09-07T01:00:00Z",
        "integrity": {"key_id": s3_kid, "key_registry_snapshot_locator": loc3_bad.to_dict()},
    }, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"], s3_priv)
    with pytest.raises(ClosedValidationError, match="trust-anchor signature rejected"):
        verifier.verify_p1_envelope_signature(
            envelope=step2_bad_hist,
            domain_prefix=PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"],
            store=store,
        )
    # Historical registry introducing a key absent from pinned tip must fail closed.
    orphan_priv, orphan_raw, orphan_kid = make_ed25519_keypair(tmp_path, "orphan3")
    e_orphan = build_key_registry_entry(
        key_id=orphan_kid, raw32=orphan_raw,
        actions=[("smart_ads/legacy_step2_implementation_evidence/v1", "legacy_step2_evidence_resolve")],
        role="legacy_evidence_verifier",
    )
    reg3_orphan = p1.sign_envelope({
        "$schema": REGISTRY_SCHEMA, "trust_anchor_id": "anchor:x", "epoch": 3, "issued_at_utc": "2026-09-07T00:00:00Z",
        "entries": [e_orphan], "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
    }, REGISTRY_PREFIX, anchor_priv)
    loc3_orphan = store.put_json_artifact(REGISTRY_SCHEMA, reg3_orphan)
    step2_orphan = p1.sign_envelope({
        "$schema": "smart_ads/legacy_step2_implementation_evidence/v1",
        "resolved_at_utc": "2026-09-07T01:00:00Z",
        "integrity": {"key_id": orphan_kid, "key_registry_snapshot_locator": loc3_orphan.to_dict()},
    }, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"], orphan_priv)
    with pytest.raises(ClosedValidationError, match="drops a key absent from pinned tip"):
        verifier.verify_p1_envelope_signature(
            envelope=step2_orphan,
            domain_prefix=PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_step2_implementation_evidence/v1"],
            store=store,
        )
