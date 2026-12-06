"""S17 trust, key-lineage, heartbeat-bounding and replay-shape rules exercised through the real CLI / wheel worker."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts.jcs import ArtifactLocator
from tests.governance import _s17_cli_fixtures as fx
from tests.governance._pr45_fixtures import build_clean_wheel
from tools.governance import pr45_worker_retirement_ops as ret_ops, retirement_cli
from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import invoke_pr45_worker

_CONTRACT, _READBACK = "verify-legacy-surface-enumeration-contract", "verify-legacy-deployment-readback"
_POLICY_OWNER = "legacy_surface_policy_owner"
_KEY_EXPIRED_AT = "2026-12-10T00:00:00Z"  # before the contract's issued_at_utc (T_STAB_END - 1h)
# Epoch 2 is issued 30s after S16 completion; the contract (no clock) is issued at that instant under epoch 2.
_ROTATION_GAP_US = 30_000_000
_MAIN_TAIL = 'if __name__ == "__main__":\n    raise SystemExit(_run_post_cutover_worker_main(RETIREMENT_ACTION_HANDLERS))\n'
_PROBE_TAIL = '''
def _probe_ts(ctx: Mapping[str, Any]) -> dict[str, Any]:
    env = ctx["store"].get_json_artifact(_parse_locator(ctx["params"]["loc"]))
    return {"status": "PASS", "labels": [lbl for lbl, _ in _post_cutover_ts_candidates(env)], "stamps": _post_cutover_envelope_ts_us(env)}


if __name__ == "__main__":
    raise SystemExit(_run_post_cutover_worker_main({"probe_ts": _probe_ts}))
'''


def _expect(c: object, m: str = "expectation failed") -> None:
    if not c:
        raise AssertionError(m)


def _invoke(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="retirement-trust")
    retirement_cli.register_retirement_subparsers(p.add_subparsers(dest="command", required=True))
    a = p.parse_args(argv)
    return int(a.func(a))


def _run_cli(
    w: fx.S17World, wheel: Path, cmd: str, tmp: Path, *, digest: str | None = None,
    head: ArtifactLocator | None = None, params: dict[str, Any] | None = None,
) -> tuple[int, Path]:
    tmp.mkdir(parents=True, exist_ok=True)
    p_file, out = fx.write_json(tmp / "params.json", w.params_for(cmd) if params is None else params), tmp / "out.json"
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(w.root), "--params", str(p_file), "--out", str(out),
            "--key-registry-snapshot-digest", digest or w.registry_digest, "--worker-timeout", "300"]
    if head is not None:
        argv += ["--current-key-state-head-digest", head.content_digest]
    return _invoke(argv), out


def _expect_fail_closed(rc: int, out: Path, capsys: pytest.CaptureFixture[str], needle: str) -> None:
    err = capsys.readouterr().err
    _expect(rc == 1 and not out.exists(), f"expected fail-closed, got rc={rc} out={out.exists()}: {err!r}")
    _expect(needle in err, f"{needle!r} not found in {err!r}")


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("s17_trust_whl"))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("s17_trust_keys"))


@pytest.fixture(scope="module")
def world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S17World:
    return fx.seed_s17_world(tmp_path_factory.mktemp("s17_trust_world"), keys)


def test_expired_signing_key_fails_closed(
    keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    w = fx.seed_s17_world(tmp_path / "expired", keys, key_until={_POLICY_OWNER: _KEY_EXPIRED_AT})
    rc, out = _run_cli(w, built_wheel, _CONTRACT, tmp_path / "run")
    _expect_fail_closed(rc, out, capsys, "envelope timestamp outside signer validity interval")


def test_missing_s17_grant_fails_closed(
    keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong_grant = ((fx._SA + "legacy_deployment_readback/v1", "sign"),)
    w = fx.seed_s17_world(tmp_path / "no_grant", keys, action_overrides={_POLICY_OWNER: wrong_grant})
    rc, out = _run_cli(w, built_wheel, _CONTRACT, tmp_path / "run")
    _expect_fail_closed(rc, out, capsys, f"role_key_ids[{_POLICY_OWNER!r}]: key lacks required grant")


def test_rotated_registry_head_passes_and_pre_head_lineage_fails_closed(
    keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """S15/S16 on epoch 1, S17 on pinned epoch 2: the full [r1, r2] head passes; an r2-only head needs pre-heads."""
    rot = fx.seed_s17_world(tmp_path / "rot", keys, rotate_at_us=fx.T_STAB_END_US + _ROTATION_GAP_US)
    rc, out = _run_cli(rot, built_wheel, _CONTRACT, tmp_path / "pos", head=rot.head_loc)
    err = capsys.readouterr().err
    _expect(rc == 0 and out.exists(), f"rotated head run must PASS: rc={rc} err={err!r}")
    doc = loads_strict(out.read_text(encoding="utf-8"))
    _expect(doc["status"] == "PASS" and doc["pinned_registry_digest"] == rot.registry_digest, f"rotated PASS: {doc!r}")
    head_r2_only = fx.put_key_state_chain(FilesystemCellObjectStore(rot.root), keys, [rot.registry_loc])
    rc_n, out_n = _run_cli(rot, built_wheel, _CONTRACT, tmp_path / "neg", head=head_r2_only)
    _expect_fail_closed(rc_n, out_n, capsys, "current_key_state_head: pre-head registry count mismatch")


def test_worker_bounds_every_retirement_monitor_heartbeat(world: fx.S17World, built_wheel: Path) -> None:
    """Fails if the `monitor_heartbeats[].heartbeat_at_utc` nested-timestamp registration is dropped from the ops."""
    src = ret_ops.WORKER_RETIREMENT_OPS_SOURCE
    _expect(src.endswith(_MAIN_TAIL), "retirement ops main tail changed; update the probe")
    res = invoke_pr45_worker(
        wheel_path=built_wheel, store_root=world.root, action="probe_ts", require_signed=True,
        params={"loc": world.locs["ret_bucket_0"].to_dict()}, ops_source=src[: -len(_MAIN_TAIL)] + _PROBE_TAIL,
    )
    bucket = FilesystemCellObjectStore(world.root, read_only=True).get_json_artifact(world.locs["ret_bucket_0"])
    hb_labels = {f"envelope.monitor_heartbeats[{i}].heartbeat_at_utc" for i in range(len(bucket["monitor_heartbeats"]))}
    _expect(len(hb_labels) == 2 and hb_labels <= set(res["labels"]), f"heartbeats not bounded: {res['labels']!r}")
    _expect("envelope.evaluated_at_utc" in res["labels"], f"evaluated_at_utc missing: {res['labels']!r}")
    _expect(min(res["stamps"]) < max(res["stamps"]), "heartbeat instants precede evaluated_at_utc")


def _replays_cases(world: fx.S17World) -> list[tuple[object, str]]:
    key = next(iter(world.replays))
    good = world.replays[key]
    shape_err = "expected deployment_source_locators and effective_operations"
    return [
        ([], "surface_enumerator_replays: expected JSON object"),
        ({"no-pipe": good}, "surface_enumerator_replays: invalid replay key"),
        ({f"{key}|extra": good}, "surface_enumerator_replays: invalid replay key"),
        ({key: "not-an-object"}, shape_err),
        ({key: {"deployment_source_locators": good["deployment_source_locators"]}}, shape_err),
        ({key: {**good, "extra": 1}}, shape_err),
        ({key: {**good, "deployment_source_locators": {}}}, "expected JSON arrays"),
        ({key: {**good, "effective_operations": "x"}}, "expected JSON arrays"),
    ]


def test_malformed_surface_enumerator_replays_fail_closed(
    world: fx.S17World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for i, (replays, needle) in enumerate(_replays_cases(world)):
        params = {**world.params_for(_READBACK), "surface_enumerator_replays": replays}
        rc, out = _run_cli(world, built_wheel, _READBACK, tmp_path / f"case{i}", params=params)
        _expect_fail_closed(rc, out, capsys, needle)
