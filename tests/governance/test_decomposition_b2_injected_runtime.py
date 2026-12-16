"""B2 verification commands over an injected `ProtectedRuntime` that keeps no local state."""
from __future__ import annotations

import argparse
import base64
import copy
from pathlib import Path
from typing import Any, Callable

import pytest

from tools.governance import cli, decomposition as dec, decomposition_b2_cli as b2_cli, decomposition_scope as scope
from tools.governance.decomposition_envelope import build_decomposition_manifest_envelope
from tools.governance.decomposition_head import DECOMPOSITION_HEAD_DOMAIN_PREFIX, build_decomposition_head_envelope
from tools.governance.decomposition_local_runtime import LocalFileProtectedRuntime, init_local_d4_runtime
from tools.governance.decomposition_runtime import MANIFEST, ClockInterval, Floor
from tools.governance.jcs import canonicalize, loads_strict

from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    build_ephemeral_b2_world,
    make_sequence_clock_provider,
    sign_and_put,
)
from tests.governance.test_decomposition_b2_cli import _make_44_path_git_repo, _write_json, _write_world_files


class MemoryRuntime:
    """Dict-backed `ProtectedRuntime` with the Stage-5 surface; records calls and whether it was closed."""

    AUTHORITY_MODE = "injected_memory_test"
    clock_mode = "injected_fixed"

    def __init__(self, world: dict[str, Any]) -> None:
        self.pins = world["pins"]
        self._config = canonicalize(world["config"])
        self.head = world["head"][1]
        self.checkpoint = world["checkpoint"][1]
        self.floor = Floor(1, self.head["content_digest"], "mem:1")
        self.decomposition: tuple[dict[str, Any] | None, int] = (None, 0)
        self.calls: list[str] = []
        self.closed = False

    def configuration_bytes(self) -> bytes:
        return self._config

    def installation_authority(self) -> str:
        return self.pins.installation_authority

    def authenticated_clock(self) -> ClockInterval:
        self.calls.append("clock")
        return ClockInterval(DEFAULT_NOW, DEFAULT_NOW)

    def read_head(self, register: str) -> dict[str, Any]:
        assert register == self.pins.head_register
        return copy.deepcopy(self.head)

    def observe_head_and_clock(self, register: str) -> tuple[dict[str, Any], ClockInterval]:
        return self.read_head(register), self.authenticated_clock()

    def observe_coherent_state_and_clock(self) -> dict[str, Any]:
        self.calls.append("snapshot")
        return {
            "clock": self.authenticated_clock(), "key_state_head_locator": copy.deepcopy(self.head), "floor": self.floor,
            "decomposition_head_locator": copy.deepcopy(self.decomposition[0]),
            "decomposition_floor_epoch": self.decomposition[1],
        }

    def read_checkpoint(self, register: str) -> tuple[dict[str, Any], Floor]:
        assert register == self.pins.checkpoint_register
        return copy.deepcopy(self.checkpoint), self.floor

    def read_decomposition_head(self, register: str) -> tuple[dict[str, Any] | None, int]:
        assert register == self.pins.decomposition_head_register
        return copy.deepcopy(self.decomposition)

    def compare_and_swap(
        self, register: str, expected: Floor, new: Floor, head_register: str, expected_head_locator: dict[str, Any]
    ) -> bool:
        assert (register, head_register) == (self.pins.checkpoint_register, self.pins.head_register)
        self.calls.append("cas")
        if expected != self.floor or expected_head_locator != self.head:
            return False
        self.floor = Floor(new.epoch, new.head_digest, "mem:2")
        return True

    def close(self) -> None:
        self.closed = True


class StageFiveMemoryRuntime(MemoryRuntime):
    """Adds the Stage-5 CAS that an adapter may or may not provide."""

    def compare_and_swap_decomposition_head(
        self, *, expected_floor: Floor, expected_key_head_locator: dict[str, Any],
        expected_decomposition_head_locator: dict[str, Any] | None, expected_decomposition_floor_epoch: int,
        new_decomposition_head_locator: dict[str, Any], new_decomposition_floor_epoch: int,
        post_lock_check: Callable[[dict[str, Any], ClockInterval], None],
        recheck_freshness_and_authority: Callable[[ClockInterval], None],
    ) -> dict[str, Any]:
        self.calls.append("stage5-cas")
        assert (expected_floor, expected_key_head_locator) == (self.floor, self.head)
        assert (expected_decomposition_head_locator, expected_decomposition_floor_epoch) == self.decomposition
        clock = self.authenticated_clock()
        state = {
            "key_state_head_locator": self.head, "checkpoint_locator": self.checkpoint,
            "floor": {"epoch": self.floor.epoch, "head_digest": self.floor.head_digest, "version": self.floor.version},
            "decomposition_head_locator": self.decomposition[0], "decomposition_floor_epoch": self.decomposition[1],
            "allow_synthetic_dispositions": self.pins.allow_synthetic_dispositions,
            "config_bytes_b64": base64.b64encode(self._config).decode("ascii"),
        }
        post_lock_check(copy.deepcopy(state), clock)
        recheck_freshness_and_authority(clock)
        self.decomposition = (copy.deepcopy(new_decomposition_head_locator), new_decomposition_floor_epoch)
        self.floor = Floor(self.floor.epoch, self.floor.head_digest, "mem:3")
        return {"swapped": True, "cas_version": self.floor.version}


def _seed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], list[str], list[str]]:
    """Return the world plus the admission and d4-tip argument lists, without any local runtime or clock flag."""
    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    repo, entries = _make_44_path_git_repo(tmp_path, monkeypatch)
    source = scope.resolve_scope(repo)
    draft = {
        "artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT,
        "inventory": dec.resolve_inventory(source), "entries": entries,
    }
    manifest = build_decomposition_manifest_envelope(
        source, draft, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
        registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    _, man_loc = sign_and_put(world["store"], manifest, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    head = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=man_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis",
        signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    )
    _, head_loc = sign_and_put(world["store"], head, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    world["decomposition_head_loc"] = head_loc
    shared = [
        "--legacy-repo", str(repo), "--store-root", str(world["store_root"]), "--pins", str(files["pins"]),
        "--adr", str(files["adr"]), "--inventory-locator", str(files["inv_loc"]), "--allow-synthetic-dispositions",
    ]
    man_path, head_path = _write_json(tmp_path / "man_loc.json", man_loc), _write_json(tmp_path / "tip_loc.json", head_loc)
    return (
        world,
        ["verify-decomposition-admission", "--manifest-locator", str(man_path), *shared],
        ["verify-decomposition-head", "--mode", "d4-tip", "--head-locator", str(head_path), *shared],
    )


def _parser(runtime: Any) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    b2_cli.register_b2_subparsers(parser.add_subparsers(dest="command", required=True), runtime=runtime)
    return parser


def _invoke(runtime: Any, argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any], str]:
    args = _parser(runtime).parse_args(argv)
    capsys.readouterr()
    rc = args.func(args)
    captured = capsys.readouterr()
    return rc, loads_strict(captured.out) if captured.out.strip() else {}, captured.err


def _forbid_local_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("an injected runtime must not open local runtime state or a local clock")

    monkeypatch.setattr(b2_cli, "LocalFileProtectedRuntime", _forbidden)
    monkeypatch.setattr(b2_cli, "make_clock_provider", _forbidden)


def _tree(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*") if ".git" not in p.parts}


def test_admission_and_d4_tip_run_on_the_injected_runtime_without_local_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world, admission, tip = _seed(tmp_path, monkeypatch)
    _forbid_local_runtime(monkeypatch)
    runtime = StageFiveMemoryRuntime(world)
    before = _tree(tmp_path)

    rc, res, err = _invoke(runtime, admission, capsys)
    assert rc == 0, err
    assert res["verification_status"] == "VERIFIED" and res["effect_authorized"] is False
    assert (res["authority_mode"], res["clock_mode"]) == ("injected_memory_test", "injected_fixed")
    assert runtime.calls.count("cas") == 1 and runtime.floor.version == "mem:2"

    rc, res, err = _invoke(runtime, tip, capsys)
    assert rc == 0, err
    assert res["mode"] == "d4-tip" and res["authority_mode"] == "injected_memory_test"
    assert res["cas_swapped"] is False and runtime.decomposition == (None, 0) and "snapshot" in runtime.calls

    rc, res, err = _invoke(runtime, [*tip, "--advance-cas"], capsys)
    assert rc == 0, err
    assert res["cas_swapped"] is True and res["cas_version"] == "mem:3"
    assert runtime.decomposition == (world["decomposition_head_loc"], 1)
    assert runtime.closed is False and _tree(tmp_path) == before


def test_injected_runtime_failures_stay_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world, admission, tip = _seed(tmp_path, monkeypatch)
    _forbid_local_runtime(monkeypatch)

    no_stage5 = MemoryRuntime(world)
    rc, _, err = _invoke(no_stage5, [*tip, "--advance-cas"], capsys)
    assert rc == 1 and "runtime must support Stage-5 CAS" in err and no_stage5.decomposition == (None, 0)

    conflicted = MemoryRuntime(world)
    monkeypatch.setattr(conflicted, "compare_and_swap", lambda *_a: False)
    rc, _, err = _invoke(conflicted, admission, capsys)
    assert rc == 1 and "protected CAS conflict" in err

    foreign = MemoryRuntime(world)
    monkeypatch.setattr(foreign, "installation_authority", lambda: "someone-else")
    rc, _, err = _invoke(foreign, admission, capsys)
    assert rc == 1 and err.startswith("error: ") and "cas" not in foreign.calls
    assert not any(rt.closed for rt in (no_stage5, conflicted, foreign))


@pytest.mark.parametrize(
    "flags",
    [
        ["--runtime-state-dir", "state"], ["--clock-provider", "system-utc"], ["--clock-lower-utc", DEFAULT_NOW],
        ["--clock-upper-utc", DEFAULT_NOW], ["--max-clock-skew-seconds", "0"],
    ],
    ids=lambda flags: flags[0],
)
def test_injected_runtime_rejects_local_state_and_clock_flags(
    flags: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    runtime = MemoryRuntime(world)
    required = ["--legacy-repo", "r", "--store-root", "s", "--pins", "p", "--adr", "a", "--inventory-locator", "i"]
    for argv in (
        ["verify-decomposition-admission", "--manifest-locator", "m", *required],
        ["verify-decomposition-head", "--mode", "d4-tip", "--head-locator", "h", *required],
    ):
        rc, _, err = _invoke(runtime, [*argv, *flags], capsys)
        assert rc == 1 and "local state/clock flags are forbidden" in err
    assert runtime.calls == []


def test_injection_is_limited_to_the_verification_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runtime = MemoryRuntime(build_ephemeral_b2_world(tmp_path))
    for command in sorted(b2_cli.B2_CLI_COMMANDS - {"verify-decomposition-admission", "verify-decomposition-head"}):
        with pytest.raises(ValueError, match="does not accept an injected runtime"):
            b2_cli.run_b2_command(argparse.Namespace(command=command), runtime=runtime)
    for mode in ("signature", "chain"):
        rc, _, err = _invoke(runtime, ["verify-decomposition-head", "--mode", mode, "--store-root", "s", "--head-locator", "h"], capsys)
        assert rc == 1 and "injected runtime requires --mode d4-tip" in err
    sub = argparse.ArgumentParser().add_subparsers(dest="command")
    with pytest.raises(ValueError, match="either handler or runtime"):
        b2_cli.register_b2_subparsers(sub, lambda _args: 0, runtime=runtime)
    assert runtime.calls == []


def test_default_cli_still_requires_the_local_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, admission, tip = _seed(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as exc:
        cli.main(admission)
    assert exc.value.code == 2 and "--runtime-state-dir" in capsys.readouterr().err
    assert cli.main(tip) == 1
    assert "requires --runtime-state-dir" in capsys.readouterr().err


def _local_runtime(tmp_path: Path, world: dict[str, Any]) -> tuple[Path, LocalFileProtectedRuntime]:
    def clock() -> Any:
        return make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)])

    state_dir = tmp_path / "injected-state"
    init_local_d4_runtime(
        runtime_state_dir=state_dir, store=world["store"], pins=world["pins"], config=world["config"],
        adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=clock(),
    )
    return state_dir, LocalFileProtectedRuntime(state_dir, world["pins"], clock_provider=clock())


def test_out_never_reaches_the_state_of_an_injected_file_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world, admission, tip = _seed(tmp_path, monkeypatch)
    state_dir, runtime = _local_runtime(tmp_path, world)
    before = (state_dir / "state.json").read_bytes()
    alias = tmp_path / "alias"
    alias.symlink_to(state_dir, target_is_directory=True)
    targets = [state_dir / "state.json", state_dir / ".runtime.lock", state_dir / "new.json", state_dir / "sub" / "new.json", state_dir,
               alias / "state.json", world["store_root"] / "new.json"]
    try:
        for argv in (admission, tip, [*tip, "--advance-cas"]):
            for target in targets:
                rc, _, err = _invoke(runtime, [*argv, "--out", str(target), "--allow-overwrite"], capsys)
                assert rc == 1 and err.startswith("error: "), target
                assert (state_dir / "state.json").read_bytes() == before, target
        assert sorted(p.name for p in state_dir.iterdir()) == [".runtime.lock", "state.json"]
        out = tmp_path / "report.json"
        rc, _, err = _invoke(runtime, [*tip, "--out", str(out)], capsys)
        assert rc == 0, err
        assert loads_strict(out.read_text("utf-8"))["mode"] == "d4-tip"
        runtime.read_runtime_snapshot()
    finally:
        runtime.close()


def test_out_is_refused_when_the_injected_state_directory_was_moved_or_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world, _, tip = _seed(tmp_path, monkeypatch)
    state_dir, runtime = _local_runtime(tmp_path, world)
    moved = tmp_path / "moved-state"
    state_dir.rename(moved)
    before = (moved / "state.json").read_bytes()
    argv = [*tip, "--out", str(moved / "state.json"), "--allow-overwrite"]
    try:
        rc, _, err = _invoke(runtime, argv, capsys)
        assert rc == 1 and "state directory is missing" in err
        state_dir.mkdir(mode=0o700)
        rc, _, err = _invoke(runtime, argv, capsys)
        assert rc == 1 and "state directory was replaced" in err
        assert (moved / "state.json").read_bytes() == before
    finally:
        runtime.close()
