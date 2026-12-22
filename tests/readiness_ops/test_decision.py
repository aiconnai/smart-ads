import json
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_ci_bundle import bundle, flags, packet, role_keys, setup
from tests.readiness_ops.test_ceremony_identity import _seal, _current, dependencies, inspect_checkpoint
from tools.readiness_ops.ceremony_identity import split_pins
from tools.readiness_ops.diagnose import main


def prepare(tmp_path, flags, inspection, previous=None):
    args = bundle(tmp_path, flags)
    anchor = dict(mode="initial", digest=inspection["checkpoint_digest"])
    if previous:
        (tmp_path / "previous.json").write_text(json.dumps(previous["checkpoint"]))
        snapshot = inspection["checkpoint"]["snapshot"]
        anchor.update(mode="successor", previous_digest=previous["checkpoint_digest"], snapshot=snapshot)
        path = tmp_path / "pins.json"
        trust = json.loads(path.read_text())
        trust["host"]["checkpoint_digest"] = snapshot
        path.write_text(json.dumps(trust))
    path = tmp_path / "head.json"
    path.write_text(json.dumps(anchor))
    return ["decision", *args[1:], "--head-pin", str(path)]


def read(args, capsys):
    with patch("socket.socket") as sock:
        assert main(args) == 1
        sock.assert_not_called()
    result = json.loads(capsys.readouterr().out)
    assert result["authorization"] == "NOT_GRANTED" and result["operational"] == "BLOCKED"
    assert result["dispatch_available"] is result["effect_authorized"] is False
    return result


@pytest.fixture
def enrolled(tmp_path, flags, setup):
    evidence = json.loads((tmp_path / "packet.json").read_text())["evidence"]
    pins = split_pins(json.loads((tmp_path / "pins.json").read_text()))
    deps = dependencies(evidence)
    config = setup[0]
    return inspect_checkpoint(config, evidence, pins, deps), (config, evidence, pins, deps)


def test_initial_decision(tmp_path, flags, enrolled, capsys):
    initial, _ = enrolled
    args = prepare(tmp_path, flags, initial)
    result = read(args, capsys)
    assert result["engineering"] == "PASS", result["blockers"]
    assert result["blockers"] == ["custody", "target", "providers", "authorization"]
    assert min(result["remaining_ms"].values()) >= 0
    assert main([*args, "--format", "markdown"]) == 1
    md = capsys.readouterr().out
    assert str(tmp_path) not in md
    for key, value in result.items():
        for item in value.values() if isinstance(value, dict) else [value]:
            assert str(item) in md


@pytest.mark.parametrize("change", ["none", "head", "prior", "archive", "missing", "mixed"])
def test_successor_decision(tmp_path, flags, enrolled, capsys, change):
    initial, inputs = enrolled
    _seal(*inputs)
    current = _current(inputs[0])
    advanced = inspect_checkpoint(current, *inputs[1:], previous=initial["checkpoint"],
                                  trusted_previous_digest=initial["checkpoint_digest"],
                                  trusted_checkpoint_digest=current.checkpoint_digest)
    args = prepare(tmp_path, flags, advanced, initial)
    if change == "head":
        args = prepare(tmp_path, flags, initial)
    if change == "prior":
        (tmp_path / "previous.json").write_text("{}")
    if change in ("archive", "mixed"):
        (tmp_path / "acceptance.zip").write_bytes(b"invalid")
    if change in ("missing", "mixed"):
        (tmp_path / "head.json").unlink()
    result = read(args, capsys)
    if change == "none":
        assert result["engineering"] == "PASS", result["blockers"]
        assert result["sequence"] == 2 and result["stage"] == "sealed"
    else:
        assert result["engineering"] == "BLOCKED"
    if change == "mixed":
        assert {"ci", "head"} <= set(result["blockers"])
