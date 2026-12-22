import json
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_ci_bundle import bundle, flags, packet, role_keys, setup
from tests.readiness_ops.test_ceremony_identity import _seal, _current, dependencies, inspect_checkpoint
from tests.readiness_ops.test_reobservation import with_clock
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


@pytest.mark.parametrize("change", ["none", "stale", "snapshot", "missing_head", "prior"])
def test_reobservation_decision(tmp_path, flags, enrolled, packet, capsys, change):
    initial, _ = enrolled
    args = prepare(tmp_path, flags, initial)
    instant = f"2026-11-11T04:12:{'00' if change == 'stale' else '05'}.000000Z"
    deps = with_clock(packet, instant)

    def rewrite(name, **values):
        path = tmp_path / name
        path.write_text(json.dumps(dict(json.loads(path.read_text()), **values)))

    rewrite("composition.json", clock=deps.clock.attestation.to_dict())
    rewrite("pins.json", composition_digest=deps.expected_digest)
    rewrite("packet.json", at=instant)
    if change != "missing_head":
        (tmp_path / "checkpoint.json").write_text(json.dumps(initial["checkpoint"]))
    anchor = dict(mode="reobserve", digest=initial["checkpoint_digest"], snapshot=initial["checkpoint"]["snapshot"])
    if change == "snapshot":
        anchor["snapshot"] = "sha256:" + "0" * 64
    if change == "prior":
        anchor["previous_observation"] = "sha256:" + "0" * 64
        (tmp_path / "observation.json").write_text("{}")
    (tmp_path / "head.json").write_text(json.dumps(anchor))
    result = read(args, capsys)
    if change == "none":
        assert result["engineering"] == "PASS", result["blockers"]
        assert result["checkpoint_digest"] == initial["checkpoint_digest"]
        assert (result["sequence"], result["stage"]) == (1, "new")
        assert result["observation"]["head_digest"] == initial["checkpoint_digest"]
    else:
        assert result["engineering"] == "BLOCKED" and "observation" not in result


def test_null_predecessor_cannot_be_initial(tmp_path, flags, enrolled, capsys):
    initial, _ = enrolled
    args = prepare(tmp_path, flags, initial)
    (tmp_path / "previous.json").write_text("null")
    (tmp_path / "head.json").write_text(json.dumps(dict(mode="successor", previous_digest=None,
        snapshot=initial["checkpoint"]["snapshot"], digest=initial["checkpoint_digest"])))
    result = read(args, capsys)
    assert result["engineering"] == result["checks"]["head"] == "BLOCKED"


def test_missing_archive_keeps_oci(tmp_path, flags, enrolled, capsys):
    args = prepare(tmp_path, flags, enrolled[0])
    (tmp_path / "acceptance.zip").unlink()
    result = read(args, capsys)
    assert result["checks"]["ci"] == "MISSING"
    assert result["remaining_ms"]["oci"] > 0


def test_age_caps_reported_margin():
    from tools.readiness_ops import decision, ceremony
    start = "2026-11-11T04:10:00Z"
    for key in ("head", "state"):
        evidence = {key: dict(issued_at_utc=start, maximum_age_seconds=90)}
        assert decision._margin(key, "2026-11-11T06:00:00Z", evidence, ceremony._us(start) + 60000000) == 30000
