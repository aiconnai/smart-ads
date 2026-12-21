from dataclasses import replace
from unittest.mock import patch

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedClockState
from tests.readiness_ops.test_authenticated_clock import _signed_clock_envelope
from tests.readiness_ops.test_operational_host import setup, packet, role_keys
from tools.readiness_ops import ceremony
from tools.readiness_ops.certification_runner import CertificationRunner
from tools.readiness_ops.operational_host import checkpoint_digest
from tools.readiness_ops.operational_composition import (
    Composition, MetaReferenceConfig, PipeboardTransportConfig, assess, composition_digest,
)


def identity(e):
    return dict(run_digest=e["candidate"]["migration_run_context_locator"]["content_digest"],
                candidate_target=e["candidate"]["subject"]["provider_target_ref"],
                reference_target=e["reference"]["subject"]["provider_target_ref"])


def dependencies(evidence):
    gate = evidence["gate3"]
    env = _signed_clock_envelope(
        InMemoryCellObjectStore(), ceremony._loc(evidence["registry"]),
        now_utc="2026-11-11T04:12:00.000000Z", uncertainty_ms=0,
        issued_at_utc="2026-11-11T04:11:00Z", valid_until_utc="2026-11-11T04:15:00Z",
    )
    clock = ResolvedClockState(ceremony._loc(env), ClockAttestation.from_dict(env, require_signed=True), 1000)
    a = PipeboardTransportConfig("https://candidate.invalid", gate["candidate_driver_contract_digest"])
    b = MetaReferenceConfig("https://reference.invalid", gate["selected_meta_api_version"])
    args = (a, b, clock, "slot:one", "slot:two")
    return Composition(*args, composition_digest(*args, **identity(evidence)))


def test_preflight_without_dispatch(setup, packet):
    config, lock, _, e = setup
    deps = dependencies(e)
    with patch("socket.socket") as sock, patch("tools.readiness_ops.pipeboard_transport.ZeroizableCredentialHandle") as handle:
        report = assess(config, e, packet[2], deps)
        sock.assert_not_called()
        handle.assert_not_called()
    assert report["status"] == "PASS", report
    assert report["effect_authorized"] is report["dispatch_available"] is False
    assert "slot:" not in str(report) and ".invalid" not in str(report)
    assert list(config.journal.iterdir()) == [lock]
    assert assess(config, e, packet[2], deps, replacement=True)["status"] == "BLOCKED"


def test_bad_dependencies(setup, packet):
    config, _, _, e = setup
    deps = dependencies(e)
    for bad in (replace(deps, expected_digest="bad"), replace(deps, candidate_credential_ref=""),
                replace(deps, reference=replace(deps.reference, base_url="https://other.invalid"))):
        assert assess(config, e, packet[2], bad)["status"] == "BLOCKED"
    for a, b in [(replace(deps.candidate, driver_contract_digest="sha256:" + "f"*64), deps.reference),
                 (deps.candidate, replace(deps.reference, selected_meta_api_version="v99.0")),
                 (deps.candidate, replace(deps.reference, base_url=deps.candidate.base_url))]:
        args = (a, b, deps.clock, "slot:one", "slot:two")
        assert assess(config, e, packet[2], Composition(*args, composition_digest(*args, **identity(e))))["status"] == "BLOCKED"


def test_replacement_is_inspection_only(setup, packet):
    config, _, _, e = setup
    deps = dependencies(e)
    runner = CertificationRunner(config.journal, config.run_digest)
    runner._write("collect")
    assert assess(config, e, packet[2], deps, replacement=True)["status"] == "BLOCKED"
    runner._write("collected", record="1"*64)
    runner._write("sealed", record="1"*64)
    assert assess(config, e, packet[2], deps, replacement=True)["status"] == "BLOCKED"
    def inspect():
        for file in config.journal.iterdir():
            file.chmod(0o600)
        enrolled = replace(config, checkpoint_digest=checkpoint_digest(config.journal, config.run_digest))
        assert assess(enrolled, e, packet[2], deps)["status"] == "BLOCKED"
        return assess(enrolled, e, packet[2], deps, replacement=True)

    assert inspect()["status"] == "BLOCKED"
    entry = runner._file("inventory")
    entry.write_text("{")
    assert inspect()["status"] == "BLOCKED"
    entry.unlink()
    report = ceremony.assess(e, packet[2], at=deps.clock.attestation.now_utc, uncertainty_ms=0)
    expected = {key: report[key + "_digest"].removeprefix("sha256:") for key in ("evidence", "pins")}
    for key in expected:
        runner._write("inventory", **(expected | {key: "0" * 64}))
        assert inspect()["status"] == "BLOCKED"
        entry.unlink()
    runner._write("inventory", **expected)
    for stage in ("sealed", "publication_in_doubt", "recorded"):
        if stage == "publication_in_doubt":
            runner._write("publish", record="1" * 64)
        if stage == "recorded":
            runner._write("complete", record="1" * 64, head="2" * 64)
        result = inspect()
        assert result["status"] == "PASS" and result["journal_state"] == stage
        assert result["effect_authorized"] is result["dispatch_available"] is False
    (config.journal / "foreign").touch(mode=0o600)
    changed = replace(config, checkpoint_digest=checkpoint_digest(config.journal, config.run_digest))
    assert assess(changed, e, packet[2], deps, replacement=True)["status"] == "BLOCKED"


def test_clock_limit_and_target_pin(setup, packet):
    config, _, _, e = setup
    deps = dependencies(e)
    args = (deps.candidate, deps.reference, replace(deps.clock, configured_max_uncertainty_ms=-1),
            "slot:one", "slot:two")
    bad = Composition(*args, composition_digest(*args, **identity(e)))
    assert assess(config, e, packet[2], bad)["status"] == "BLOCKED"
    wrong = composition_digest(deps.candidate, deps.reference, deps.clock, "slot:one", "slot:two",
                               **(identity(e) | {"candidate_target": "other"}))
    assert assess(config, e, packet[2], replace(deps, expected_digest=wrong))["status"] == "BLOCKED"
