"""NON-PRODUCTION. Recompute an offline report. Never dispatch or import a test fixture."""
from __future__ import annotations

import argparse
from tools.readiness_ops import acceptance_report, decision, homologation
from pathlib import Path

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedClockState
from tools.readiness_ops import ceremony, operational_composition as composition
from tools.readiness_ops.operational_host import HostContract
from tools.readiness_ops.release_admission import assess_admission

OWNERS = {"release": "release", "provenance": "release", "d4": "trust",
          "inventory": "trust", "composition": "operator"}


def _empty(command):
    return dict(schema="smart_ads/readiness/v1", command=command, scope="offline", engineering_scope="composition_only",
                checks=dict.fromkeys(OWNERS, "NOT_EVALUATED"), owners=OWNERS.copy(),
                engineering="NOT_EVALUATED", release="NOT_EVALUATED",
                operational="NOT_EVALUATED", authorization="NOT_EVALUATED",
                status="BLOCKED", effect_authorized=False, dispatch_available=False)


def _dependencies(data, pins):
    clock = data["clock"]
    resolved = ResolvedClockState(ceremony._loc(clock), ClockAttestation.from_dict(clock, require_signed=True),
                                  data["clock_limit"])
    # Only named configuration, never an import, a callback or a credential.
    return composition.Composition(
        composition.PipeboardTransportConfig(**data["candidate"]),
        composition.MetaReferenceConfig(**data["reference"]), resolved,
        data["candidate_slot"], data["reference_slot"], pins["composition_digest"],
    )


def _inspect_host(data, pins, packet):
    host = pins["host"]
    contract = HostContract(**{**host, "journal": Path(host["journal"])})
    deps = _dependencies(data, pins)
    att = deps.clock.attestation
    if (ceremony._us(packet["at"]) != ceremony._us(att.now_utc)
            or packet["uncertainty_ms"] != att.uncertainty_ms):
        raise ValueError
    return composition.assess(contract, packet["evidence"], pins, deps)


def diagnose(command: str, directory: Path, pins_path: Path) -> dict:
    """Read fixed files from a trusted offline workspace. No report is accepted as input."""
    report = _empty(command)
    checks = report["checks"]
    stage = "release"
    try:
        if command not in ("inspect", "verify-release", "rehearse", "report"):
            raise ValueError
        pins = loads_strict_json(pins_path.read_bytes())
        packet = loads_strict_json((directory / "packet.json").read_bytes())
        clock = dict(at=packet["at"], uncertainty_ms=packet["uncertainty_ms"])
        for receipt in ("run", "artifact"):
            packet.setdefault(receipt, None)
        admission = assess_admission(**packet, pins=pins, archive=(directory / "artifact.zip").read_bytes(),
                                     wheel=(directory / "candidate.whl").read_bytes())
        checks.update(admission["checks"])
        report["release"] = admission["status"]
        if admission["status"] != "PASS" or admission["effect_authorized"] is not False:
            return report
        report.update(**clock, evidence_digest=admission["evidence_digest"], pins_digest=admission["pins_digest"],
                      artifact_expires_at=packet["ci"]["expires_at"], source_commit_sha=packet["ci"]["head_sha"])
        if command != "verify-release":
            stage = "inventory"
            inventory = ceremony.assess(packet["evidence"], pins, **clock)
            checks[stage] = inventory["status"]
            report["inventory"] = inventory["checks"]
            if inventory["status"] != "PASS":
                return report
        if command in ("rehearse", "report"):
            stage = "composition"
            data = loads_strict_json((directory / "composition.json").read_bytes())
            host = _inspect_host(data, pins, packet)
            checks[stage] = host["status"]
            if host["status"] != "PASS" or host["dispatch_available"] is not False:
                return report
            report["composition_digest"] = host["composition_digest"]
            report["engineering"] = "PASS"
        report["status"] = "PASS"
    except Exception as exc:
        checks[stage] = "MISSING" if isinstance(exc, (FileNotFoundError, KeyError)) else "BLOCKED"
        if stage == "release":
            report["release"] = checks[stage]
    return report


def markdown(result):
    lines = ["# Preparação 7B · diagnóstico offline", "", "Sem autorização de leitura ou despacho.", "",
             "| Verificação | Estado | Responsável |", "| --- | --- | --- |"]
    for name, state in result["checks"].items():
        lines.append(f"| {name} | {state} | {OWNERS[name]} |")
    for key in ("status", "engineering_scope", "engineering", "release", "operational", "authorization", "schema",
                "source_commit_sha", "at", "artifact_expires_at", "evidence_digest", "pins_digest", "composition_digest"):
        if key in result:
            lines.append(f"\n**{key}** `{result[key]}`")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("inspect", "verify-release", "rehearse", "report", "acceptance", "decision", "homologation"))
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--pins", required=True, type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--acceptance-pin", type=Path)
    parser.add_argument("--head-pin", type=Path)
    parser.add_argument("--private-pin", type=Path)
    args = parser.parse_args(argv)
    if args.command == "homologation":
        result = homologation.assess(args.inputs, args.pins, args.acceptance_pin, args.head_pin,
                                     _dependencies, args.private_pin)
        render = decision.markdown
    elif args.command == "decision":
        result = decision.assess(args.inputs, args.pins, args.acceptance_pin, args.head_pin, _dependencies)
        render = decision.markdown
    elif args.command == "acceptance":
        result = acceptance_report.assess(args.inputs, args.pins, args.acceptance_pin, _dependencies)
        render = acceptance_report.markdown
    else:
        result = diagnose(args.command, args.inputs, args.pins)
        render = markdown
    print(render(result) if args.format == "markdown" else canonicalize_jcs(result).decode())
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
