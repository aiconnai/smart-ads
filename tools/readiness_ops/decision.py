"""NON-PRODUCTION. Separate offline engineering evidence, operational eligibility and approval."""
from pathlib import Path

from tools.readiness_ops import acceptance_report as v2, ceremony, ceremony_identity, ci_bundle, custody
from tools.readiness_ops import reobservation
from tools.readiness_ops.operational_host import HostContract

ACTIONS = {
    "release": "Conferir SHA, wheel e arquivo OCI",
    "provenance": "Conferir a origem da execução OCI",
    "d4": "Reverificar D4 e registro de chaves",
    "inventory": "Revalidar escopo, assinaturas e janela",
    "ci": "Conferir ZIP, execução e tentativa PostgreSQL",
    "checkpoint": "Reconciliar journal, fase e predecessor sem repetir a coleta",
    "head": "Conferir a cabeça em canal independente",
    "custody": "Comprovar exclusividade entre máquinas",
    "target": "Validar restauração e metas no alvo",
    "providers": "Validar equivalência no escopo autorizado",
    "authorization": "Solicitar decisão humana após a validação operacional",
}
PRIVATE = ("custody", "target", "providers", "authorization")


def _reobserve(report, directory, packet, trust, pins, dependencies, anchor):
    """Current head in checkpoint.json, optional last observation in observation.json."""
    ceremony._require(set(anchor) - {"previous_observation"} == {"mode", "digest", "snapshot"})
    head, prior = v2._json(directory / "checkpoint.json"), {}
    if "previous_observation" in anchor:
        ceremony._require(type(anchor["previous_observation"]) is str)
        prior = dict(previous=v2._json(directory / "observation.json"),
                     trusted_previous_digest=anchor["previous_observation"])
        ceremony._require(type(prior["previous"]) is dict)
    report["checks"]["head"] = custody.assess(head, anchor["digest"])["status"]
    data = v2._json(directory / "composition.json")
    contract = HostContract(**dict(trust["host"], journal=Path(trust["host"]["journal"])))
    deps = dependencies(data, trust)
    attestation = deps.clock.attestation
    ceremony._require(ceremony._us(packet["at"]) == ceremony._us(attestation.now_utc))
    ceremony._require(packet["uncertainty_ms"] == attestation.uncertainty_ms)
    result = reobservation.reobserve(contract, packet["evidence"], pins, deps, head=head,
                                     trusted_head_digest=anchor["digest"],
                                     trusted_checkpoint_digest=anchor["snapshot"], **prior)
    report["checks"]["checkpoint"] = result["status"]
    if result["status"] == "PASS":
        seen = result["observation"]
        report.update({k: seen[k] for k in ("ceremony_digest", "release_digest", "sequence", "stage")})
        report.update({k: result[k] for k in ("checkpoint_digest", "observation_digest", "observation")})
        report["valid_until"]["clock"] = attestation.valid_until_utc


def _head(report, directory, packet, trust, pins, dependencies, path):
    try:
        if path is None:
            raise FileNotFoundError
        anchor = v2._json(path)
        if anchor["mode"] == "reobserve":
            _reobserve(report, directory, packet, trust, pins, dependencies, anchor)
            return
        succession = {}
        if anchor["mode"] == "successor":
            ceremony._require(set(anchor) == {"mode", "digest", "previous_digest", "snapshot"})
            succession = dict(previous=v2._json(directory / "previous.json"),
                              trusted_previous_digest=anchor["previous_digest"],
                              trusted_checkpoint_digest=anchor["snapshot"])
            ceremony._require(type(succession["previous"]) is dict)
            ceremony._require(all(type(anchor[k]) is str for k in ("previous_digest", "snapshot")))
        else:
            ceremony._require(anchor["mode"] == "initial" and set(anchor) == {"mode", "digest"})
        checkpoint = v2._checkpoint(report, directory, packet, trust, pins, dependencies, **succession)
        if checkpoint is not None:
            report["checks"]["head"] = custody.assess(checkpoint, anchor["digest"])["status"]
            report.update(sequence=checkpoint["sequence"], stage=checkpoint["stage"])
    except Exception as error:
        report["checks"]["head"] = v2._state(error)


def _bundle(report, directory, packet, pins, path):
    report["valid_until"]["oci"] = report["artifact_expires_at"]
    try:
        if path is None:
            raise FileNotFoundError
        report["ci"] = ci_bundle._postgres(directory, packet, pins, v2._json(path))
        report["valid_until"]["postgres"] = report["ci"]["expires_at"]
        report["checks"]["ci"] = "PASS"
    except ceremony._Expired:
        report["checks"]["ci"] = "EXPIRED"
    except Exception as error:
        report["checks"]["ci"] = v2._state(error)


def _margin(key, end, evidence, deadline):
    expiry = ceremony._us(end)
    if key in ("head", "state"):
        item = evidence[key]
        age_limit = ceremony._us(item["issued_at_utc"]) + item["maximum_age_seconds"] * 1_000_000
        expiry = min(expiry, age_limit)
    return (expiry - deadline) // 1000


def assess(directory, pins_path, pin_path, head_path, dependencies):
    checks = dict.fromkeys(ACTIONS, "NOT_EVALUATED")
    result = dict(schema="smart_ads/readiness/v3", scope="offline_decision", status="BLOCKED",
                  engineering="BLOCKED", operational="BLOCKED", authorization="NOT_GRANTED",
                  dispatch_available=False, effect_authorized=False, checks=checks, valid_until={},
                  owners={k: (v2.OWNERS | {"head": "trust"})[k] for k in checks})
    try:
        packet = v2._json(directory / "packet.json")
        clock = dict(at=packet["at"], uncertainty_ms=packet["uncertainty_ms"])
        window = ceremony._Inventory({}, {}, **clock)
        result.update(clock)
        trust = v2._json(pins_path)
        pins = ceremony_identity.split_pins(trust)
        v2._admission(result, directory, packet, pins)
        v2._inventory(result, packet, pins, clock)
        _head(result, directory, packet, trust, pins, dependencies, head_path)
        if "source_commit_sha" in result:
            _bundle(result, directory, packet, pins, pin_path)
        result["remaining_ms"] = {key: _margin(key, end, packet["evidence"], window.deadline)
                                  for key, end in result["valid_until"].items()}
        if all(checks[key] == "PASS" for key in checks if key not in PRIVATE):
            result["engineering"] = "PASS"
    except Exception as error:
        checks["release"] = v2._state(error)
    result["blockers"] = [key for key in checks if checks[key] != "PASS"]
    result["next_actions"] = {key: ACTIONS[key] for key in result["blockers"]}
    return result


def markdown(report):
    lines = ["# Decisão 7B · diagnóstico offline", "", "Sem autorização de leitura ou despacho.", "",
             "| Requisito | Estado | Responsável | Próxima ação |", "| --- | --- | --- | --- |"]
    for key, value in report["checks"].items():
        action = report["next_actions"].get(key, "—")
        lines.append(f"| {key} | {value} | {report['owners'][key]} | {action} |")
    lines.append("")
    for key, value in report.items():
        if key in ("owners", "checks", "next_actions"):
            continue
        if isinstance(value, dict):
            lines.extend(f"- **{key}.{name}** `{item}`" for name, item in value.items())
        else:
            lines.append(f"- **{key}** `{value}`")
    return "\n".join(lines)
