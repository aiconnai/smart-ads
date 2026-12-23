"""NON-PRODUCTION. Rehearse private acceptance from signed synthetic observations only."""
import re

import tools.governance.p1 as p1
from tools.readiness_ops import ceremony, decision
from tools.readiness_ops.acceptance_report import _json
from tools.readiness_ops.ceremony import _require
from tools.readiness_ops.ceremony_identity import _digest

DOMAIN = "SMART-ADS:PRIVATE-REHEARSAL:V1\n"
EVIDENCE = "smart_ads/private_evidence/v1"
TRUST = "smart_ads/private_trust/v1"
ROLES = ("custody", "target", "providers", "protection")
REQUIRED = ("pytest", "oci-governance", "postgres-governance")
FACTS = {
    "custody": ("exclusive_writer", "revocation_verified", "independent_anchor"),
    "target": ("isolated_restore", "source_offline", "rpo_met", "rto_met"),
    "providers": ("same_scope", "independent_sources", "limits_verified"),
}
ACTIONS = {
    "engineering": "Recalcular decisão v3 e resolver bloqueios de engenharia",
    "trust": "Conferir referência privada, chaves, revogações e validade",
    "package": "Conferir pacote sintético e conjunto de papéis",
    "protection": "Conferir a validade e a origem da observação de proteção",
    **{key: decision.ACTIONS[key] for key in FACTS},
}


def subject(report, evidence):
    """Bind to the exact verified Gate 3 scope and the current enrolled checkpoint."""
    _require(report["engineering"] == "PASS" and report["effect_authorized"] is False)
    _require(report["evidence_digest"] == _digest(evidence))
    binding = {k: report[k] for k in ("source_commit_sha", "ceremony_digest", "checkpoint_digest")}
    return dict(binding, environment="synthetic", repository="aiconnai/smart-ads", branch="main",
                scope_digest=_digest(evidence["gate3"]["authorized_certification_scope"]))


def _policy(pin, binding, evidence, window):
    _require(set(pin) == {"$schema", "subject", "keys", "revoked_keys", "revoked_evidence",
                          "issued_at_utc", "valid_until_utc", "evidence_digests"})
    _require(pin["$schema"] == TRUST and pin["subject"] == binding)
    window.window(pin)
    digests = pin["evidence_digests"]
    _require(type(pin["keys"]) is dict and type(digests) is dict)
    _require(set(pin["keys"]) == set(digests) == set(ROLES))
    _require(all(type(value) is str and re.fullmatch("sha256:[a-f0-9]{64}", value) for value in digests.values()))
    for name, prefix in (("revoked_keys", "key:ed25519:"), ("revoked_evidence", "sha256:")):
        entries = pin[name]
        _require(type(entries) is list and len(entries) == len(set(entries)))
        _require(all(re.fullmatch(prefix + "[a-f0-9]{64}", entry) for entry in entries))
    forbidden = set()
    for name in ("registry", "cert7a_registry", "gov1_registry"):
        if name in evidence:
            registry = evidence[name]
            forbidden.add(registry["integrity"]["key_id"])
            forbidden.update(entry["key_id"] for entry in registry["entries"])
    keys = {}
    for role, key in pin["keys"].items():
        _require(set(key) == {"public_key_base64", "public_key_sha256"})
        raw = p1.decode_public_key_entry(key)
        _require(raw not in keys.values() and p1.key_id_for(raw) not in forbidden)
        keys[role] = raw
    return keys


def _facts(role, facts):
    if role != "protection":
        _require(set(facts) == set(FACTS[role]) and all(value is True for value in facts.values()))
        return []
    _require(set(facts) == {"strict", "contexts"} and type(facts["strict"]) is bool)
    names = facts["contexts"]
    _require(type(names) is list and len(names) == len(set(names)))
    _require(all(type(name) is str and name.strip() for name in names))
    return [key for key in REQUIRED if key not in names]


def _verify(role, doc, key, pin, window, result):
    _require(set(doc) == {"$schema", "role", "subject", "facts", "issued_at_utc", "valid_until_utc", "integrity"})
    _require(doc["$schema"] == EVIDENCE and doc["role"] == role and doc["subject"] == pin["subject"])
    _require(set(doc["integrity"]) == {"key_id", "content_digest", "signature_base64"})
    digest = _digest(doc)
    if digest in pin["revoked_evidence"]:
        return "REVOKED"
    p1.verify_envelope(doc, DOMAIN, key)
    if p1.key_id_for(key) in pin["revoked_keys"]:
        return "REVOKED"
    _require(digest == pin["evidence_digests"][role])
    window.window(doc)
    missing = _facts(role, doc["facts"])
    if role == "protection":
        result["missing_contexts"] = missing
        result["strict"] = doc["facts"]["strict"]
        if missing or not result["strict"]:
            return "BLOCKED"
    return "PASS"


def _check(result, report, directory, private_pin):
    checks = result["checks"]
    stage = "trust"
    try:
        window = ceremony._Inventory({}, {}, report["at"], report["uncertainty_ms"])
        evidence = _json(directory / "packet.json")["evidence"]
        binding = subject(report, evidence)
        result.update(subject=binding, at=report["at"], uncertainty_ms=report["uncertainty_ms"])
        if private_pin is None:
            raise FileNotFoundError
        pin = _json(private_pin)
        keys = _policy(pin, binding, evidence, window)
        checks[stage] = "PASS"
        stage = "package"
        package = _json(directory / "private.json")
        _require(set(package) == {"$schema", "observations"} and package["$schema"] == "smart_ads/private_package/v1")
        observations = package["observations"]
        _require(type(observations) is dict and set(observations) <= set(ROLES))
        checks[stage] = "PASS" if set(observations) == set(ROLES) else "MISSING"
    except FileNotFoundError:
        checks[stage] = "MISSING"
        return
    except ceremony._Expired:
        checks[stage] = "EXPIRED"
        return
    except Exception:
        checks[stage] = "BLOCKED"
        return
    for role in ROLES:
        try:
            checks[role] = (_verify(role, observations[role], keys[role], pin, window, result)
                            if role in observations else "MISSING")
        except ceremony._Expired:
            checks[role] = "EXPIRED"
        except Exception:
            checks[role] = "BLOCKED"


def assess(directory, pins_path, pin_path, head_path, dependencies, private_pin):
    """Recompute engineering readiness. Never accept a supplied decision or change branch settings."""
    report = decision.assess(directory, pins_path, pin_path, head_path, dependencies)
    checks = dict.fromkeys(ACTIONS, "NOT_EVALUATED")
    checks["engineering"] = report["engineering"]
    result = dict(schema="smart_ads/private_rehearsal/v1", scope="synthetic", checks=checks,
                  status="BLOCKED", operational="BLOCKED", authorization="NOT_GRANTED",
                  dispatch_available=False, effect_authorized=False, engineering=report["engineering"],
                  owners={**report["owners"], "engineering": "release", "trust": "trust",
                          "package": "operator", "protection": "release"})
    if checks["engineering"] == "PASS":
        _check(result, report, directory, private_pin)
    blockers = [k for k, state in checks.items() if state != "PASS"]
    result["rehearsal"] = "BLOCKED" if blockers else "PASS"
    result["blockers"] = blockers
    result["next_actions"] = {key: ACTIONS[key] for key in blockers}
    proposals = []
    if result.get("strict") is False:
        proposals.append("exigir atualização estrita da branch")
    if result.get("missing_contexts"):
        proposals.append("tornar obrigatórios os checks " + ", ".join(result["missing_contexts"]))
    if proposals:
        result["next_actions"]["protection"] = "Solicitar aprovação para " + " e ".join(proposals)
    return result
