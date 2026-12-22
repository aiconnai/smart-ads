"""Synthetic evidence only. Use ephemeral fixture keys, never invoke a live provider or GitHub."""
import json
from unittest.mock import patch

import pytest

from tests.readiness_ops.test_decision import enrolled, flags, packet, prepare, read, role_keys, setup
from tests.readiness_ops.test_operational_executor import _key, _public
from tools.governance import p1
from tools.readiness_ops import homologation as h
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.diagnose import main


def prepare_private(directory, report, mutate=None):
    evidence = json.loads((directory / "packet.json").read_text())["evidence"]
    binding = h.subject(report, evidence)
    window = dict(issued_at_utc="2026-11-11T04:00:00Z", valid_until_utc="2026-11-11T04:40:00Z")
    pin = {"$schema": h.TRUST, "subject": binding, "keys": {}, "revoked_keys": [], "revoked_evidence": [],
           "evidence_digests": {}, **window}
    docs = {}
    for role in h.ROLES:
        parent = directory / ("synthetic-" + role)
        parent.mkdir(mode=0o700)
        key = _key(parent)
        pin["keys"][role] = _public(key)
        facts = (dict(strict=True, contexts=list(h.REQUIRED)) if role == "protection"
                 else dict.fromkeys(h.FACTS[role], True))
        doc = {"$schema": h.EVIDENCE, "subject": dict(binding), "facts": facts, "role": role, **window,
               "integrity": {"key_id": p1.key_id_for(key.raw32)}}
        if mutate:
            mutate(role, doc)
        docs[role] = p1.sign_envelope(doc, h.DOMAIN, key.pem)
        pin["evidence_digests"][role] = _digest(docs[role])
    path = directory / "private-pin.json"
    path.write_text(json.dumps(pin))
    (directory / "private.json").write_text(json.dumps({"$schema": "smart_ads/private_package/v1", "observations": docs}))
    return path


def test_synthetic_rehearsal_never_grants_or_calls_network(tmp_path, flags, enrolled, capsys):
    args = prepare(tmp_path, flags, enrolled[0])
    original = read(args, capsys)
    pin = prepare_private(tmp_path, original)
    args = ["homologation", *args[1:]]
    assert read(args, capsys)["checks"]["trust"] == "MISSING"
    args += ["--private-pin", str(pin)]
    report = read(args, capsys)
    assert report["rehearsal"] == "PASS" and report["status"] == "BLOCKED", report
    assert report["blockers"] == [] and report["missing_contexts"] == []
    assert main([*args, "--format", "markdown"]) == 1
    output = capsys.readouterr().out
    assert "NOT_GRANTED" in output and str(tmp_path) not in output
    (tmp_path / "acceptance.zip").write_bytes(b"corrupt")
    failure = read(args, capsys)
    assert failure["checks"]["engineering"] == "BLOCKED"
    assert failure["checks"]["trust"] == "NOT_EVALUATED"


@pytest.fixture
def synthetic(tmp_path):
    evidence = dict(gate3=dict(authorized_certification_scope="synthetic-scope"))
    report = dict(engineering="PASS", effect_authorized=False, evidence_digest=_digest(evidence),
                  source_commit_sha="1" * 40, ceremony_digest="sha256:" + "2" * 64,
                  checkpoint_digest="sha256:" + "3" * 64, at="2026-11-11T04:12:00Z", uncertainty_ms=100, owners={})
    (tmp_path / "packet.json").write_text(json.dumps({"evidence": evidence}))
    return report


def _assess(tmp_path, synthetic, path):
    with patch.object(h.decision, "assess", return_value=synthetic):
        report = h.assess(tmp_path, None, None, None, None, path)
    assert report["rehearsal"] == report["operational"] == report["status"] == "BLOCKED"
    assert not report["effect_authorized"] and report["authorization"] == "NOT_GRANTED"
    return report


@pytest.mark.parametrize("field", ["source_commit_sha", "scope_digest", "environment", "checkpoint_digest",
                                   "ceremony_digest", "repository", "branch"])
def test_signed_but_unrelated_scope(tmp_path, synthetic, field):
    def mutate(role, doc):
        if role == "providers":
            doc["subject"][field] = "different"

    path = prepare_private(tmp_path, synthetic, mutate)
    assert _assess(tmp_path, synthetic, path)["blockers"] == ["providers"]


@pytest.mark.parametrize("defect", ["strict", "context", "deadline", "future", "unsupported", "integer"])
def test_signed_observations_are_evaluated(tmp_path, synthetic, defect):
    def mutate(role, doc):
        if role != "protection":
            return
        if defect == "strict":
            doc["facts"]["strict"] = False
        elif defect == "context":
            doc["facts"]["contexts"].remove("postgres-governance")
        elif defect == "deadline":
            doc["valid_until_utc"] = "2026-11-11T04:13:00.100000Z"
        elif defect == "future":
            doc["issued_at_utc"] = "2026-11-11T04:12:00Z"
        elif defect == "integer":
            doc["facts"]["strict"] = 1
        else:
            doc["authorization"] = True

    path = prepare_private(tmp_path, synthetic, mutate)
    result = _assess(tmp_path, synthetic, path)
    assert result["blockers"] == ["protection"]
    if defect == "context":
        assert result["missing_contexts"] == ["postgres-governance"]
    if defect == "deadline":
        assert result["checks"]["protection"] == "EXPIRED"


@pytest.mark.parametrize("defect", ["key", "digest", "reuse", "signature", "missing", "unknown", "expired"])
def test_independent_trust_and_revocation(tmp_path, synthetic, defect):
    path = prepare_private(tmp_path, synthetic)
    pin = json.loads(path.read_text())
    package = json.loads((tmp_path / "private.json").read_text())
    doc = package["observations"]["target"]
    if defect == "key":
        pin["revoked_keys"].append(doc["integrity"]["key_id"])
    elif defect == "digest":
        pin["revoked_evidence"].append(_digest(doc))
    elif defect == "reuse":
        pin["keys"]["target"] = pin["keys"]["custody"]
    elif defect == "signature":
        doc["integrity"]["signature_base64"] = "A" * 86 + "=="
        pin["evidence_digests"]["target"] = _digest(doc)
    elif defect == "missing":
        del package["observations"]["target"]
    elif defect == "unknown":
        package["authorization"] = True
    else:
        pin["valid_until_utc"] = "2026-11-11T04:12:10Z"
    path.write_text(json.dumps(pin))
    (tmp_path / "private.json").write_text(json.dumps(package))
    checks = _assess(tmp_path, synthetic, path)["checks"]
    if defect in ("key", "digest"):
        assert checks["target"] == "REVOKED"
    elif defect in ("reuse", "expired"):
        assert checks["trust"] == ("EXPIRED" if defect == "expired" else "BLOCKED")
    elif defect == "unknown":
        assert checks["package"] == "BLOCKED"
    else:
        assert checks["target"] == ("MISSING" if defect == "missing" else "BLOCKED")
