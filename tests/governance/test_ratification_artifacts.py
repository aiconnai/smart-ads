"""Integridade dos artefatos de ratificação D4 (somente leitura)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RAT = "docs/governance/decomposition/ratification/"
RECORD = ROOT / RAT / "ratification-record.json"
AMENDMENT = ROOT / RAT / "ratification-amendment-M2.json"


def _bytes(rel: str) -> bytes:
    path = ROOT / rel
    assert path.resolve().is_relative_to(ROOT)
    assert path.is_file() and not path.is_symlink()
    return path.read_bytes()


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _oid(data: bytes) -> str:
    blob = b"blob %d\0" % len(data) + data
    return hashlib.sha1(blob, usedforsecurity=False).hexdigest()


def _record() -> dict:
    return json.loads(RECORD.read_bytes())


def _contract() -> dict:
    return _record()["bound_inputs_in_repository"]["RUNTIME-CONTRACT.proposed.md"]


def _inputs() -> list[tuple[str, str, str, str | None]]:
    bound = _record()["bound_inputs_in_repository"]
    rows = [(n, e["path"], e["file_content_sha256"], e["git_blob_oid"])
            for n, e in bound.items() if "path" in e]
    rc = _contract()
    ratified, main, delta = rc["ratified_bytes"], rc["text_in_main"], rc["delta_not_ratified"]
    rows += [
        ("ratified_bytes", ratified["path"], ratified["file_content_sha256"], None),
        ("text_in_main", main["path"], main["file_content_sha256"], main["git_blob_oid"]),
        ("delta_m2", delta["unified_diff_path"], delta["unified_diff_sha256"], None),
    ]
    return rows


INPUTS = _inputs()
OUTPUTS = {
    n: e for n, e in _record()["materialized_outputs"].items() if e.get("versioned") is not False
}


@pytest.mark.parametrize("name,rel,sha,oid", INPUTS, ids=[r[0] for r in INPUTS])
def test_bound_inputs_match_stored_hashes(name, rel, sha, oid):
    data = _bytes(rel)
    assert _sha(data) == sha
    assert oid is None or _oid(data) == oid


@pytest.mark.parametrize("name", sorted(OUTPUTS))
def test_versioned_materialized_outputs_match(name):
    assert _sha(_bytes(OUTPUTS[name]["path"])) == OUTPUTS[name]["sha256"]


def test_external_and_unversioned_bytes_are_excluded_explicitly():
    record = _record()
    external = record["bound_inputs_not_in_repository"]
    derived = record["materialized_outputs"]["candidate.ratified.json"]
    assert sorted(external) == ["dispositions.json", "unit-decisions.reviewed.json"]
    assert derived["versioned"] is False and "candidate.ratified.json" not in OUTPUTS
    for entry in (*external.values(), derived):
        assert "path" not in entry and entry["sha256"].startswith("sha256:")


def test_delta_m2_is_exactly_one_inserted_paragraph():
    rc = _contract()
    ratified = _bytes(rc["ratified_bytes"]["path"]).decode()
    main = _bytes(rc["text_in_main"]["path"]).decode()
    diff = _bytes(rc["delta_not_ratified"]["unified_diff_path"]).decode()
    added = "".join(ln[1:] + "\n" for ln in diff.splitlines() if ln[:1] == "+" and ln[:3] != "+++")
    anchor = "## Protected state and ordering\n"
    assert ratified.count(anchor) == 1
    assert added and ratified.replace(anchor, added + anchor) == main


def test_m2_amendment_binds_original_record_and_delta():
    amend = json.loads(AMENDMENT.read_bytes())
    rc = _contract()
    ratified, main, delta = rc["ratified_bytes"], rc["text_in_main"], rc["delta_not_ratified"]
    assert amend["authority"] == "none" and amend["signable"] is False
    data = RECORD.read_bytes()
    amended = amend["amends"]
    assert amended["path"] == RAT + "ratification-record.json"
    assert (_sha(data), _oid(data)) == (amended["file_content_sha256"], amended["git_blob_oid"])
    expected = {
        "previously_ratified_runtime_contract": (ratified["path"], ratified["file_content_sha256"]),
        "delta_M2": (delta["unified_diff_path"], delta["unified_diff_sha256"]),
        "resulting_ratified_runtime_contract": (main["path"], main["file_content_sha256"]),
    }
    for key, (rel, sha) in expected.items():
        bound = amend["bound_inputs"][key]
        data = _bytes(rel)
        assert (bound["path"], bound["file_content_sha256"]) == (rel, sha)
        assert (_sha(data), _oid(data)) == (sha, bound["git_blob_oid"])


def test_ratification_record_and_v18_historical_manifest_are_pinned():
    from tools.governance.decomposition_manifest_chain import RATIFICATION_RECORD_PINNED_DIGEST

    assert _sha(RECORD.read_bytes()) == RATIFICATION_RECORD_PINNED_DIGEST
    ledger = ROOT / "docs/governance/ledger/v18"
    terminal = json.loads((ledger / "terminal-receipt.json").read_bytes())
    lines = (ledger / "manifest.jsonl").read_bytes().splitlines(keepends=True)
    original_records = [line for line in lines if not json.loads(line).get("appended_after_terminal_receipt")]
    assert len(original_records) == 21 and original_records == lines[:21]
    assert len(lines) > 21
    assert hashlib.sha256(b"".join(original_records)).hexdigest() == terminal["manifest_sha256"]
