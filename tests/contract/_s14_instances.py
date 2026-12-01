"""Shared Subproject-14 rollback test helpers and real instances of the nine S14 P1 envelopes.

Every check here raises explicitly (never a plain ``assert``) so the suites stay effective under ``python -O``.
The contract test modules import these helpers; the envelope factories are imported lazily from those modules
inside `s14_cores` to avoid an import cycle.
"""
from __future__ import annotations

import ast
import base64
import hashlib
from pathlib import Path
from typing import Any

from smart_ads.contracts.jcs import ArtifactLocator, p1_content_digest
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord,
    FeatureFlagReadbackRecord,
    RollbackDrainRecord,
    RollbackToggleEvent,
)
from smart_ads.contracts.rollback_execution import RollbackQueryLog, RollbackTestReceipt, RollbackToggleResult
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, RollbackTestProtocol

ALLOWED_STDLIB_IMPORTS: frozenset[str] = frozenset({"__future__", "collections.abc", "dataclasses", "types", "typing"})
MAX_MODULE_LINES = 550
MAX_FUNCTION_LINES = 49
_KEY_REGISTRY_SCHEMA = "smart_ads/key_authorization_registry/v1"

S14_P1_TYPES: tuple[type[Any], ...] = (
    RollbackPrestateRecord,
    RollbackTestProtocol,
    RollbackToggleEvent,
    FeatureFlagAckRecord,
    RollbackDrainRecord,
    FeatureFlagReadbackRecord,
    RollbackQueryLog,
    RollbackToggleResult,
    RollbackTestReceipt,
)


def _expect(condition: object, message: str = "expectation failed") -> None:
    """Explicit check that still fails under ``python -O`` (plain ``assert`` is stripped there)."""
    if not condition:
        raise AssertionError(message)


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode()).hexdigest()


def _loc(schema: str, tag: str) -> dict[str, Any]:
    return ArtifactLocator.from_digest(schema, _digest(tag)).to_dict()


def _integrity(*, signed: bool, envelope: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "key_id": "key:ed25519:" + "ab" * 32,
        "key_registry_snapshot_locator": _loc(_KEY_REGISTRY_SCHEMA, "registry"),
    }
    if signed and envelope is not None:
        out["content_digest"] = p1_content_digest({**envelope, "integrity": dict(out)})
        out["signature_base64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
    return out


def _sign(core: dict[str, Any]) -> dict[str, Any]:
    return {**core, "integrity": _integrity(signed=True, envelope=core)}


def expect_pure_contract_module(path: Path) -> None:
    """``path`` imports only `ALLOWED_STDLIB_IMPORTS` and ``smart_ads.contracts.*`` and has no ``assert``."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    smart = {name for name in imported if name.split(".")[0] == "smart_ads"}
    impure = sorted(name for name in smart if not name.startswith("smart_ads.contracts."))
    _expect(not impure, f"{path.name}: non-contract smart_ads imports {impure}")
    stdlib = sorted((imported - smart) - ALLOWED_STDLIB_IMPORTS)
    _expect(not stdlib, f"{path.name}: disallowed imports {stdlib}")
    asserts = sum(isinstance(node, ast.Assert) for node in ast.walk(tree))
    _expect(asserts == 0, f"{path.name}: {asserts} assert statements")


def expect_line_budgets(*paths: Path, max_lines: int = MAX_MODULE_LINES) -> None:
    """Each file has ``<= max_lines`` lines and every function spans ``<= MAX_FUNCTION_LINES`` lines."""
    for path in paths:
        source = path.read_text(encoding="utf-8")
        line_count = len(source.splitlines())
        _expect(line_count <= max_lines, f"{path.name}: {line_count} lines > {max_lines}")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
                span = node.end_lineno - node.lineno + 1
                _expect(span <= MAX_FUNCTION_LINES, f"{path.name}:{node.name} spans {span} lines")


def expect_no_asserts(*paths: Path) -> None:
    """Test modules must not rely on plain ``assert`` (stripped under ``python -O``)."""
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        lines = sorted(node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert))
        _expect(not lines, f"{path.name}: plain assert at lines {lines}")


def s14_cores() -> dict[str, dict[str, Any]]:
    """Return one valid core (no ``integrity``) per Subproject-14 schema, keyed by schema id."""
    from tests.contract import test_rollback_events_contracts as _events
    from tests.contract import test_rollback_execution_contracts as _execution
    from tests.contract import test_rollback_protocol_contracts as _protocol

    factories = (
        (RollbackPrestateRecord, _protocol._prestate_core),
        (RollbackTestProtocol, _protocol._protocol_core),
        (RollbackToggleEvent, _events._toggle),
        (FeatureFlagAckRecord, _events._ack),
        (RollbackDrainRecord, _events._drain),
        (FeatureFlagReadbackRecord, _events._readback),
        (RollbackQueryLog, _execution._log_core),
        (RollbackToggleResult, _execution._toggle_core),
        (RollbackTestReceipt, _execution._receipt_core),
    )
    return {cls.SCHEMA: factory() for cls, factory in factories}


def s14_instances() -> dict[str, Any]:
    """Build one valid, unsigned-integrity instance per Subproject-14 schema."""
    integrity = {"integrity": _integrity(signed=False)}
    by_schema = {cls.SCHEMA: cls for cls in S14_P1_TYPES}
    return {schema: by_schema[schema].from_dict({**core, **integrity}) for schema, core in s14_cores().items()}
