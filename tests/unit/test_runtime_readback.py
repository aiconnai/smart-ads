"""Contract and static hygiene tests for ``tools/runtime_readback.py``."""
from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from tools.runtime_readback import ReadbackObservation, ReadbackOutcome, observe_once

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO_ROOT / "tools" / "runtime_readback.py"
SRC_DIR = REPO_ROOT / "src" / "smart_ads"
ALLOWED_TOP_LEVEL = frozenset({"__future__", "collections", "dataclasses", "enum", "typing"})


class _CancelledError(BaseException):
    """Simulated non-Exception cancellation signal."""


def test_readback_outcome_members_are_exact() -> None:
    assert [(m.name, m.value) for m in ReadbackOutcome] == [
        ("NOT_APPLIED", "not_applied"),
        ("PENDING", "pending"),
        ("APPLIED", "applied"),
        ("DIVERGENT", "divergent"),
    ]


def test_readback_observation_is_frozen_and_preserves_evidence() -> None:
    evidence = {"cut_id": "cut-1"}
    obs = ReadbackObservation(ReadbackOutcome.PENDING, evidence)
    assert obs.outcome is ReadbackOutcome.PENDING
    assert obs.evidence is evidence
    with pytest.raises(FrozenInstanceError, match="cannot assign to field"):
        obs.outcome = ReadbackOutcome.APPLIED  # type: ignore[misc]


def test_observe_once_reads_at_most_once_and_returns_classification() -> None:
    calls: list[str] = []

    def read() -> int:
        calls.append("read")
        return 42

    def classify(value: int) -> ReadbackObservation[str]:
        calls.append(f"classify:{value}")
        return ReadbackObservation(ReadbackOutcome.APPLIED, f"v:{value}")

    obs = observe_once(read, classify)
    assert obs == ReadbackObservation(ReadbackOutcome.APPLIED, "v:42")
    assert calls == ["read", "classify:42"]


@pytest.mark.parametrize("exc", [OSError("io fail"), RuntimeError("boom"), _CancelledError("cancelled")])
def test_observe_once_propagates_read_exceptions_without_synthesizing_outcome(exc: BaseException) -> None:
    classify_calls: list[object] = []

    def read() -> object:
        raise exc

    def classify(value: object) -> ReadbackObservation[object]:
        classify_calls.append(value)
        return ReadbackObservation(ReadbackOutcome.NOT_APPLIED, value)

    with pytest.raises(type(exc), match=str(exc)):
        observe_once(read, classify)
    assert classify_calls == []


def test_observe_once_propagates_classifier_exceptions() -> None:
    def read() -> str:
        return "raw"

    def classify(_: str) -> ReadbackObservation[str]:
        raise ValueError("tampered row")

    with pytest.raises(ValueError, match="tampered row"):
        observe_once(read, classify)


def test_observe_once_fails_closed_on_invalid_observation_or_outcome_type() -> None:
    class _ObsSubclass(ReadbackObservation[str]):
        pass

    with pytest.raises(TypeError, match="readback: classifier must return ReadbackObservation"):
        observe_once(lambda: "x", lambda _: "applied")  # type: ignore[arg-type,return-value]

    with pytest.raises(TypeError, match="readback: classifier must return ReadbackObservation"):
        observe_once(
            lambda: "x",
            lambda v: _ObsSubclass(ReadbackOutcome.APPLIED, v),
        )

    with pytest.raises(TypeError, match="readback: classifier must return ReadbackObservation"):
        observe_once(
            lambda: "x",
            lambda v: ReadbackObservation("applied", v),  # type: ignore[arg-type]
        )


def test_runtime_readback_module_respects_hygiene_and_wheel_isolation() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= 800
    tree = ast.parse(source, filename=str(MODULE_PATH))
    doc = ast.get_docstring(tree) or ""
    assert "NON-PRODUCTION" in doc

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in ALLOWED_TOP_LEVEL
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            assert (node.module or "").split(".")[0] in ALLOWED_TOP_LEVEL
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_lines = (node.end_lineno or node.lineno) - node.lineno + 1
            assert fn_lines <= 49, f"{node.name} has {fn_lines} lines"
        elif isinstance(node, ast.Assert):
            raise AssertionError("tools/runtime_readback.py must not contain assert")
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}

    for path in sorted(SRC_DIR.rglob("*.py")):
        src_text = path.read_text(encoding="utf-8")
        assert "tools.runtime_readback" not in src_text, path
        src_tree = ast.parse(src_text, filename=str(path))
        for src_node in ast.walk(src_tree):
            if isinstance(src_node, ast.Import):
                assert all("runtime_readback" not in a.name for a in src_node.names), path
            elif isinstance(src_node, ast.ImportFrom):
                assert "runtime_readback" not in (src_node.module or ""), path
