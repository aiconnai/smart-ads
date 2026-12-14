"""Unit tests for the deterministic JUnit-to-weights aggregator."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.ci import measure_test_weights as measure
from tools.ci import run_parallel_pytest as runner


def _junit(*cases: tuple[str, str, str | None]) -> str:
    body = "".join(
        f'<testcase classname="{cls}" name="{name}"' + (f' time="{time}"' if time is not None else "") + "/>"
        for cls, name, time in cases
    )
    return f'<?xml version="1.0"?><testsuites><testsuite name="pytest">{body}</testsuite></testsuites>'


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    for rel in ("tests/unit/test_a.py", "tests/test_b.py", "tests/governance/test_c.py"):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
    (tmp_path / "other.py").write_text("", encoding="utf-8")
    return tmp_path


def _xml(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_aggregate_sums_cases_per_file_in_milliseconds_across_reports(repo: Path) -> None:
    first = _xml(
        repo,
        "w1.xml",
        _junit(
            ("tests.unit.test_a", "test_x", "0.0504"),
            ("tests.unit.test_a.TestK", "test_y", "1.2"),
            ("tests.test_b", "test_z", "0.0004"),
        ),
    )
    second = _xml(repo, "w2.xml", _junit(("tests.governance.test_c", "test_w", "2.0005")))
    third = _xml(repo, "w3.xml", _junit(("tests.unit.test_a", "test_v", "0.75")))
    assert measure.aggregate_weights([first, second, third], repo) == {
        "governance/test_c.py": 2000,
        "test_b.py": 1,
        "unit/test_a.py": 2000,
    }


def test_aggregate_is_independent_of_report_order_and_rendering_is_canonical(repo: Path) -> None:
    one = _xml(repo, "one.xml", _junit(("tests.unit.test_a", "t", "0.3333"), ("tests.test_b", "t", "1")))
    two = _xml(repo, "two.xml", _junit(("tests.unit.test_a", "t", "0.1111")))
    forward = measure.aggregate_weights([one, two], repo)
    backward = measure.aggregate_weights([two, one], repo)
    assert forward == backward
    assert list(forward) == sorted(forward)
    text = measure.render_weights(forward)
    assert text == measure.render_weights(backward)
    assert text.endswith("\n")
    assert list(json.loads(text)["weights"]) == sorted(forward)


def test_rendered_weights_round_trip_through_the_runner_loader(repo: Path) -> None:
    report = _xml(repo, "w.xml", _junit(("tests.unit.test_a", "t", "0.5"), ("tests.test_b", "t", "0")))
    target = repo / "weights.json"
    target.write_text(measure.render_weights(measure.aggregate_weights([report], repo)), encoding="utf-8")
    assert dict(runner.load_weights(target)) == {"test_b.py": 1, "unit/test_a.py": 500}


def test_module_level_collection_skip_is_attributed_to_the_module_named_in_the_case(repo: Path) -> None:
    report = _xml(
        repo,
        "w.xml",
        _junit(("", "tests.governance.test_c", "0.000"), ("tests.governance.test_c", "t", "0.2")),
    )
    assert measure.aggregate_weights([report], repo) == {"governance/test_c.py": 200}


def test_zero_total_time_is_clamped_to_one_millisecond(repo: Path) -> None:
    report = _xml(repo, "w.xml", _junit(("tests.test_b", "t", "0.0"), ("tests.test_b", "u", "0.0001")))
    assert measure.aggregate_weights([report], repo) == {"test_b.py": 1}


@pytest.mark.parametrize(
    ("xml", "message"),
    (
        ("<testsuites>", "cannot parse JUnit XML"),
        ('<testsuites><testsuite name="pytest"/></testsuites>', "no test cases found"),
        (_junit(("tests.unit.test_missing", "t", "1")), "cannot resolve a test file for 'tests.unit.test_missing'"),
        (_junit(("other", "t", "1")), "outside tests/: 'other'"),
        (_junit(("", "t", "1")), "cannot resolve a test file for 't'"),
        (_junit(("tests.test_b", "t", None)), "missing time attribute"),
        (_junit(("tests.test_b", "t", "abc")), "invalid time 'abc'"),
        (_junit(("tests.test_b", "t", "-1")), "invalid time '-1'"),
        (_junit(("tests.test_b", "t", "nan")), "invalid time 'nan'"),
    ),
)
def test_aggregate_fails_closed_on_unusable_reports(repo: Path, xml: str, message: str) -> None:
    report = _xml(repo, "bad.xml", xml)
    with pytest.raises(measure.MeasureError, match=message):
        measure.aggregate_weights([report], repo)


def test_aggregate_fails_closed_without_reports_or_with_unreadable_report(repo: Path) -> None:
    with pytest.raises(measure.MeasureError, match="no JUnit reports given"):
        measure.aggregate_weights([], repo)
    with pytest.raises(measure.MeasureError, match="cannot read JUnit report"):
        measure.aggregate_weights([repo / "absent.xml"], repo)


def test_main_writes_the_weights_file_and_reports_failures(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = _xml(repo, "w.xml", _junit(("tests.unit.test_a", "t", "0.25")))
    target = repo / "out.json"
    rc = measure.main(["--repo-root", str(repo), "--output", str(target), str(report)])
    assert rc == 0
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "version": runner.WEIGHTS_FORMAT_VERSION,
        "weights": {"unit/test_a.py": 250},
    }

    broken = _xml(repo, "broken.xml", "<oops")
    rc = measure.main(["--repo-root", str(repo), "--output", str(repo / "never.json"), str(broken)])
    assert rc == runner.INFRA_ERROR_EXIT_CODE
    assert "cannot parse JUnit XML" in capsys.readouterr().err
    assert not (repo / "never.json").exists()
