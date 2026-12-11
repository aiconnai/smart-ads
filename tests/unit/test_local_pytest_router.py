from __future__ import annotations

import os
from pathlib import Path
import subprocess
import textwrap
from typing import Any

import pytest

from tools.ci import local_pytest_router as router

REPO_ROOT = Path(__file__).resolve().parents[2]


class _FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_route_returns_success_when_macbook_runner_passes() -> None:
    calls: list[tuple[str, str]] = []
    polls = [
        {"jobs": [{"name": router.TEST_JOB, "status": "in_progress", "runner_name": router.RUNNER}]},
        {
            "jobs": [
                {
                    "name": router.TEST_JOB,
                    "status": "completed",
                    "conclusion": "success",
                    "runner_name": router.RUNNER,
                }
            ]
        },
    ]

    def fake_request(method: str, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        calls.append((method, endpoint))
        if method == "POST" and endpoint.endswith("/dispatches"):
            return {"workflow_run_id": 12345}
        if method == "GET" and endpoint == "actions/runs/12345/jobs":
            return polls.pop(0)
        raise AssertionError(f"Unexpected call: {method} {endpoint}")

    clock = _FakeClock()
    result = router.route({"ref": "main"}, request=fake_request, clock=clock, sleep=clock.sleep)
    assert result.outcome == "success"
    assert result.run_url == f"https://github.com/{router.REPOSITORY}/actions/runs/12345"
    assert result.local_wait_seconds == 0
    assert result.fallback_reason == ""
    assert not any(endpoint.endswith("/cancel") for _, endpoint in calls)


def test_route_returns_test_failed_when_record_step_fails() -> None:
    def fake_request(method: str, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if method == "POST" and endpoint.endswith("/dispatches"):
            return {"workflow_run_id": 77}
        if method == "GET" and endpoint == "actions/runs/77/jobs":
            return {
                "jobs": [
                    {
                        "name": router.TEST_JOB,
                        "status": "completed",
                        "conclusion": "failure",
                        "runner_name": router.RUNNER,
                        "steps": [{"name": router.TEST_STEP, "conclusion": "failure"}],
                    }
                ]
            }
        raise AssertionError(f"Unexpected call: {method} {endpoint}")

    clock = _FakeClock()
    result = router.route({"ref": "main"}, request=fake_request, clock=clock, sleep=clock.sleep)
    assert result.outcome == "test-failed"
    assert result.run_url == f"https://github.com/{router.REPOSITORY}/actions/runs/77"


def test_route_falls_back_on_infra_failure_or_wrong_runner() -> None:
    assert (
        router.test_outcome(
            {
                "runner_name": router.RUNNER,
                "conclusion": "failure",
                "steps": [{"name": "Run actions/checkout@v4", "conclusion": "failure"}],
            }
        )
        == "fallback"
    )
    assert (
        router.test_outcome(
            {
                "runner_name": "other-runner",
                "conclusion": "success",
            }
        )
        == "fallback"
    )


def test_route_cancels_and_falls_back_when_queue_deadline_elapses() -> None:
    cancelled = False

    def fake_request(method: str, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal cancelled
        if method == "POST" and endpoint.endswith("/dispatches"):
            return {"workflow_run_id": 88}
        if method == "GET" and endpoint == "actions/runs/88/jobs":
            return {"jobs": [{"name": router.TEST_JOB, "status": "queued", "runner_name": None}]}
        if method == "POST" and endpoint == "actions/runs/88/cancel":
            cancelled = True
            return {}
        raise AssertionError(f"Unexpected call: {method} {endpoint}")

    clock = _FakeClock()
    result = router.route({"ref": "main"}, request=fake_request, clock=clock, sleep=clock.sleep)
    assert result.outcome == "fallback"
    assert result.run_url == f"https://github.com/{router.REPOSITORY}/actions/runs/88"
    assert result.fallback_reason == "queue-timeout"
    assert cancelled is True
    assert clock.now >= router.QUEUE_SECONDS


@pytest.mark.parametrize("includes_skipped_worker", [False, True])
def test_route_cancels_and_falls_back_when_authorization_fails(includes_skipped_worker: bool) -> None:
    cancelled = False

    def fake_request(method: str, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal cancelled
        if method == "POST" and endpoint.endswith("/dispatches"):
            return {"workflow_run_id": 99}
        if method == "GET" and endpoint == "actions/runs/99/jobs":
            jobs = [{"name": router.AUTHORIZE_JOB, "status": "completed", "conclusion": "failure"}]
            if includes_skipped_worker:
                jobs.append({"name": router.TEST_JOB, "status": "completed", "conclusion": "skipped"})
            return {"jobs": jobs}
        if method == "POST" and endpoint == "actions/runs/99/cancel":
            cancelled = True
            return {}
        raise AssertionError(f"Unexpected call: {method} {endpoint}")

    clock = _FakeClock()
    result = router.route({"ref": "main"}, request=fake_request, clock=clock, sleep=clock.sleep)
    assert result.outcome == "fallback"
    assert result.run_url == f"https://github.com/{router.REPOSITORY}/actions/runs/99"
    assert result.fallback_reason == "authorization-failed"
    assert cancelled is True


def test_route_falls_back_when_dispatch_fails_or_missing_run_id() -> None:
    def failing_request(method: str, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        raise router.APIError("dispatch unavailable")

    def empty_run_id_request(method: str, endpoint: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"workflow_run_id": None}

    clock = _FakeClock()
    for request in (failing_request, empty_run_id_request):
        result = router.route({"ref": "main"}, request=request, clock=clock, sleep=clock.sleep)
        assert result.outcome == "fallback"
        assert result.fallback_reason == "dispatch-unavailable"
        assert result.local_wait_seconds is None


def test_api_raises_api_error_on_non_object_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Completed:
        stdout = "[]"

    monkeypatch.setattr(router.subprocess, "run", lambda *args, **kwargs: _Completed())
    with pytest.raises(router.APIError, match="GitHub Actions response was not an object"):
        router.api("GET", "actions/runs/1/jobs")


def test_router_reports_queue_timeout_without_changing_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    clock = _FakeClock()
    requests = []

    def request(method: str, endpoint: str, payload: Any = None) -> dict[str, Any]:
        requests.append((method, endpoint))
        if method == "POST" and endpoint.endswith("/dispatches"):
            return {"workflow_run_id": 42}
        if method == "GET":
            return {"jobs": [{"name": router.TEST_JOB, "status": "queued"}]}
        return {}

    # Keep the real polling and output code, with the time source and API controlled.
    route = router.route
    monkeypatch.setattr(router, "route", lambda payload: route(
        payload, request=request, clock=clock, sleep=clock.sleep,
    ))
    monkeypatch.setenv("CI_RUN_ID", "101")
    monkeypatch.setenv("CI_RUN_ATTEMPT", "1")
    monkeypatch.setenv("CI_SOURCE_SHA", "a" * 40)
    output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    router.main()

    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert outputs["outcome"] == "fallback"
    assert outputs["local_wait_seconds"] == "75"
    assert outputs["fallback_reason"] == "queue-timeout"
    assert ("POST", "actions/runs/42/cancel") in requests


def test_workflow_summary_explains_hosted_fallback(tmp_path: Path) -> None:
    workflow = (REPO_ROOT / ".github/workflows/pytest.yml").read_text(encoding="utf-8")
    step = workflow.split("      - name: Summarize pytest routing\n", 1)[1].split("\n      - name:", 1)[0]
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    summary = tmp_path / "summary"
    subprocess.run(
        ["bash", "-c", script], check=True, capture_output=True,
        env={
            **os.environ,
            "GITHUB_STEP_SUMMARY": str(summary),
            "RUN_HOSTED_RERUN": "false",
            "CURRENT_LOCAL_RESULT": "false",
            "LOCAL_RESULT": "success",
            "LOCAL_ATTEMPT": "1",
            "LOCAL_WAIT": "75",
            "LOCAL_RUN_URL": "https://github.com/aiconnai/smart-ads/actions/runs/42",
            "FALLBACK_REASON": "queue-timeout",
        },
    )
    report = summary.read_text(encoding="utf-8")
    assert "Runner: ubuntu-latest (shards)" in report
    assert "Fallback reason: queue-timeout" in report
    assert "75 s (attempt 1)" in report


@pytest.mark.parametrize("has_parallel_runner", [False, True])
def test_macbook_worker_uses_runner_available_at_checked_out_sha(
    tmp_path: Path, has_parallel_runner: bool,
) -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "local-pytest.yml").read_text(encoding="utf-8")
    step = workflow.split("      - name: Run tests\n", 1)[1].split("\n      - name:", 1)[0]
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    interpreter = tmp_path / "ci-venv" / "bin" / "python"
    interpreter.parent.mkdir(parents=True)
    interpreter.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    interpreter.chmod(0o755)
    if has_parallel_runner:
        module = tmp_path / "tools" / "ci" / "run_parallel_pytest.py"
        module.parent.mkdir(parents=True)
        module.touch()
    result_path = tmp_path / "result"
    proc = subprocess.run(
        ["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, check=True,
        env={**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(result_path)},
    )
    expected_args = (
        ["-m", "tools.ci.run_parallel_pytest", "--workers", "4"] if has_parallel_runner
        else ["-m", "pytest", "-q", "-W", "error", "-p", "no:cacheprovider"]
    )
    assert proc.stdout.splitlines() == expected_args
    assert result_path.read_text(encoding="utf-8") == "exit_code=0\n"


def test_workflows_preserve_required_check_and_public_repo_guards() -> None:
    pytest_wf = (REPO_ROOT / ".github" / "workflows" / "pytest.yml").read_text(encoding="utf-8")
    local_wf = (REPO_ROOT / ".github" / "workflows" / "local-pytest.yml").read_text(encoding="utf-8")

    for token in (
        "name: pytest",
        "try-local:",
        "github.event.pull_request.head.repo.full_name == github.repository",
        "github.event.pull_request.draft == false",
        "contents/tools/ci/local_pytest_router.py?ref=$CI_BASE_SHA",
        "attempt: ${{ github.run_attempt }}",
        "needs.try-local.outputs.attempt == github.run_attempt",
        "if: ${{ !cancelled() }}",
    ):
        assert token in pytest_wf

    for token in (
        "permissions: {}",
        "workflow_dispatch:",
        "github.repository == 'aiconnai/smart-ads' && github.ref == 'refs/heads/main'",
        "runs-on: [self-hosted, Linux, ARM64, macbook-4c-4g]",
        "path: .trusted-ci-tools",
        "rm -rf .trusted-ci-tools",
        "git sparse-checkout disable",
        "persist-credentials: false",
        "steps.pytest.outputs.exit_code == '1' || steps.pytest.outputs.exit_code == '2'",
        "Record test failure",
    ):
        assert token in local_wf
