from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    "ignored_path",
    [
        "meta_ad_details.json",
        "meta_leads_raw.csv",
        "google_lead_context.csv",
        "google_click_context.csv",
        "meta_leads_raw.json",
        "meta_forms.json",
        "meta_lead_errors.json",
        "google_lead_errors.json",
        "tooling/governance/reviews/sample.md",
    ],
)
def test_lead_annex_outputs_are_covered_by_git_ignore(ignored_path: str) -> None:
    result = subprocess.run(
        ["git", "check-ignore", "--quiet", "--no-index", ignored_path],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"{ignored_path} must be matched by .gitignore"
