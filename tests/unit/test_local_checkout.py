"""Exercise the worker checkout with real Git, also runnable without pytest on the VM."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap

ROOT = Path(__file__).resolve().parents[2]


def test_persistent_worker_restores_full_checkout() -> None:
    workflow = (ROOT / ".github/workflows/local-pytest.yml").read_text(encoding="utf-8")
    step = workflow.split("- name: Keep the trusted generator", 1)[1].split(
        "      - uses: actions/checkout", 1
    )[0]
    script = textwrap.dedent(step.split("run: |", 1)[1])
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        repo = temp / "workspace"
        repo.mkdir()

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=repo, check=True)

        git("init", "-q")
        helper = Path("tools/ci/lock_requirements.py")
        (repo / helper.parent).mkdir(parents=True)
        for path in (helper, Path("pyproject.toml"), Path("uv.lock")):
            shutil.copyfile(ROOT / path, repo / path)
        git("add", ".")
        git("-c", "user.name=CI", "-c", "user.email=ci@example.org", "commit", "-qm", "fixture")

        # Previous non-cone checkout wrote to .git/config, not config.worktree.
        git("config", "--local", "core.sparseCheckout", "true")
        (repo / ".git/info/sparse-checkout").write_text(f"{helper}\n", encoding="utf-8")
        git("checkout", "-qf", "--detach", "HEAD")
        assert not (repo / "pyproject.toml").exists()
        trusted = repo / ".trusted-ci-tools" / helper
        trusted.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / helper, trusted)
        subprocess.run(
            ["bash", "-c", script], cwd=repo, check=True, env={**os.environ, "RUNNER_TEMP": directory}
        )

        # actions/checkout@v4 drops the worktree override before checking out the source.
        git("sparse-checkout", "disable")
        git("config", "--local", "--unset-all", "extensions.worktreeConfig")
        git("checkout", "-qf", "HEAD")
        for name in ("pyproject.toml", "uv.lock"):
            assert (repo / name).is_file(), name
        subprocess.run(
            [
                sys.executable, "-I", str(temp / "smart-ads-lock-requirements.py"),
                "--pyproject", "pyproject.toml", "--lock", "uv.lock", "--output", "requirements.txt",
            ],
            cwd=repo,
            check=True,
        )
        assert "--hash=sha256:" in (repo / "requirements.txt").read_text(encoding="utf-8")


if __name__ == "__main__":
    test_persistent_worker_restores_full_checkout()
