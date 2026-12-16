"""AST hygiene, packaging isolation, SQL portability, and Containerfile checks for ``tools/mcp_runtime``."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import sys
import tomllib

import pytest

from tools.mcp_runtime.pointer_verify import (
    _EXPECTED_HISTORY_COLS,
    _EXPECTED_POINTER_COLS,
)

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "tools" / "mcp_runtime"
FILES = sorted(PACKAGE.rglob("*.py"))
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49
ALLOWED_TOP_LEVEL = frozenset(
    {
        "__future__",
        "collections",
        "dataclasses",
        "functools",
        "gzip",
        "hashlib",
        "hmac",
        "http",
        "io",
        "math",
        "pathlib",
        "re",
        "sqlite3",
        "sys",
        "tarfile",
        "threading",
        "time",
        "typing",
        "urllib",
        "smart_ads",
        "tools",
    }
)
FORBIDDEN_TIME_ATTRS = frozenset({"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp", "astimezone"})


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_mcp_runtime_modules_are_discovered() -> None:
    assert {
        "__init__.py",
        "__main__.py",
        "atomic_swap.py",
        "hermes_auth.py",
        "oci_layout.py",
        "pointer_verify.py",
        "remote_object_store.py",
        "served_pointer.py",
        "server.py",
    } <= {p.name for p in FILES}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_mcp_runtime_size_limits_and_no_asserts(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= MAX_FILE_LINES
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= MAX_FUNCTION_LINES, f"{path.name}:{node.lineno} {node.name} has {length} lines"
        assert not isinstance(node, ast.Assert), f"{path.name}:{node.lineno} assert in mcp_runtime code"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_mcp_runtime_modules_labelled_non_production(path: Path) -> None:
    doc = ast.get_docstring(_tree(path)) or ""
    assert "NON-PRODUCTION" in doc, f"{path.name} must state NON-PRODUCTION"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_mcp_runtime_isolation_rules(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            pairs = [(alias.name.split(".")[0], alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import forbidden"
            mod = node.module or ""
            top = mod.split(".")[0]
            pairs = [(top, f"tools.{alias.name}") for alias in node.names] if mod == "tools" else [(top, mod)]
        else:
            pairs = []
        for top, module in pairs:
            assert top in ALLOWED_TOP_LEVEL, f"{path.name}: import {module!r} not allowlisted"
            if top == "tools":
                assert module == "tools.mcp_runtime" or module.startswith("tools.mcp_runtime."), (
                    f"{path.name}: forbidden tools import {module!r}"
                )
        if isinstance(node, ast.Attribute):
            assert node.attr not in FORBIDDEN_TIME_ATTRS, f"{path.name}: ambient clock .{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}, (
                f"{path.name}: forbidden builtin {node.id}"
            )


def _extract_sql_table_columns(sql_dir: Path) -> dict[str, tuple[str, ...]]:
    tables: dict[str, tuple[str, ...]] = {}
    for sql_file in sorted(sql_dir.glob("*.sql")):
        text = sql_file.read_text(encoding="utf-8")
        for match in re.finditer(r"CREATE TABLE(?:\s+IF NOT EXISTS)?\s+([a-z_][a-z0-9_]*)\s*\((.*?)\);", text, re.S):
            tname, body = match.group(1), match.group(2)
            cols: list[str] = []
            depth = 0
            for raw_line in body.splitlines():
                line = raw_line.strip().rstrip(",")
                if depth == 0 and line and not line.upper().startswith(("PRIMARY ", "UNIQUE ", "CHECK ", "FOREIGN ", "CONSTRAINT ")):
                    cols.append(line.split()[0])
                depth += raw_line.count("(") - raw_line.count(")")
            tables[tname] = tuple(cols)
    return tables


def test_mcp_runtime_sql_columns_match_verifier() -> None:
    sql_cols = _extract_sql_table_columns(PACKAGE / "sql")
    assert set(sql_cols) == {"served_snapshot_pointer", "served_snapshot_history"}
    assert sql_cols["served_snapshot_pointer"] == tuple(c[0] for c in _EXPECTED_POINTER_COLS)
    assert sql_cols["served_snapshot_history"] == tuple(c[0] for c in _EXPECTED_HISTORY_COLS)


def test_mcp_runtime_sql_migrations_are_plain_portable_sql() -> None:
    sql_files = sorted(p for p in (PACKAGE / "sql").iterdir() if p.is_file())
    assert [p.name for p in sql_files] == ["001_served_snapshot_pointer.sql"]
    raw = sql_files[0].read_text(encoding="utf-8")
    upper = raw.upper()
    assert "CREATE EXTENSION" not in upper
    assert "?" not in raw
    for bad_clock in (
        "NOW()", "NOW (", "CLOCK_TIMESTAMP", "CURRENT_TIMESTAMP", "CURRENT_DATE",
        "CURRENT_TIME", "LOCALTIMESTAMP", "LOCALTIME", "TRANSACTION_TIMESTAMP",
        "STATEMENT_TIMESTAMP", "TIMEOFDAY",
    ):
        assert bad_clock not in upper
    blocks = re.split(r"(?i)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+", raw)[1:]
    assert blocks
    for block in blocks:
        header = re.split(r"(?i)\bAS\s+\$\$", block, maxsplit=1)[0]
        assert "SECURITY INVOKER" in header
        assert "SET search_path = pg_catalog, pg_temp" in header
    for vendor in ("neon", "supabase", "fly.io", "pg_cron"):
        assert vendor not in raw.lower()


def test_wheel_sources_never_import_mcp_runtime() -> None:
    for path in sorted((ROOT / "src" / "smart_ads").rglob("*.py")):
        tree = _tree(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "tools.mcp_runtime" not in alias.name, path
                    assert alias.name.split(".")[0] != "tools", path
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert "tools.mcp_runtime" not in node.module, path
                assert node.module.split(".")[0] != "tools", path


def test_containerfile_and_readme_are_vendor_neutral_and_non_root() -> None:
    cf = (PACKAGE / "Containerfile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^FROM docker\.io/library/python:3\.12-slim-bookworm@sha256:[0-9a-f]{64} AS runtime$", cf)
    assert re.findall(r"(?m)^USER (.+)$", cf) == ["65532:65532"]
    assert "chmod -R go-w /app" in cf
    assert 'smart_ads.effect_authorized="false"' in cf
    assert 'smart_ads.runtime_mode="mcp_runtime_non_production"' in cf
    assert "NON-PRODUCTION" in cf
    readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
    assert "NON-PRODUCTION" in readme
    assert "effect_authorized: false" in readme
    for text in (cf.lower(), readme.lower()):
        for vendor in ("neon", "fly.io", "supabase", "aws", "cloudflare", "password=", "secret="):
            assert vendor not in text


def test_containerfile_installs_driver_and_wheel_separately() -> None:
    cf = (PACKAGE / "Containerfile").read_text(encoding="utf-8")
    pins = ROOT / "tools" / "d4_runtime" / "ci-postgres.txt"
    assert "COPY --chown=0:0 tools/d4_runtime/ci-postgres.txt /tmp/ci-postgres.txt" in cf
    assert "apt-get install -y --no-install-recommends libpq5 ca-certificates" in cf
    assert "PGSSLROOTCERT=/etc/ssl/certs/ca-certificates.crt" in cf
    assert re.search(
        r"pip install --no-deps --require-hashes --only-binary=:all: --no-cache-dir -r /tmp/ci-postgres\.txt",
        cf,
    )
    requirements = pins.read_text(encoding="utf-8").replace("\\\n", " ").splitlines()
    assert any(req.startswith("psycopg==") for req in requirements)
    for requirement in requirements:
        assert re.fullmatch(r"[a-z-]+==[0-9.]+(?:\s+--hash=sha256:[0-9a-f]{64})+\s*", requirement)
    assert "COPY --chown=0:0 dist/*.whl /tmp/wheelhouse/" in cf
    assert "pip install --no-deps --no-cache-dir /tmp/wheelhouse/*.whl" in cf


def test_containerfile_declares_isolated_image_boot_checks() -> None:
    """Check the build probes without requiring the separate runtime_host checkout."""
    cf = (PACKAGE / "Containerfile").read_text(encoding="utf-8")
    for package in (
        "mcp_runtime", "runtime_host", "d4_runtime", "catalog_runtime",
        "provider_runtime", "runtime_ops", "readiness_ops", "governance",
    ):
        assert f"COPY --chown=0:0 tools/{package} /app/tools/{package}" in cf
    assert "COPY --chown=0:0 tools/runtime_readback.py /app/tools/runtime_readback.py" in cf
    assert "PYTHONPATH=/app" in cf
    assert r"printf '%s\n' /app > /usr/local/lib/python3.12/site-packages/smart_ads_runtime.pth" in cf
    user_pos = cf.index("USER 65532:65532")
    probe_pos = cf.index(
        "RUN python3 -I -c 'import smart_ads, psycopg, tools.mcp_runtime.hermes_auth;",
    )
    assert user_pos < probe_pos
    probe = cf[probe_pos:].splitlines()[0]
    assert "from tools import catalog_runtime, d4_runtime, provider_runtime;" in probe
    assert "psycopg.pq.version()" in probe
    for target in ("mcp", "clock"):
        module = f"{target}_entrypoint"
        assert (
            f"FROM runtime AS {target}\n"
            f"RUN python3 -I -c 'import tools.runtime_host.{module}'\n"
            f'ENTRYPOINT ["python3", "-I", "-m", "tools.runtime_host.{module}"]'
        ) in cf


@pytest.mark.parametrize(("filename", "target"), [("fly.toml", "mcp"), ("clock.fly.toml", "clock")])
def test_fly_manifests_define_non_secret_always_on_services(filename: str, target: str) -> None:
    toml_path = ROOT / "deploy" / "fly" / filename
    source = toml_path.read_text(encoding="utf-8")
    config = tomllib.loads(source)
    keys = {"app", "primary_region", "build", "env", "http_service"}
    if target == "clock":
        keys.add("mounts")
    assert config.keys() == keys
    assert config["app"] == f"smart-ads-{target}"
    assert config["primary_region"] == "gru"
    dockerfile = config["build"]["dockerfile"]
    assert config["build"] == {"dockerfile": "../../tools/mcp_runtime/Containerfile", "build-target": target}
    assert (toml_path.parent / dockerfile).resolve() == (ROOT / "tools/mcp_runtime/Containerfile").resolve()
    assert (toml_path.parent / dockerfile).is_file()
    env = {
        "SMART_ADS_RUNTIME_MODE": "mcp_runtime_non_production",
        "SMART_ADS_EFFECT_AUTHORIZED": "false",
        "PORT": "8080",
    }
    if target == "clock":
        env |= {"SMART_ADS_CLOCK_HOST": "0.0.0.0", "SMART_ADS_CLOCK_FLOOR_PATH": "/data/clock_floor.sqlite"}
        assert config["mounts"] == {"source": "smart_ads_clock_floor", "destination": "/data"}
    assert config["env"] == env
    service = config["http_service"]
    assert service.keys() == {
        "internal_port", "force_https", "auto_stop_machines", "auto_start_machines",
        "min_machines_running", "checks",
    }
    assert service["internal_port"] == 8080
    assert service["force_https"] is True
    assert service["auto_stop_machines"] == "off"
    assert service["auto_start_machines"] is True
    assert service["min_machines_running"] == 1
    check, = service["checks"]
    assert check.keys() == {"method", "path", "interval", "timeout", "grace_period"}
    assert check["method"] == "GET"
    assert check["path"] == "/healthz"
    assert all(re.fullmatch(r"[1-9][0-9]*s", check[key]) for key in ("interval", "timeout", "grace_period"))
    assert not re.search(r"://|-pooler|secret|password|token|dsn|access[_-]key", source, re.IGNORECASE)


def test_clock_readme_documents_the_single_writer_invariant() -> None:
    runtime_readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
    assert "exactly one clock Machine as the sole writer" in runtime_readme
    assert "`/data/clock_floor.sqlite`" in runtime_readme
    assert "`smart_ads_clock_floor`" in runtime_readme
    deploy_readme = (ROOT / "deploy/fly/README.md").read_text(encoding="utf-8")
    assert "deploy/fly/clock.fly.toml --ha=false" in deploy_readme


def test_unconfigured_entrypoint_fails_closed_under_isolated_python() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", str(PACKAGE / "__main__.py")],
        cwd=str(ROOT),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 2
    assert '"effect_authorized":false' in proc.stderr
    assert '"status":"unconfigured"' in proc.stderr
