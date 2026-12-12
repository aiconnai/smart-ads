"""Static contracts: the shipped SQL and Python must keep matching each other and the rules.

These run in the normal suite without a database. They cannot prove the SQL executes; the
opt-in PostgreSQL tests do that. They fail loudly if the SQL, the statement strings in
Python, or the least-privilege grants drift apart.
"""
from __future__ import annotations

import ast
from pathlib import Path
import re

import pytest

from tools.d4_runtime import admin, errors, registers

PACKAGE = Path(admin.__file__).resolve().parent
SQL = admin.read_sql(admin.SCHEMA_FILE)
ROLES = admin.read_sql(admin.ROLES_FILE)
PY_FILES = sorted(p for p in PACKAGE.rglob("*.py") if "__pycache__" not in p.parts)


def _functions() -> dict[str, tuple[str, str, str]]:
    """name -> (parameter text, header, full chunk) for every CREATE FUNCTION in the schema."""
    found = {}
    for chunk in SQL.split("CREATE FUNCTION ")[1:]:
        name = chunk.split("(", 1)[0].strip()
        header = re.split(r"\bAS \$", chunk, maxsplit=1)[0]
        params = header[header.index("(") + 1: header.rindex(")", 0, header.find("RETURNS"))]
        found[name] = (params, header, chunk)
    return found


FUNCTIONS = _functions()
RUNTIME_API = {"smart_ads_d4.observe_state", "smart_ads_d4.cas_floor"}
ADMIN_API = {"smart_ads_d4.install_installation", "smart_ads_d4.publish_key_state"}


def test_expected_functions_exist() -> None:
    assert set(FUNCTIONS) == RUNTIME_API | ADMIN_API | {"smart_ads_d4.installation_guard"}


def test_sql_is_plain_postgresql_without_extensions_or_driver_placeholders() -> None:
    for text in (SQL, ROLES):
        assert "CREATE EXTENSION" not in text.upper()
        assert "%" not in text.replace("%ROWTYPE", "")  # only the plpgsql %ROWTYPE attribute
        assert not re.search(r"neon|supabase|fly\.io|pg_cron", text, re.IGNORECASE)


def test_roles_are_nologin_non_superuser_and_have_no_credentials() -> None:
    assert len(re.findall(r"CREATE ROLE smart_ads_d4_\w+ NOLOGIN NOSUPERUSER", ROLES)) == 3
    statements = "\n".join(line for line in ROLES.splitlines() if not line.lstrip().startswith("--"))
    assert not re.search(r"(?<!NO)LOGIN|PASSWORD|(?<!NO)SUPERUSER|(?<!NO)CREATEROLE", statements)


@pytest.mark.parametrize("name", sorted(FUNCTIONS))
def test_function_pins_search_path_and_security_definer(name: str) -> None:
    _, header, _ = FUNCTIONS[name]
    assert "SET search_path = pg_catalog, pg_temp" in header
    assert ("SECURITY DEFINER" in header) == (name != "smart_ads_d4.installation_guard")


@pytest.mark.parametrize("name", sorted(FUNCTIONS))
def test_function_execute_is_revoked_from_public(name: str) -> None:
    assert re.search(rf"REVOKE ALL ON FUNCTION {re.escape(name)}\(.*?\)\s+FROM PUBLIC;", SQL, re.DOTALL)


def test_runtime_role_can_only_execute_the_two_runtime_functions_and_admin_role_the_admin_ones() -> None:
    grants = re.findall(r"GRANT EXECUTE ON FUNCTION (smart_ads_d4\.\w+)\(.*?\)\s+TO (\w+);", SQL, re.DOTALL)
    runtime = {name for name, role in grants if role == "smart_ads_d4_runtime"}
    admin_set = {name for name, role in grants if role == "smart_ads_d4_admin"}
    assert runtime == RUNTIME_API and admin_set == ADMIN_API and len(grants) == 4


def test_no_table_privilege_is_ever_granted_and_nothing_is_granted_to_public() -> None:
    assert not re.search(r"GRANT\s+(SELECT|INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER|ALL)\b", SQL, re.IGNORECASE)
    assert not re.search(r"TO\s+PUBLIC", SQL, re.IGNORECASE)
    assert "GRANT USAGE ON SCHEMA smart_ads_d4 TO smart_ads_d4_runtime, smart_ads_d4_admin;" in SQL


def test_cas_checks_full_old_floor_and_live_head_under_a_row_lock_before_writing() -> None:
    body = FUNCTIONS["smart_ads_d4.cas_floor"][2]
    for needle in (
        "p_old_epoch IS DISTINCT FROM r.floor_epoch",
        "p_old_head_digest IS DISTINCT FROM r.floor_head_digest",
        "p_old_version IS DISTINCT FROM ('v:' || r.floor_seq::text)",
        "p_expected_head_locator IS DISTINCT FROM r.key_head_locator",
        "FOR UPDATE OF i",
    ):
        assert needle in body, needle
    assert body.index("RETURN false") < body.index("UPDATE smart_ads_d4.installation AS u")
    assert body.index("SAD01") < body.index("RETURN false") < body.index("SAD03")
    assert body.count("UPDATE smart_ads_d4.installation") == 1


def test_observe_takes_a_share_lock_that_outlives_the_function_call() -> None:
    body = FUNCTIONS["smart_ads_d4.observe_state"][2]
    assert "FOR SHARE OF i" in body and "VOLATILE" in body


def test_guard_triggers_are_always_enabled_and_cover_delete_and_truncate() -> None:
    assert "BEFORE UPDATE OR DELETE ON smart_ads_d4.installation" in SQL
    assert "BEFORE TRUNCATE ON smart_ads_d4.installation" in SQL
    assert SQL.count("ENABLE ALWAYS TRIGGER") == 2


def test_every_sql_error_code_is_mapped_and_every_mapping_is_raised() -> None:
    assert set(re.findall(r"ERRCODE = '(SAD\d\d)'", SQL)) == set(errors.DOMAIN_ERRORS)


@pytest.mark.parametrize("name,statement", [
    ("smart_ads_d4.observe_state", registers.OBSERVE_SQL),
    ("smart_ads_d4.cas_floor", registers.CAS_SQL),
    ("smart_ads_d4.install_installation", admin.INSTALL_SQL),
    ("smart_ads_d4.publish_key_state", admin.PUBLISH_SQL),
])
def test_python_statements_match_sql_signatures_in_order_and_type(name: str, statement: str) -> None:
    params = FUNCTIONS[name][0]
    sql_types = re.findall(r"\bp_\w+\s+(\w+)", params)
    py_types = re.findall(r"%s::(\w+)", statement)
    assert sql_types == py_types and len(sql_types) == statement.count("%s")
    assert f"{name}(" in statement


def test_observe_column_list_equals_the_table_definition() -> None:
    table = SQL.split("CREATE TABLE smart_ads_d4.installation (", 1)[1].split("CONSTRAINT installation_pk", 1)[0]
    columns = re.findall(r"^\s+(\w+)\s+(?:text|bigint|boolean|bytea)\b", table, re.MULTILINE)
    assert tuple(columns) == registers.ROW_COLUMNS


# -- package hygiene (mirrors the repository budgets; the package is outside the wheel) -------
FORBIDDEN_IMPORTS = {
    "psycopg", "psycopg2", "psycopg_pool", "asyncpg", "sqlalchemy", "pg8000", "os", "sys", "socket",
    "subprocess", "urllib", "http", "ssl", "time", "random", "uuid",
}


@pytest.mark.parametrize("path", PY_FILES, ids=lambda p: p.name)
def test_package_files_have_no_driver_env_network_clock_or_asserts(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not imported & FORBIDDEN_IMPORTS, imported & FORBIDDEN_IMPORTS
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
    for needle in ("os.environ", "getenv(", "utcnow", ".now(", "LocalFileProtectedRuntime"):
        assert needle not in source, needle


@pytest.mark.parametrize("path", PY_FILES, ids=lambda p: p.name)
def test_package_files_respect_size_budgets(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= 800
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            assert (node.end_lineno or node.lineno) - node.lineno + 1 <= 49, node.name


def test_docstrings_state_non_production() -> None:
    for module in ("runtime.py", "registers.py", "admin.py", "errors.py", "__init__.py"):
        assert "non-production" in (PACKAGE / module).read_text(encoding="utf-8").lower(), module
