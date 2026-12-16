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
SQL2 = admin.read_sql(admin.DECOMPOSITION_FILE)
ROLES = admin.read_sql(admin.ROLES_FILE)
PY_FILES = sorted(p for p in PACKAGE.rglob("*.py") if "__pycache__" not in p.parts)


def _functions(sql: str) -> dict[str, tuple[str, str, str]]:
    """name -> (parameter text, header, full chunk) for every CREATE FUNCTION in one SQL file."""
    found = {}
    for chunk in sql.split("CREATE FUNCTION ")[1:]:
        name = chunk.split("(", 1)[0].strip()
        header = re.split(r"\bAS \$", chunk, maxsplit=1)[0]
        params = header[header.index("(") + 1: header.rindex(")", 0, header.find("RETURNS"))]
        found[name] = (params, header, chunk)
    return found


FUNCTIONS = _functions(SQL)
STAGE5_FUNCTIONS = _functions(SQL2)
ALL_FUNCTIONS = FUNCTIONS | STAGE5_FUNCTIONS
GUARDS = {"smart_ads_d4.installation_guard", "smart_ads_d4.decomposition_head_guard"}
RUNTIME_API = {"smart_ads_d4.observe_state", "smart_ads_d4.cas_floor"}
STAGE5_API = {"smart_ads_d4.lock_state", "smart_ads_d4.cas_decomposition_head"}
ADMIN_API = {"smart_ads_d4.install_installation", "smart_ads_d4.publish_key_state"}


def test_expected_functions_exist() -> None:
    assert set(FUNCTIONS) == RUNTIME_API | ADMIN_API | {"smart_ads_d4.installation_guard"}
    assert set(STAGE5_FUNCTIONS) == STAGE5_API | {"smart_ads_d4.decomposition_head_guard"}


def test_sql_is_plain_postgresql_without_extensions_or_driver_placeholders() -> None:
    for text in (SQL, SQL2, ROLES):
        assert "CREATE EXTENSION" not in text.upper()
        assert "%" not in text.replace("%ROWTYPE", "")  # only the plpgsql %ROWTYPE attribute
        assert not re.search(r"neon|supabase|fly\.io|pg_cron", text, re.IGNORECASE)


def test_roles_are_nologin_non_superuser_and_have_no_credentials() -> None:
    assert len(re.findall(r"CREATE ROLE smart_ads_d4_\w+ NOLOGIN NOSUPERUSER", ROLES)) == 3
    statements = "\n".join(line for line in ROLES.splitlines() if not line.lstrip().startswith("--"))
    assert not re.search(r"(?<!NO)LOGIN|PASSWORD|(?<!NO)SUPERUSER|(?<!NO)CREATEROLE", statements)


@pytest.mark.parametrize("name", sorted(ALL_FUNCTIONS))
def test_function_pins_search_path_and_security_definer(name: str) -> None:
    _, header, _ = ALL_FUNCTIONS[name]
    assert "SET search_path = pg_catalog, pg_temp" in header
    assert ("SECURITY DEFINER" in header) == (name not in GUARDS)


@pytest.mark.parametrize("name", sorted(ALL_FUNCTIONS))
def test_function_execute_is_revoked_from_public(name: str) -> None:
    assert re.search(rf"REVOKE ALL ON FUNCTION {re.escape(name)}\(.*?\)\s+FROM PUBLIC;", SQL + SQL2, re.DOTALL)


def test_runtime_role_can_only_execute_the_two_runtime_functions_and_admin_role_the_admin_ones() -> None:
    grants = re.findall(r"GRANT EXECUTE ON FUNCTION (smart_ads_d4\.\w+)\(.*?\)\s+TO (\w+);", SQL, re.DOTALL)
    runtime = {name for name, role in grants if role == "smart_ads_d4_runtime"}
    admin_set = {name for name, role in grants if role == "smart_ads_d4_admin"}
    assert runtime == RUNTIME_API and admin_set == ADMIN_API and len(grants) == 4


def test_stage5_functions_are_granted_only_to_the_runtime_role() -> None:
    grants = re.findall(r"GRANT (.*?) TO (\w+);", SQL2, re.DOTALL)
    assert {role for _, role in grants} == {"smart_ads_d4_runtime"} and len(grants) == 2
    names = {re.match(r"EXECUTE ON FUNCTION (smart_ads_d4\.\w+)\(", text).group(1) for text, _ in grants}
    assert names == STAGE5_API


def test_stage5_cas_checks_joint_state_under_a_row_lock_before_its_single_write() -> None:
    body = STAGE5_FUNCTIONS["smart_ads_d4.cas_decomposition_head"][2].split("$dcas$")[1]
    needles = (
        "p_old_floor_epoch IS DISTINCT FROM r.floor_epoch",
        "p_old_floor_head_digest IS DISTINCT FROM r.floor_head_digest",
        "p_old_floor_version IS DISTINCT FROM ('v:' || r.floor_seq::text)",
        "p_expected_head_locator IS DISTINCT FROM r.key_head_locator",
        "p_old_decomposition_head_locator IS DISTINCT FROM r.decomposition_head_locator",
        "p_old_decomposition_floor_epoch IS DISTINCT FROM r.decomposition_floor_epoch",
    )
    positions = [body.index(needle) for needle in needles]
    assert body.index("FOR UPDATE OF i") < min(positions) and max(positions) < body.index("RETURN false")
    assert body.index("RETURN false") < body.index("UPDATE smart_ads_d4.installation AS u")
    assert body.count("UPDATE smart_ads_d4.installation") == 1 and "floor_seq = r.floor_seq + 1" in body
    assert "FOR UPDATE OF i" in STAGE5_FUNCTIONS["smart_ads_d4.lock_state"][2]
    stale, write = body.index("RETURN false"), body.index("UPDATE smart_ads_d4.installation AS u")
    assert body.index("'SAD11'") < body.index("'SAD09'") < stale  # like SAD01 in cas_floor()
    assert stale < body.index("'SAD10'") < body.index("'SAD08'") < write  # a lost race is false, not a fork


def test_stage5_cas_treats_null_registers_and_clock_as_mismatches() -> None:
    body = STAGE5_FUNCTIONS["smart_ads_d4.cas_decomposition_head"][2].split("$dcas$")[1]
    assert "<>" not in body  # NULL <> x is NULL, which an IF takes as false
    for name in ("decomposition_head_register", "checkpoint_register", "head_register"):
        assert f"r.{name} IS DISTINCT FROM p_{name}" in body, name
    assert "p_clock_lower IS NULL OR" in body
    assert '(p_clock_lower COLLATE "C") < (r.last_clock_lower_utc COLLATE "C")' in body


def test_stage5_cas_validates_the_clock_like_the_table_and_by_round_trip_before_writing() -> None:
    body = STAGE5_FUNCTIONS["smart_ads_d4.cas_decomposition_head"][2].split("$dcas$")[1]
    shape = re.search(r"last_clock_lower_utc ~ ('\^.*?Z\$')", SQL).group(1)
    check = body.index(f"p_clock_lower ~ {shape}")
    assert body.index("RETURN false") < check < body.index("p_clock_lower::timestamptz AT TIME ZONE 'UTC'")
    assert check < body.index("clock_valid IS NOT TRUE") < body.index("UPDATE smart_ads_d4.installation AS u")


def test_stage5_migration_only_adds_objects() -> None:
    statements = "\n".join(line for line in SQL2.splitlines() if not line.lstrip().startswith("--"))
    assert not re.search(r"\b(DROP|DISABLE|CREATE OR REPLACE|ADD COLUMN|DELETE|TRUNCATE)\b", statements)
    assert "ENABLE ALWAYS TRIGGER installation_decomposition_guard_row" in statements


def test_no_table_privilege_is_ever_granted_and_nothing_is_granted_to_public() -> None:
    for text in (SQL, SQL2):
        assert not re.search(r"GRANT\s+(SELECT|INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER|ALL)\b", text, re.IGNORECASE)
        assert not re.search(r"TO\s+PUBLIC", text, re.IGNORECASE)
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
    assert set(re.findall(r"ERRCODE = '(SAD\d\d)'", SQL + SQL2)) == set(errors.DOMAIN_ERRORS)


@pytest.mark.parametrize("name,statement", [
    ("smart_ads_d4.observe_state", registers.OBSERVE_SQL),
    ("smart_ads_d4.cas_floor", registers.CAS_SQL),
    ("smart_ads_d4.lock_state", registers.LOCK_SQL),
    ("smart_ads_d4.cas_decomposition_head", registers.DECOMPOSITION_CAS_SQL),
    ("smart_ads_d4.install_installation", admin.INSTALL_SQL),
    ("smart_ads_d4.publish_key_state", admin.PUBLISH_SQL),
])
def test_python_statements_match_sql_signatures_in_order_and_type(name: str, statement: str) -> None:
    params = ALL_FUNCTIONS[name][0]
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
    assert "runtime_ops" not in source  # event recording is injected, never imported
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
