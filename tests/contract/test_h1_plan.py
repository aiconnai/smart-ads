"""Check the non-executable H1.D planning manifest against the repository's CI and ADR targets."""
from decimal import Decimal, ROUND_HALF_UP
import json
from pathlib import Path
import re

from tests._workflow import workflow_block
from tools.readiness_ops.homologation import REQUIRED


ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / "docs/operations/h1-plan.md"
TEXT = PLAN.read_text(encoding="utf-8")
MANIFEST = json.loads(TEXT.split("```json\n", 1)[1].split("```", 1)[0], parse_float=Decimal)


def test_review_only_and_no_broken_local_references():
    assert MANIFEST["phase"] == "H1.D"
    assert MANIFEST["effect_authorized"] is MANIFEST["provider_access"] is False
    assert "`BLOCKED`" in TEXT
    assert "suspender merges" in TEXT and "reversão específica" in TEXT and "`strict=false`" in TEXT
    assert "parada reversível" in TEXT and "suspender os computes Neon" in TEXT
    assert "parar as duas máquinas Fly.io" in TEXT and "ambiente isolado" in TEXT
    for target in re.findall(r"\]\(([^)]+)\)", TEXT):
        if not target.startswith("https://"):
            assert (PLAN.parent / target).is_file(), target


def test_strict_proposal_preserves_existing_checks_and_matches_ci():
    proposal = MANIFEST["protection"]
    assert proposal["strict"] is proposal["preserve_existing"] is True
    jobs = {"pytest": "pytest", "oci-governance": "gov1-etapa11-oci", "postgres-governance": "runtime-postgres"}
    assert set(proposal["minimum"]) == set(REQUIRED) == set(jobs)
    for name, stem in jobs.items():
        workflow = (ROOT / ".github/workflows" / f"{stem}.yml").read_text(encoding="utf-8")
        block = workflow_block(workflow, f"  {name}:")
        assert f"name: {name}" in block.splitlines() or not re.search(r"^name:", block, re.MULTILINE)
        for event in ("pull_request", "push"):
            assert "branches: [main]" in workflow_block(workflow, f"  {event}:")


def test_adr_0002_runtime_and_recovery_limits():
    fly, neon, recovery = (MANIFEST[key] for key in ("fly", "neon", "recovery"))
    assert fly["region"] == "gru" and fly["writers"] == 1 and fly["journal_gb"] > 0
    clock = MANIFEST["clock"]
    assert clock["region"] == fly["region"] and clock["machines"] == 1 and clock["volume_gb"] == 1
    assert clock["independent"] is True
    assert neon["region"] == "aws-sa-east-1" and neon["major"] == 18 and neon["direct"] is True
    assert neon["suspend_timeout_seconds"] == -1 and neon["history_retention_seconds"] >= 7 * 86400
    assert 0 < recovery["ledger_export_seconds"] <= 60
    assert 0 < recovery["joint_interval_seconds"] < recovery["rpo_seconds"]
    assert 0 < recovery["rpo_seconds"] <= 300 and 0 < recovery["rto_seconds"] <= 1800
    assert recovery["monthly_drills"] >= 1 and recovery["audit_days"] >= 365


def test_stop_all_writers_before_materializing_and_capturing_objects():
    steps = TEXT.split("### Prova de recuperação conjunta e PITR")[1].split("###")[0]
    expected = [
        "parar o executor, o supervisor da cerca e todos os demais escritores",
        "materializar as versões exatas",
        "Capturar banco, journal e objetos",
        "digests dos dois manifestos",
        "falha inesperada",
        "sob quarentena",
        "bucket Tigris isolado",
        "via PITR gerenciado",
        "reconciliação assinada",
    ]
    offsets = [steps.index(step) for step in expected]
    assert offsets == sorted(offsets)


def test_ledger_plan_requires_session_lock_and_suspension_on_connection_loss():
    ledger = MANIFEST["ledger"]
    assert ledger["lock"] == "pg_advisory_lock" and ledger["scope"] == "session"
    assert ledger["sessions"] == 2 and ledger["same_schema_key"] is True
    assert ledger["while_held"] is False and ledger["after_disconnect"] is True
    assert ledger["on_loss"] == "suspend_and_quarantine"
    runtime = (ROOT / "tools/provider_runtime/reservation_ledger.py").read_text(encoding="utf-8")
    for participant, operation in (("holder", "pg_advisory_lock_shared"), ("recovery", "pg_try_advisory_lock")):
        assert ledger[participant] == operation
        assert f"pg_catalog.{operation}(" in runtime


def test_estimate_reconciles_subtotals_and_proposed_limits():
    budget = MANIFEST["budget_usd"]
    hours, duration = budget["month_hours"], budget["drill_hours"]

    def cents(value):
        return value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    rows = {name: Decimal(value.replace(",", ".")) for name, value in re.findall(
        r"^\| ([^|]+) \| [^|]+ \| ([0-9,]+) \|$", TEXT, re.MULTILINE
    )}
    assert rows == {
        "Máquinas": (MANIFEST["fly"]["writers"] + MANIFEST["clock"]["machines"]) * Decimal("12"),
        "Volumes": (MANIFEST["fly"]["journal_gb"] + MANIFEST["clock"]["volume_gb"]) * Decimal("0.15"),
        "Banco": Decimal("0.25") * hours * Decimal("0.106"),
        "Dados": 5 * Decimal("0.35"),
        "Objetos": 10 * Decimal("0.02") + 100 * Decimal("0.005"),
        "Margem mensal": Decimal("12"),
    }
    base = cents(sum(rows.values()))
    drill = cents(duration * (Decimal("0.106") + 5 * Decimal("0.35") / hours) + 10 * Decimal("0.005") + 2)
    monthly = base + MANIFEST["recovery"]["monthly_drills"] * drill
    assert base == budget["base"]
    assert 0 < drill == budget["drill_increment"] < budget["drill_limit"] * budget["alert_pct"] / 100
    assert 0 < monthly == budget["month_with_drill"] < budget["month_limit"] * budget["alert_pct"] / 100
    assert f'US$ {budget["month_limit"]} por mês' in TEXT
    assert f'US$ {budget["drill_limit"]} adicionais por exercício' in TEXT
    assert f'alerta em {budget["alert_pct"]}%' in TEXT
    for value in (base, drill, monthly):
        assert f"US$ {value:.2f}".replace(".", ",") in TEXT
