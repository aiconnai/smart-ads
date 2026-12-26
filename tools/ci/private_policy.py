#!/usr/bin/env python3
"""NON-PRODUCTION. Read-only strict branch policy diff and verification (stdlib only).

Evaluates GitHub branch protection snapshots, inherited branch rulesets, and PR check-runs
for the three required Smart Ads aggregator jobs (`pytest`, `oci-governance`,
`postgres-governance`) while preserving extra checks, app bindings, sibling protections,
and inherited rules. Never accesses the network, credentials, environment variables, or
GitHub write APIs, and never grants authorization (`effect_authorized: false`).
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
from types import MappingProxyType
from typing import Any, Final

REPOSITORY: Final[str] = "aiconnai/smart-ads"
BRANCH: Final[str] = "main"
GITHUB_ACTIONS_APP_ID: Final[int] = 15368
REQUIRED_JOBS: Final[tuple[str, ...]] = ("pytest", "oci-governance", "postgres-governance")
REQUIRED_WORKFLOWS: Final[Mapping[str, str]] = MappingProxyType({
    "pytest": ".github/workflows/pytest.yml",
    "oci-governance": ".github/workflows/gov1-etapa11-oci.yml",
    "postgres-governance": ".github/workflows/runtime-postgres.yml",
})
SCHEMA_VERIFY: Final[str] = "smart_ads/branch_policy_verify/v1"
SCHEMA_DIFF: Final[str] = "smart_ads/branch_policy_diff/v1"
SCHEMA_TRANSITION: Final[str] = "smart_ads/branch_policy_transition/v1"
SCHEMA_ROLLBACK: Final[str] = "smart_ads/branch_policy_rollback/v1"
SCHEMA_CHECK_RUNS: Final[str] = "smart_ads/branch_policy_check_runs/v1"
EXIT_PASS: Final[int] = 0
EXIT_BLOCKED: Final[int] = 1
EXIT_DRIFT: Final[int] = 3
MAX_JSON_BYTES: Final[int] = 2 * 1024 * 1024
_MAX_DEPTH: Final[int] = 64
_MAX_SAFE_INT: Final[int] = (1 << 53) - 1
_MIN_SAFE_INT: Final[int] = -((1 << 53) - 1)
_REPO_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_BRANCH_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z")
_SHA_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{40}\Z")
_SURROGATE_RE: Final[re.Pattern[str]] = re.compile(r"[\ud800-\udfff]")
_CONTROL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_KNOWN_RSC_KEYS: Final[frozenset[str]] = frozenset({"strict", "checks", "contexts", "url", "contexts_url"})
_KNOWN_PROTECTION_KEYS: Final[frozenset[str]] = frozenset({
    "url", "enabled", "required_status_checks", "enforce_admins", "required_pull_request_reviews",
    "restrictions", "required_linear_history", "allow_force_pushes", "allow_deletions", "block_creations",
    "required_conversation_resolution", "lock_branch", "allow_fork_syncing", "required_signatures",
})
ACTIONS: Final[Mapping[str, str]] = MappingProxyType({
    "invalid_input_file": "Fornecer arquivo JSON regular, legível e dentro do limite de tamanho",
    "invalid_snapshot": "Capturar novamente a proteção da branch em JSON estrito da API do GitHub",
    "wrong_target_url": "Conferir repositório e branch da captura antes de avaliar a política",
    "missing_app_bindings": "Capturar required_status_checks completo com checks e app_id, sem filtrar apenas contexts",
    "inconsistent_contexts_and_checks": "Reobter a proteção da branch e investigar divergência entre contexts e checks",
    "duplicate_check_context": "Eliminar duplicidade de contexto na fotografia e suspender até esclarecer a origem",
    "required_status_checks_disabled": "Solicitar aprovação específica do dono para habilitar required_status_checks com strict=true",
    "strict_disabled": "Solicitar aprovação específica do dono para exigir atualização estrita (strict=true)",
    "strict_disabled_requires_explicit_approval": "Bloquear o avanço e obter aprovação específica do dono antes de habilitar strict=true",
    "unapproved_strict_change": "Obter aprovação específica registrada para a alteração de strict=false para strict=true",
    "missing_required_jobs": "Incluir os jobs obrigatórios ausentes vinculados ao GitHub Actions preservando checks extras",
    "unbound_required_check": "Confirmar no PR a origem GitHub Actions e obter aprovação específica para vincular app_id",
    "unapproved_required_rebind": "Obter aprovação específica registrada para vincular app_id em check obrigatório antes sem vínculo",
    "wrong_required_app_binding": "Suspender e resolver com o dono o vínculo de app_id divergente em check obrigatório",
    "ambiguous_check_name": "Suspender e resolver colisão ambígua de nome com check obrigatório",
    "invalid_rules": "Capturar novamente rules/branches/main em JSON estrito da API do GitHub",
    "conflicting_ruleset_bindings": "Suspender e conciliar conflito de vínculo app_id/integration_id com ruleset herdado",
    "snapshot_shape_mismatch": "Comparar duas fotografias do mesmo tipo (proteção completa com proteção completa)",
    "missing_rules_snapshot": "Fornecer a captura de rules/branches/main tanto antes quanto depois da alteração",
    "dropped_extra_checks": "Suspender merges e restaurar os checks extras removidos preservando seus vínculos",
    "mutated_extra_app_bindings": "Suspender merges e restaurar o vínculo app_id original dos checks extras alterados",
    "unexpected_extra_checks": "Conciliar adições concorrentes de checks extras com o dono antes de aprovar a transição",
    "other_protection_changed": "Suspender merges e conciliar alterações fora de required_status_checks",
    "inherited_rules_changed": "Suspender merges e conciliar alterações nas regras herdadas da branch",
    "strict_revert_requires_separate_decision": "Reversão de strict exige decisão separada; manter strict=true ou solicitar aprovação específica",
    "concurrent_required_change": "Suspender e conciliar manualmente alteração concorrente em check obrigatório pré-existente",
    "invalid_check_runs": "Capturar novamente commits/<sha>/check-runs em JSON estrito da API do GitHub",
    "truncated_check_runs": "Repetir a captura de check-runs sem truncamento (per_page suficiente e filter=latest)",
    "head_sha_mismatch": "Confirmar que todos os check-runs pertencem exatamente ao mesmo SHA de PR",
    "ambiguous_check_runs": "Suspender e resolver duplicidade de check-runs com o mesmo nome no SHA",
    "unsuccessful_required_check_runs": "Aguardar conclusão com success dos três jobs obrigatórios no mesmo SHA de PR",
})


class PolicyError(ValueError):
    """Raised when CLI arguments, policy parameters, or JSON inputs are invalid."""


class _SnapshotBlock(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class _PolicyParams:
    repository: str
    branch: str
    required_jobs: tuple[str, ...]
    actions_app_id: int


@dataclass(frozen=True, slots=True)
class _ParsedSnapshot:
    kind: str
    rsc_enabled: bool
    strict: bool
    checks: Mapping[str, int | None]
    other_protection: Mapping[str, Any]
    digest: str


@dataclass(frozen=True, slots=True)
class _ParsedRules:
    rules: tuple[dict[str, Any], ...]
    checks_by_context: Mapping[str, int | None]
    conflicts: tuple[dict[str, Any], ...]
    ambiguous_names: tuple[str, ...]
    canonical_multiset: tuple[bytes, ...]
    digest: str


def _dump_canonical(value: Any, out: list[str], depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        raise PolicyError("maximum JSON nesting depth exceeded")
    kind = type(value)
    if value is None:
        out.append("null")
    elif kind is bool:
        out.append("true" if value else "false")
    elif kind is int:
        if not (_MIN_SAFE_INT <= value <= _MAX_SAFE_INT):
            raise PolicyError("integer outside safe JSON range")
        out.append(str(value))
    elif kind is str:
        if _SURROGATE_RE.search(value) is not None:
            raise PolicyError("lone UTF-16 surrogate is forbidden")
        out.append(json.dumps(value, ensure_ascii=False))
    elif kind is list:
        out.append("[")
        for idx, item in enumerate(value):
            if idx:
                out.append(",")
            _dump_canonical(item, out, depth + 1)
        out.append("]")
    elif kind is dict:
        for key in value:
            if type(key) is not str or _SURROGATE_RE.search(key) is not None:
                raise PolicyError("object keys must be valid strings")
        out.append("{")
        for idx, key in enumerate(sorted(value, key=lambda item: item.encode("utf-16-be"))):
            if idx:
                out.append(",")
            out.extend((json.dumps(key, ensure_ascii=False), ":"))
            _dump_canonical(value[key], out, depth + 1)
        out.append("}")
    else:
        raise PolicyError(f"unsupported JSON value type: {kind.__name__}")


def _canonical_json(value: Any) -> bytes:
    out: list[str] = []
    try:
        _dump_canonical(value, out)
    except RecursionError as exc:
        raise PolicyError("maximum JSON nesting depth exceeded") from exc
    return "".join(out).encode("utf-8")


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if _SURROGATE_RE.search(key) is not None or key in out:
            raise PolicyError("duplicate or invalid JSON object key")
        out[key] = value
    return out


def _parse_strict_int(token: str) -> int:
    if len(token) > 20 or not (_MIN_SAFE_INT <= (parsed := int(token, 10)) <= _MAX_SAFE_INT):
        raise PolicyError("integer outside safe JSON range")
    return parsed


def _reject_json_token(_token: str) -> Any:
    raise PolicyError("floating-point literals and non-JSON constants are forbidden")


def loads_strict_json(raw: str | bytes) -> Any:
    """Parse strict JSON without floats, duplicates, non-JSON constants, or surrogates."""
    if type(raw) is bytes:
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PolicyError("invalid UTF-8 JSON input") from exc
    elif type(raw) is str and _SURROGATE_RE.search(raw) is None:
        text = raw
    else:
        raise PolicyError("expected valid UTF-8 str or bytes JSON input")
    try:
        parsed = json.loads(
            text, object_pairs_hook=_reject_duplicate_keys, parse_float=_reject_json_token,
            parse_int=_parse_strict_int, parse_constant=_reject_json_token,
        )
        _canonical_json(parsed)
    except PolicyError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PolicyError(f"invalid JSON: {type(exc).__name__}") from exc
    return parsed


def load_json_file(path: Path) -> Any:
    """Read a regular local JSON file fail-closed, rejecting symlinks and oversized inputs."""
    if not isinstance(path, Path):
        raise PolicyError("path must be a Path")
    try:
        info = path.lstat()
    except OSError as exc:
        raise PolicyError(f"cannot stat input file: {type(exc).__name__}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_JSON_BYTES:
        raise PolicyError("input path must be a regular non-symlink file within size limit")
    try:
        return loads_strict_json(path.read_bytes())
    except OSError as exc:
        raise PolicyError(f"cannot read input file: {type(exc).__name__}") from exc


def _capture(value: Any) -> Any:
    return loads_strict_json(_canonical_json(value))


def _validate_context_name(name: Any) -> str:
    if type(name) is not str or not name or name != name.strip() or _CONTROL_RE.search(name) is not None:
        raise PolicyError("invalid status check context name")
    return name


def _validate_app_id(value: Any, *, allow_none: bool) -> int | None:
    if value is None and allow_none:
        return None
    if type(value) is int and 1 <= value <= _MAX_SAFE_INT:
        return value
    raise PolicyError("invalid app_id")


def _validate_flag(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise PolicyError(f"{name} must be a bool")
    return value


def _validate_params(repository: str, branch: str, required_jobs: Sequence[str], actions_app_id: int) -> _PolicyParams:
    if type(repository) is not str or _REPO_RE.fullmatch(repository) is None:
        raise PolicyError("invalid repository name")
    if type(branch) is not str or _BRANCH_RE.fullmatch(branch) is None or ".." in branch.split("/"):
        raise PolicyError("invalid branch name")
    if isinstance(required_jobs, (str, bytes)) or not isinstance(required_jobs, Sequence):
        raise PolicyError("required_jobs must be a non-empty sequence of context names")
    jobs = tuple(_validate_context_name(job) for job in required_jobs)
    if not jobs or len(set(jobs)) != len(jobs) or len({job.casefold() for job in jobs}) != len(jobs):
        raise PolicyError("required_jobs must be non-empty and unique without case collisions")
    if type(actions_app_id) is not int or not (1 <= actions_app_id <= _MAX_SAFE_INT):
        raise PolicyError("invalid actions_app_id")
    return _PolicyParams(repository, branch, jobs, actions_app_id)


def _check_url(value: Any, expected: str) -> None:
    if type(value) is not str:
        raise _SnapshotBlock("invalid_snapshot")
    if value != expected:
        raise _SnapshotBlock("wrong_target_url")


def _parse_contexts_list(raw_contexts: Any) -> set[str]:
    if type(raw_contexts) is not list:
        raise _SnapshotBlock("invalid_snapshot")
    seen: set[str] = set()
    for item in raw_contexts:
        try:
            ctx = _validate_context_name(item)
        except PolicyError as exc:
            raise _SnapshotBlock("invalid_snapshot") from exc
        if ctx in seen:
            raise _SnapshotBlock("duplicate_check_context")
        seen.add(ctx)
    return seen


def _parse_checks_list(raw_checks: Any) -> dict[str, int | None]:
    if type(raw_checks) is not list:
        raise _SnapshotBlock("invalid_snapshot")
    checks: dict[str, int | None] = {}
    for entry in raw_checks:
        if type(entry) is not dict or set(entry) != {"context", "app_id"}:
            raise _SnapshotBlock("invalid_snapshot")
        try:
            ctx, app_id = _validate_context_name(entry["context"]), _validate_app_id(entry["app_id"], allow_none=True)
        except PolicyError as exc:
            raise _SnapshotBlock("invalid_snapshot") from exc
        if ctx in checks:
            raise _SnapshotBlock("duplicate_check_context")
        checks[ctx] = app_id
    return dict(sorted(checks.items()))


def _parse_rsc(rsc: Any, params: _PolicyParams) -> tuple[bool, dict[str, int | None]]:
    if type(rsc) is not dict or not (set(rsc) <= _KNOWN_RSC_KEYS) or type(rsc.get("strict")) is not bool:
        raise _SnapshotBlock("invalid_snapshot")
    base = f"https://api.github.com/repos/{params.repository}/branches/{params.branch}/protection/required_status_checks"
    if "url" in rsc:
        _check_url(rsc["url"], base)
    if "contexts_url" in rsc:
        _check_url(rsc["contexts_url"], f"{base}/contexts")
    if "checks" not in rsc:
        if "contexts" in rsc:
            _parse_contexts_list(rsc["contexts"])
            raise _SnapshotBlock("missing_app_bindings")
        raise _SnapshotBlock("invalid_snapshot")
    checks = _parse_checks_list(rsc["checks"])
    if "contexts" in rsc and _parse_contexts_list(rsc["contexts"]) != set(checks):
        raise _SnapshotBlock("inconsistent_contexts_and_checks")
    return rsc["strict"], checks


def _parse_snapshot(raw: Any, params: _PolicyParams) -> _ParsedSnapshot:
    try:
        doc = _capture(raw)
    except PolicyError as exc:
        raise _SnapshotBlock("invalid_snapshot") from exc
    if type(doc) is not dict or not doc or doc.get("enabled", True) is not True:
        raise _SnapshotBlock("invalid_snapshot")
    prot_url = f"https://api.github.com/repos/{params.repository}/branches/{params.branch}/protection"
    if "required_status_checks" in doc:
        if {"strict", "checks", "contexts"} & set(doc):
            raise _SnapshotBlock("invalid_snapshot")
        _check_url(doc.get("url"), prot_url)
        other = MappingProxyType({k: v for k, v in doc.items() if k != "required_status_checks"})
        if doc["required_status_checks"] is None:
            return _ParsedSnapshot("branch_protection", False, False, MappingProxyType({}), other, _digest(doc))
        strict, checks = _parse_rsc(doc["required_status_checks"], params)
        return _ParsedSnapshot("branch_protection", True, strict, MappingProxyType(checks), other, _digest(doc))
    if set(doc) <= _KNOWN_RSC_KEYS and "strict" in doc:
        strict, checks = _parse_rsc(doc, params)
        _check_url(doc.get("url"), prot_url + "/required_status_checks")
        return _ParsedSnapshot("required_status_checks", True, strict, MappingProxyType(checks), MappingProxyType({}), _digest(doc))
    if set(doc) <= _KNOWN_PROTECTION_KEYS and bool(set(doc) - {"url"}):
        _check_url(doc.get("url"), prot_url)
        return _ParsedSnapshot("branch_protection", False, False, MappingProxyType({}), MappingProxyType(doc), _digest(doc))
    raise _SnapshotBlock("invalid_snapshot")


def _parse_rsc_rule(
    rule: dict[str, Any], params: _PolicyParams, checks_by_context: dict[str, int | None],
    conflicts: list[dict[str, Any]], ambiguous_names: set[str],
) -> None:
    parameters = rule.get("parameters")
    if (type(parameters) is not dict or type(parameters.get("strict_required_status_checks_policy")) is not bool
            or ("do_not_enforce_on_create" in parameters and type(parameters["do_not_enforce_on_create"]) is not bool)
            or type(parameters.get("required_status_checks")) is not list):
        raise _SnapshotBlock("invalid_rules")
    req_set, req_folded, seen = set(params.required_jobs), {j.casefold() for j in params.required_jobs}, set()
    for item in parameters["required_status_checks"]:
        if type(item) is not dict or not (set(item) <= {"context", "integration_id"}) or "context" not in item:
            raise _SnapshotBlock("invalid_rules")
        try:
            ctx, integ = _validate_context_name(item["context"]), _validate_app_id(item.get("integration_id"), allow_none=True)
        except PolicyError as exc:
            raise _SnapshotBlock("invalid_rules") from exc
        if ctx in seen:
            raise _SnapshotBlock("invalid_rules")
        seen.add(ctx)
        if ctx.casefold() in req_folded and ctx not in req_set:
            ambiguous_names.add(ctx)
        expected = params.actions_app_id if ctx in req_set else checks_by_context.get(ctx, integ)
        if integ != expected:
            conflicts.append({"context": ctx, "ruleset_id": rule.get("ruleset_id"), "observed_app_id": integ, "expected_app_id": expected})
        else:
            checks_by_context[ctx] = integ


def _parse_rules(raw_rules: Any, params: _PolicyParams) -> _ParsedRules:
    try:
        doc = _capture(raw_rules)
    except PolicyError as exc:
        raise _SnapshotBlock("invalid_rules") from exc
    if type(doc) is not list:
        raise _SnapshotBlock("invalid_rules")
    checks_by_context, conflicts, ambiguous_names = {}, [], set()
    for rule in doc:
        if (type(rule) is not dict or type(rule.get("type")) is not str or not rule["type"].strip()
                or ("ruleset_id" in rule and (type(rule["ruleset_id"]) is not int or rule["ruleset_id"] <= 0))
                or any(k in rule and (type(rule[k]) is not str or not rule[k].strip()) for k in ("ruleset_source_type", "ruleset_source"))):
            raise _SnapshotBlock("invalid_rules")
        if rule.get("ruleset_source_type") == "Repository" and "ruleset_source" in rule and rule["ruleset_source"] != params.repository:
            raise _SnapshotBlock("wrong_target_url")
        if rule["type"] == "required_status_checks":
            _parse_rsc_rule(rule, params, checks_by_context, conflicts, ambiguous_names)
    canonical = tuple(sorted(_canonical_json(rule) for rule in doc))
    digest = "sha256:" + hashlib.sha256(b"[" + b",".join(canonical) + b"]").hexdigest()
    return _ParsedRules(tuple(doc), MappingProxyType(dict(sorted(checks_by_context.items()))),
                        tuple(conflicts), tuple(sorted(ambiguous_names)), canonical, digest)


def _ruleset_conflicts(snapshot: _ParsedSnapshot, parsed_rules: _ParsedRules | None, params: _PolicyParams) -> list[dict[str, Any]]:
    if parsed_rules is None:
        return []
    req_set = set(params.required_jobs)
    return list(parsed_rules.conflicts) + [
        {"context": ctx, "classic_app_id": snapshot.checks[ctx], "ruleset_app_id": r_id}
        for ctx, r_id in sorted(parsed_rules.checks_by_context.items())
        if ctx not in req_set and ctx in snapshot.checks and snapshot.checks[ctx] != r_id
    ]


def _ambiguous_names(checks: Mapping[str, int | None], parsed_rules: _ParsedRules | None, params: _PolicyParams) -> list[str]:
    req_set, req_folded = set(params.required_jobs), {j.casefold() for j in params.required_jobs}
    found = {ctx for ctx in checks if ctx.casefold() in req_folded and ctx not in req_set}
    if parsed_rules is not None:
        found.update(parsed_rules.ambiguous_names)
    return sorted(found)


def _format_checks(checks: Mapping[str, int | None]) -> list[dict[str, Any]]:
    return [{"context": ctx, "app_id": app_id} for ctx, app_id in sorted(checks.items())]


def _build_patch_payload(strict: bool, checks: Mapping[str, int | None]) -> dict[str, Any]:
    return {"strict": strict, "checks": [{"context": c, "app_id": a if a is not None else -1} for c, a in sorted(checks.items())]}


def _add_if(blockers: list[str], pairs: Sequence[tuple[Any, str]]) -> None:
    for condition, code in pairs:
        if condition and code not in blockers:
            blockers.append(code)


def _base_report(schema: str, mode: str, params: _PolicyParams) -> dict[str, Any]:
    return dict(
        schema=schema, mode=mode, repository=params.repository, branch=params.branch,
        actions_app_id=params.actions_app_id, required_jobs=list(params.required_jobs),
        read_only=True, effect_authorized=False, policy_change_authorized=False, authorization="NOT_GRANTED",
    )


def _finalize(report: dict[str, Any], blockers: list[str], **extra: Any) -> dict[str, Any]:
    report.update(extra, blockers=blockers, next_actions={code: ACTIONS[code] for code in blockers})
    return report


def _classify_checks(checks: Mapping[str, int | None], params: _PolicyParams) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], list[str], list[dict[str, Any]]]:
    req_set = set(params.required_jobs)
    req_checks, missing, unbound, wrong_app = [], [], [], []
    for job in params.required_jobs:
        if job not in checks:
            missing.append(job)
            continue
        app_id = checks[job]
        req_checks.append({"context": job, "app_id": app_id})
        if app_id is None:
            unbound.append(job)
        elif app_id != params.actions_app_id:
            wrong_app.append({"context": job, "observed_app_id": app_id, "expected_app_id": params.actions_app_id})
    return req_checks, _format_checks({k: v for k, v in checks.items() if k not in req_set}), missing, unbound, wrong_app


def _load_optional_rules(rules: Any, params: _PolicyParams, blockers: list[str]) -> _ParsedRules | None:
    if rules is None:
        return None
    try:
        return _parse_rules(rules, params)
    except _SnapshotBlock as exc:
        _add_if(blockers, ((True, exc.code),))
        return None


def _inspect_single(raw: Any, rules: Any, params: _PolicyParams, blockers: list[str]) -> tuple[_ParsedSnapshot | None, _ParsedRules | None]:
    try:
        snapshot = _parse_snapshot(raw, params)
    except _SnapshotBlock as exc:
        _add_if(blockers, ((True, exc.code),))
        return None, None
    return snapshot, _load_optional_rules(rules, params, blockers)


def _rules_meta(parsed_rules: _ParsedRules | None) -> dict[str, Any]:
    meta: dict[str, Any] = {"rules_observed": parsed_rules is not None, "inherited_rules_count": len(parsed_rules.rules) if parsed_rules else 0}
    if parsed_rules is not None:
        meta["rules_digest"] = parsed_rules.digest
    return meta


def verify_policy(
    observed: Any, *, rules: Any = None, repository: str = REPOSITORY, branch: str = BRANCH,
    required_jobs: Sequence[str] = REQUIRED_JOBS, actions_app_id: int = GITHUB_ACTIONS_APP_ID,
) -> dict[str, Any]:
    """Read-only verification of one branch protection snapshot and optional inherited rulesets."""
    params = _validate_params(repository, branch, required_jobs, actions_app_id)
    report, blockers = _base_report(SCHEMA_VERIFY, "verify", params), []
    snapshot, parsed_rules = _inspect_single(observed, rules, params, blockers)
    if snapshot is None:
        return _finalize(report, blockers, status="BLOCKED", compliant=False, snapshot_kind=None, strict=None, rules_observed=False)
    req_checks, extra_checks, missing, unbound, wrong_app = _classify_checks(snapshot.checks, params)
    ambiguous, conflicts = _ambiguous_names(snapshot.checks, parsed_rules, params), _ruleset_conflicts(snapshot, parsed_rules, params)
    _add_if(blockers, (
        (not snapshot.rsc_enabled, "required_status_checks_disabled"), (not snapshot.strict, "strict_disabled"),
        (missing, "missing_required_jobs"), (unbound, "unbound_required_check"),
        (wrong_app, "wrong_required_app_binding"), (ambiguous, "ambiguous_check_name"),
        (conflicts, "conflicting_ruleset_bindings"),
    ))
    return _finalize(
        report, blockers, status="BLOCKED" if blockers else "PASS", compliant=not blockers, snapshot_kind=snapshot.kind,
        strict=snapshot.strict, required_checks=req_checks, extra_checks=extra_checks, missing_required_jobs=missing,
        unbound_required_jobs=unbound, wrong_app_required_jobs=wrong_app, ambiguous_check_names=ambiguous,
        conflicting_ruleset_bindings=conflicts, snapshot_digest=snapshot.digest, **_rules_meta(parsed_rules),
    )


def diff_policy(
    current: Any, *, rules: Any = None, repository: str = REPOSITORY, branch: str = BRANCH,
    required_jobs: Sequence[str] = REQUIRED_JOBS, actions_app_id: int = GITHUB_ACTIONS_APP_ID,
    allow_strict_enable: bool = False, allow_rebind_unbound: bool = False,
) -> dict[str, Any]:
    """Read-only diff from current protection to strict 3-job policy preserving extras and app bindings."""
    params = _validate_params(repository, branch, required_jobs, actions_app_id)
    strict_ok, rebind_ok = _validate_flag(allow_strict_enable, "allow_strict_enable"), _validate_flag(allow_rebind_unbound, "allow_rebind_unbound")
    report, blockers = _base_report(SCHEMA_DIFF, "diff", params), []
    snapshot, parsed_rules = _inspect_single(current, rules, params, blockers)
    if snapshot is None:
        return _finalize(report, blockers, status="BLOCKED", compliant=False, change_required=False, patch_payload=None, rules_observed=False)
    req_checks, extra_checks, missing, unbound, wrong_app = _classify_checks(snapshot.checks, params)
    ambiguous, conflicts = _ambiguous_names(snapshot.checks, parsed_rules, params), _ruleset_conflicts(snapshot, parsed_rules, params)
    strict_changed = not snapshot.strict
    _add_if(blockers, (
        (not snapshot.rsc_enabled and not strict_ok, "required_status_checks_disabled"),
        (strict_changed and not strict_ok, "strict_disabled_requires_explicit_approval"),
        (unbound and not rebind_ok, "unbound_required_check"), (wrong_app, "wrong_required_app_binding"),
        (ambiguous, "ambiguous_check_name"), (conflicts, "conflicting_ruleset_bindings"),
    ))
    added = [{"context": job, "app_id": params.actions_app_id} for job in missing]
    rebound = [{"context": job, "before_app_id": None, "after_app_id": params.actions_app_id} for job in unbound]
    desired_checks = {**snapshot.checks, **{job: params.actions_app_id for job in missing + unbound}}
    desired_obj = {"strict": True, "checks": _format_checks(desired_checks)}
    changed = strict_changed or bool(added) or bool(rebound)
    status = "BLOCKED" if blockers else ("DRIFT" if changed else "PASS")
    patch = _build_patch_payload(True, desired_checks) if status == "DRIFT" else None
    gates = [g for cond, g in (
        (not snapshot.rsc_enabled, "enable_required_status_checks"), (strict_changed, "enable_strict_status_checks"),
        (bool(rebound), "bind_required_checks_to_actions"), (True, "branch_policy_update"),
    ) if changed and cond]
    return _finalize(
        report, blockers, status=status, compliant=status == "PASS", change_required=changed, snapshot_kind=snapshot.kind,
        strict_before=snapshot.strict, strict_after=True, strict_changed=strict_changed, added_checks=added,
        rebound_checks=rebound, removed_checks=[], mutated_extra_checks=[],
        preserved_required_checks=[c for c in req_checks if c["app_id"] == params.actions_app_id],
        preserved_extra_checks=extra_checks, preserved_other_protection_keys=sorted(snapshot.other_protection),
        wrong_app_required_jobs=wrong_app, ambiguous_check_names=ambiguous, conflicting_ruleset_bindings=conflicts,
        approval_gates=gates, before_digest=snapshot.digest,
        desired_required_status_checks=None if blockers else desired_obj,
        desired_digest=None if blockers else _digest(desired_obj), patch_payload=patch,
        patch_payload_digest=None if patch is None else _digest(patch), **_rules_meta(parsed_rules),
    )


def _compare_extra_checks(
    before_checks: Mapping[str, int | None], after_checks: Mapping[str, int | None], required_jobs: Sequence[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    req = set(required_jobs)
    b_extra, a_extra = {k: v for k, v in before_checks.items() if k not in req}, {k: v for k, v in after_checks.items() if k not in req}
    preserved, dropped, mutated = [], [], []
    for ctx, b_app in sorted(b_extra.items()):
        if ctx not in a_extra:
            dropped.append({"context": ctx, "app_id": b_app})
        elif a_extra[ctx] != b_app:
            mutated.append({"context": ctx, "before_app_id": b_app, "after_app_id": a_extra[ctx]})
        else:
            preserved.append({"context": ctx, "app_id": b_app})
    added = [{"context": ctx, "app_id": a_app} for ctx, a_app in sorted(a_extra.items()) if ctx not in b_extra]
    return preserved, dropped, mutated, added


def _changed_other_protection_keys(before: _ParsedSnapshot, after: _ParsedSnapshot) -> list[str]:
    if before.kind != after.kind:
        return []
    return [
        k for k in sorted(set(before.other_protection) | set(after.other_protection))
        if k not in before.other_protection or k not in after.other_protection
        or _canonical_json(before.other_protection[k]) != _canonical_json(after.other_protection[k])
    ]


def _parse_transition_inputs(
    before: Any, after: Any, before_rules: Any, after_rules: Any, params: _PolicyParams, blockers: list[str],
) -> tuple[_ParsedSnapshot | None, _ParsedSnapshot | None, _ParsedRules | None, _ParsedRules | None]:
    snaps: list[_ParsedSnapshot | None] = [None, None]
    for idx, raw in enumerate((before, after)):
        try:
            snaps[idx] = _parse_snapshot(raw, params)
        except _SnapshotBlock as exc:
            _add_if(blockers, ((True, exc.code),))
    rules_before = rules_after = None
    if (before_rules is None) != (after_rules is None):
        _add_if(blockers, ((True, "missing_rules_snapshot"),))
    elif before_rules is not None:
        rules_before = _load_optional_rules(before_rules, params, blockers)
        rules_after = _load_optional_rules(after_rules, params, blockers)
    return snaps[0], snaps[1], rules_before, rules_after


def _pair_rules_meta(rules_b: _ParsedRules | None, rules_a: _ParsedRules | None, second_key: str) -> tuple[bool, dict[str, Any]]:
    if rules_b is None or rules_a is None:
        return False, {"rules_observed": False, "inherited_rules_changed": False}
    changed = rules_b.canonical_multiset != rules_a.canonical_multiset
    return changed, {
        "rules_observed": True, "inherited_rules_changed": changed,
        "before_rules_digest": rules_b.digest, second_key: rules_a.digest,
    }


def _required_transition_changes(
    snap_before: _ParsedSnapshot, snap_after: _ParsedSnapshot, params: _PolicyParams, blockers: list[str], rebind_ok: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    added_req, rebound_req = [], []
    for job in params.required_jobs:
        if job not in snap_before.checks and job in snap_after.checks:
            added_req.append({"context": job, "app_id": snap_after.checks[job]})
        elif job in snap_before.checks:
            prev_app = snap_before.checks[job]
            if prev_app is None and snap_after.checks.get(job) == params.actions_app_id:
                rebound_req.append({"context": job, "before_app_id": None, "after_app_id": params.actions_app_id})
                _add_if(blockers, ((not rebind_ok, "unapproved_required_rebind"),))
            elif prev_app is not None and prev_app != params.actions_app_id:
                _add_if(blockers, ((True, "wrong_required_app_binding"),))
    return added_req, rebound_req


def verify_transition(
    before: Any, after: Any, *, before_rules: Any = None, after_rules: Any = None,
    repository: str = REPOSITORY, branch: str = BRANCH, required_jobs: Sequence[str] = REQUIRED_JOBS,
    actions_app_id: int = GITHUB_ACTIONS_APP_ID, allow_strict_enable: bool = False,
    allow_rebind_unbound: bool = False, allow_extra_additions: bool = False,
) -> dict[str, Any]:
    """Read-only verification of post-change readback against the pre-change photograph."""
    params = _validate_params(repository, branch, required_jobs, actions_app_id)
    strict_ok = _validate_flag(allow_strict_enable, "allow_strict_enable")
    rebind_ok = _validate_flag(allow_rebind_unbound, "allow_rebind_unbound")
    extra_add_ok = _validate_flag(allow_extra_additions, "allow_extra_additions")
    report, blockers = _base_report(SCHEMA_TRANSITION, "verify_transition", params), []
    snap_b, snap_a, rules_b, rules_a = _parse_transition_inputs(before, after, before_rules, after_rules, params, blockers)
    if snap_b is None or snap_a is None:
        return _finalize(report, blockers, status="BLOCKED", verified=False)
    after_blockers = verify_policy(after, rules=after_rules, repository=repository, branch=branch,
                                   required_jobs=required_jobs, actions_app_id=actions_app_id)["blockers"]
    _add_if(blockers, [(True, code) for code in after_blockers])
    added_req, rebound_req = _required_transition_changes(snap_b, snap_a, params, blockers, rebind_ok)
    preserved, dropped, mutated, added_extra = _compare_extra_checks(snap_b.checks, snap_a.checks, params.required_jobs)
    changed_other = _changed_other_protection_keys(snap_b, snap_a)
    rules_changed, rules_meta = _pair_rules_meta(rules_b, rules_a, "after_rules_digest")
    _add_if(blockers, (
        (snap_b.kind != snap_a.kind, "snapshot_shape_mismatch"),
        (not snap_b.strict and snap_a.strict and not strict_ok, "unapproved_strict_change"),
        (dropped, "dropped_extra_checks"), (mutated, "mutated_extra_app_bindings"),
        (added_extra and not extra_add_ok, "unexpected_extra_checks"),
        (changed_other, "other_protection_changed"), (rules_changed, "inherited_rules_changed"),
    ))
    return _finalize(
        report, blockers, status="BLOCKED" if blockers else "PASS", verified=not blockers, snapshot_kind=snap_a.kind,
        strict_before=snap_b.strict, strict_after=snap_a.strict, added_required_checks=added_req,
        rebound_required_checks=rebound_req, preserved_extra_checks=preserved, dropped_extra_checks=dropped,
        mutated_extra_app_bindings=mutated, added_extra_checks=added_extra,
        changed_other_protection_keys=changed_other, before_digest=snap_b.digest, after_digest=snap_a.digest,
        **rules_meta,
    )


def _rollback_required_checks(snap_b: _ParsedSnapshot, snap_c: _ParsedSnapshot, params: _PolicyParams, blockers: list[str]) -> list[dict[str, Any]]:
    reverted = []
    for job in params.required_jobs:
        if job not in snap_b.checks and job in snap_c.checks:
            if snap_c.checks[job] == params.actions_app_id:
                reverted.append({"context": job, "app_id": params.actions_app_id})
            else:
                _add_if(blockers, ((True, "wrong_required_app_binding"),))
        elif job in snap_b.checks and snap_c.checks.get(job) != snap_b.checks[job]:
            _add_if(blockers, ((True, "concurrent_required_change"),))
    return reverted


def diff_rollback(
    before: Any, current: Any, *, before_rules: Any = None, current_rules: Any = None,
    repository: str = REPOSITORY, branch: str = BRANCH, required_jobs: Sequence[str] = REQUIRED_JOBS,
    actions_app_id: int = GITHUB_ACTIONS_APP_ID,
) -> dict[str, Any]:
    """Read-only selective rollback of only the required jobs added since `before`."""
    params = _validate_params(repository, branch, required_jobs, actions_app_id)
    report, blockers = _base_report(SCHEMA_ROLLBACK, "rollback", params), []
    snap_b, snap_c, rules_b, rules_c = _parse_transition_inputs(before, current, before_rules, current_rules, params, blockers)
    if snap_b is None or snap_c is None:
        return _finalize(report, blockers, status="BLOCKED", change_required=False, patch_payload=None, homologation_status="BLOCKED")
    reverted = _rollback_required_checks(snap_b, snap_c, params, blockers)
    _, dropped, mutated, concurrent_extra = _compare_extra_checks(snap_b.checks, snap_c.checks, params.required_jobs)
    changed_other = _changed_other_protection_keys(snap_b, snap_c)
    rules_changed, rules_meta = _pair_rules_meta(rules_b, rules_c, "current_rules_digest")
    _add_if(blockers, (
        (snap_b.kind != snap_c.kind, "snapshot_shape_mismatch"),
        (snap_b.strict != snap_c.strict, "strict_revert_requires_separate_decision"),
        (dropped, "dropped_extra_checks"), (mutated, "mutated_extra_app_bindings"),
        (changed_other, "other_protection_changed"), (rules_changed, "inherited_rules_changed"),
        (_ambiguous_names(snap_c.checks, rules_c, params), "ambiguous_check_name"),
        (_ruleset_conflicts(snap_c, rules_c, params), "conflicting_ruleset_bindings"),
    ))
    desired_checks = {k: v for k, v in snap_c.checks.items() if k not in {item["context"] for item in reverted}}
    desired_obj = {"strict": snap_c.strict, "checks": _format_checks(desired_checks)}
    changed = bool(reverted)
    status = "BLOCKED" if blockers else ("DRIFT" if changed else "PASS")
    patch = _build_patch_payload(snap_c.strict, desired_checks) if status == "DRIFT" else None
    return _finalize(
        report, blockers, status=status, change_required=changed, homologation_status="BLOCKED", strict=snap_c.strict,
        reverted_required_checks=reverted,
        missing_required_jobs_after_rollback=[j for j in params.required_jobs if j not in desired_checks],
        preserved_extra_checks=_format_checks({k: v for k, v in desired_checks.items() if k not in set(params.required_jobs)}),
        concurrent_extra_checks=concurrent_extra, dropped_extra_checks=dropped, mutated_extra_app_bindings=mutated,
        changed_other_protection_keys=changed_other, approval_gates=["branch_policy_rollback"] if changed else [],
        before_digest=snap_b.digest, current_digest=snap_c.digest,
        desired_required_status_checks=None if blockers else desired_obj,
        desired_digest=None if blockers else _digest(desired_obj), patch_payload=patch,
        patch_payload_digest=None if patch is None else _digest(patch), **rules_meta,
    )


def _parse_check_run(entry: Any) -> tuple[str, str, str, str | None, int]:
    if type(entry) is not dict:
        raise _SnapshotBlock("invalid_check_runs")
    sha, status, conclusion, app = entry.get("head_sha"), entry.get("status"), entry.get("conclusion"), entry.get("app")
    if (type(sha) is not str or _SHA_RE.fullmatch(sha) is None or type(status) is not str or not status.strip()
            or (conclusion is not None and (type(conclusion) is not str or not conclusion.strip())) or type(app) is not dict):
        raise _SnapshotBlock("invalid_check_runs")
    try:
        name, app_id = _validate_context_name(entry.get("name")), _validate_app_id(app.get("id"), allow_none=False)
    except PolicyError as exc:
        raise _SnapshotBlock("invalid_check_runs") from exc
    if app_id is None:
        raise _SnapshotBlock("invalid_check_runs")
    return name, sha, status, conclusion, app_id


def _classify_check_runs(
    parsed: list[tuple[str, str, str, str | None, int]], params: _PolicyParams,
) -> tuple[list[dict[str, Any]], list[str], list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    by_name: dict[str, list[tuple[str, str, str, str | None, int]]] = {job: [] for job in params.required_jobs}
    for item in parsed:
        if item[0] in by_name:
            by_name[item[0]].append(item)
    verified, missing, ambiguous_runs, wrong_app, unsuccessful = [], [], [], [], []
    for job in params.required_jobs:
        matches = by_name[job]
        if not matches:
            missing.append(job)
        elif len(matches) > 1:
            ambiguous_runs.append(job)
        else:
            name, sha, status, conclusion, app_id = matches[0]
            if app_id != params.actions_app_id:
                wrong_app.append({"context": name, "observed_app_id": app_id, "expected_app_id": params.actions_app_id})
            if status != "completed" or conclusion != "success":
                unsuccessful.append({"context": name, "status": status, "conclusion": conclusion})
            verified.append({"context": name, "head_sha": sha, "status": status, "conclusion": conclusion, "app_id": app_id})
    return verified, missing, ambiguous_runs, wrong_app, unsuccessful


def verify_check_runs(
    payload: Any, *, head_sha: str | None = None, repository: str = REPOSITORY, branch: str = BRANCH,
    required_jobs: Sequence[str] = REQUIRED_JOBS, actions_app_id: int = GITHUB_ACTIONS_APP_ID,
) -> dict[str, Any]:
    """Read-only verification that all required jobs passed on one PR SHA from GitHub Actions."""
    params = _validate_params(repository, branch, required_jobs, actions_app_id)
    if head_sha is not None and (type(head_sha) is not str or _SHA_RE.fullmatch(head_sha) is None):
        raise PolicyError("invalid head_sha")
    report, blockers = _base_report(SCHEMA_CHECK_RUNS, "check_runs", params), []
    try:
        doc = _capture(payload)
    except PolicyError:
        return _finalize(report, ["invalid_check_runs"], status="BLOCKED", verified=False)
    if type(doc) is not dict or type(doc.get("check_runs")) is not list or "total_count" not in doc:
        return _finalize(report, ["invalid_check_runs"], status="BLOCKED", verified=False)
    runs_raw = doc["check_runs"]
    if "total_count" in doc:
        total = doc["total_count"]
        if type(total) is not int or total < len(runs_raw):
            return _finalize(report, ["invalid_check_runs"], status="BLOCKED", verified=False)
        _add_if(blockers, ((total > len(runs_raw), "truncated_check_runs"),))
    try:
        parsed = [_parse_check_run(entry) for entry in runs_raw]
        prefix = f"https://api.github.com/repos/{repository}/check-runs/"
        for entry in runs_raw:
            if entry["name"] in required_jobs:
                url = entry.get("url")
                if type(url) is not str or not url.startswith(prefix) or not url[len(prefix):].isdigit():
                    raise _SnapshotBlock("invalid_check_runs")
    except _SnapshotBlock as exc:
        _add_if(blockers, ((True, exc.code),))
        return _finalize(report, blockers, status="BLOCKED", verified=False)
    shas = {item[1] for item in parsed}
    observed_sha = head_sha if head_sha is not None else (next(iter(shas)) if len(shas) == 1 else None)
    req_set, req_folded = set(params.required_jobs), {j.casefold() for j in params.required_jobs}
    ambiguous_names = sorted({n for n, *_ in parsed if n.casefold() in req_folded and n not in req_set})
    verified, missing, ambiguous_runs, wrong_app, unsuccessful = _classify_check_runs(parsed, params)
    _add_if(blockers, (
        ((head_sha is not None and any(s != head_sha for s in shas)) or (head_sha is None and len(shas) > 1), "head_sha_mismatch"),
        (missing, "missing_required_jobs"), (ambiguous_runs, "ambiguous_check_runs"),
        (ambiguous_names, "ambiguous_check_name"), (wrong_app, "wrong_required_app_binding"),
        (unsuccessful, "unsuccessful_required_check_runs"),
    ))
    return _finalize(
        report, blockers, status="BLOCKED" if blockers else "PASS", verified=not blockers, head_sha=observed_sha,
        verified_runs=verified, missing_required_jobs=missing, ambiguous_required_jobs=ambiguous_runs,
        ambiguous_check_names=ambiguous_names, wrong_app_required_jobs=wrong_app,
        unsuccessful_required_jobs=unsuccessful, payload_digest=_digest(doc),
    )


def render_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise PT-BR Markdown summary without leaking local paths."""
    fields = ("compliant", "change_required", "verified", "homologation_status", "strict", "strict_before", "strict_after", "head_sha")
    digests = ("snapshot_digest", "before_digest", "after_digest", "current_digest", "desired_digest", "patch_payload_digest", "payload_digest")
    lines = [
        "# H2.E · Diagnóstico somente leitura da política da branch", "",
        "Sem autorização de alteração ou efeito (`read_only=true`, `effect_authorized=false`, `authorization=NOT_GRANTED`).",
        "", "| Campo | Valor |", "| --- | --- |",
        *(f"| {k} | `{report.get(k)}` |" for k in ("mode", "status", "repository", "branch")),
        *(f"| {k} | `{report[k]}` |" for k in fields if k in report),
        *(f"| {k} | `{report[k]}` |" for k in digests if report.get(k)),
    ]
    if blockers := report.get("blockers") or []:
        actions = report.get("next_actions") or {}
        lines.extend(["", "## Bloqueios", "", *(f"- `{code}`: {actions.get(code, '')}" for code in blockers)])
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read-only strict branch policy diff and verification.")
    sub = parser.add_subparsers(dest="command", required=True)
    specs: tuple[tuple[str, str, tuple[tuple[str, dict[str, Any]], ...]], ...] = (
        ("verify", "Verify one branch protection snapshot.", (("--snapshot", dict(type=Path, required=True)), ("--rules", dict(type=Path, default=None)))),
        ("diff", "Compute a read-only diff and proposed PATCH payload.", (("--current", dict(type=Path, required=True)), ("--rules", dict(type=Path, default=None)), ("--allow-strict-enable", dict(action="store_true")), ("--allow-rebind-unbound", dict(action="store_true")))),
        ("verify-transition", "Verify before/after readback preservation.", (("--before", dict(type=Path, required=True)), ("--after", dict(type=Path, required=True)), ("--before-rules", dict(type=Path, default=None)), ("--after-rules", dict(type=Path, default=None)), ("--allow-strict-enable", dict(action="store_true")), ("--allow-rebind-unbound", dict(action="store_true")), ("--allow-extra-additions", dict(action="store_true")))),
        ("rollback", "Plan a selective rollback of added required jobs.", (("--before", dict(type=Path, required=True)), ("--current", dict(type=Path, required=True)), ("--before-rules", dict(type=Path, default=None)), ("--current-rules", dict(type=Path, default=None)))),
        ("check-runs", "Verify PR check-runs for the three required jobs.", (("--input", dict(type=Path, required=True)), ("--head-sha", dict(default=None)))),
    )
    for name, help_text, opts in specs:
        child = sub.add_parser(name, help=help_text)
        for flag, kwargs in opts:
            child.add_argument(flag, **kwargs)
        child.add_argument("--repository", default=REPOSITORY)
        child.add_argument("--branch", default=BRANCH)
        child.add_argument("--actions-app-id", type=int, default=GITHUB_ACTIONS_APP_ID)
        child.add_argument("--format", choices=("json", "markdown"), default="json")
    return parser


def _opt_json(path: Path | None) -> Any:
    return None if path is None else load_json_file(path)


def _dispatch(ns: argparse.Namespace) -> dict[str, Any]:
    common = dict(repository=ns.repository, branch=ns.branch, actions_app_id=ns.actions_app_id)
    if ns.command == "verify":
        return verify_policy(load_json_file(ns.snapshot), rules=_opt_json(ns.rules), **common)
    if ns.command == "diff":
        return diff_policy(load_json_file(ns.current), rules=_opt_json(ns.rules), allow_strict_enable=ns.allow_strict_enable, allow_rebind_unbound=ns.allow_rebind_unbound, **common)
    if ns.command == "verify-transition":
        return verify_transition(
            load_json_file(ns.before), load_json_file(ns.after), before_rules=_opt_json(ns.before_rules),
            after_rules=_opt_json(ns.after_rules), allow_strict_enable=ns.allow_strict_enable,
            allow_rebind_unbound=ns.allow_rebind_unbound, allow_extra_additions=ns.allow_extra_additions, **common,
        )
    if ns.command == "rollback":
        return diff_rollback(load_json_file(ns.before), load_json_file(ns.current), before_rules=_opt_json(ns.before_rules), current_rules=_opt_json(ns.current_rules), **common)
    return verify_check_runs(load_json_file(ns.input), head_sha=ns.head_sha, **common)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint. Prints canonical JSON or Markdown; never mutates remote state."""
    parser = _build_parser()
    ns = parser.parse_args(argv)
    try:
        params = _validate_params(ns.repository, ns.branch, REQUIRED_JOBS, ns.actions_app_id)
        if ns.command == "check-runs" and ns.head_sha is not None and _SHA_RE.fullmatch(ns.head_sha) is None:
            raise PolicyError("invalid head_sha")
    except PolicyError as exc:
        parser.error(str(exc))
    try:
        result = _dispatch(ns)
    except PolicyError:
        schema = {"verify": SCHEMA_VERIFY, "diff": SCHEMA_DIFF, "verify-transition": SCHEMA_TRANSITION,
                  "rollback": SCHEMA_ROLLBACK, "check-runs": SCHEMA_CHECK_RUNS}[ns.command]
        result = _finalize(_base_report(schema, ns.command.replace("-", "_"), params), ["invalid_input_file"], status="BLOCKED")
    output = render_markdown(result) if ns.format == "markdown" else _canonical_json(result).decode("utf-8")
    print(output, flush=True)
    return EXIT_PASS if result["status"] == "PASS" else (EXIT_DRIFT if result["status"] == "DRIFT" else EXIT_BLOCKED)


if __name__ == "__main__":
    raise SystemExit(main())
