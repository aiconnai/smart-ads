"""NON-PRODUCTION. Offline contract for preparing a private homologation. It never grants or executes anything.

``assess`` compares an unsigned closed contract with an independent reference and with the last reference the
custodian retained. It reads no file, clock, credential or network. See ``PRIVATE_CONTRACT.md``.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Final

from smart_ads.contracts.gate3 import (
    MAXIMUM_AGE_SECONDS, MAXIMUM_CLOCK_UNCERTAINTY_MS, MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
)
from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from tools.readiness_ops import ceremony, homologation
from tools.readiness_ops.ceremony import _require
from tools.readiness_ops.ceremony_identity import _digest

CONTRACT: Final[str] = "smart_ads/private_preparation/v1"
REFERENCE: Final[str] = "smart_ads/private_reference/v1"
ENVIRONMENT: Final[str] = "private_homologation"
STATES: Final[tuple[str, ...]] = ("open", "stopped", "terminated")
PROVIDERS: Final[dict[str, str]] = {"candidate": "pipeboard", "reference": "meta"}
_SHA = "sha256:[0-9a-f]{64}"
_PRINCIPAL = "principal:[a-z0-9_-]{1,64}"
_SLOT = "slot:synthetic-[a-z0-9_-]{1,54}"  # Narrower than the slot grammar of operational_composition.
_SUBJECT: Final[dict[str, str]] = {
    "repository": "aiconnai/smart-ads", "branch": "main", "source_commit_sha": "[0-9a-f]{40}",
    "ceremony_digest": _SHA, "checkpoint_digest": _SHA, "scope_digest": _SHA,
    "environment": ENVIRONMENT, "environment_ref": "env:[a-z0-9_-]{1,64}",
}
# Private subset of TRANSITION_CUSTODY.md. No direct publication. "*" is the whole table, a list names the only columns.
DATABASE_GRANTS: Final[dict[str, dict[str, dict[str, Any]]]] = {
    "executor": {
        "ceremony_writer_fence": {"SELECT": "*", "UPDATE": [
            "floor_instant_us", "floor_lower_us", "floor_generation", "floor_attestation", "floor_proof"]},
        "ceremony_writer_effect": {"SELECT": "*", "INSERT": "*"},
        "live_certification_head": {"SELECT": "*"},
        "live_certification_head_history": {"SELECT": "*"},
    },
    "supervisor": {
        "ceremony_writer_fence": {"SELECT": "*", "INSERT": "*", "UPDATE": [
            "head_digest", "head_json", "head_sequence", "generation", "lease_hash", "lease_state", "authority"]},
        "ceremony_writer_effect": {"SELECT": "*"},
    },
}
PERMISSIONS: Final[dict[str, list[str]]] = {
    "release": ["attest_release"],
    "custodian": ["retain_reference", "revoke", "stop"],
    "supervisor": ["enroll", "replace_writer", "revoke_writer", "advance_head"],
    "executor": ["record_effect", "record_time_floor"],
    "reviewer": ["compare_providers"],
    "approver": ["review_evidence"],
}
POLICY: Final[dict[str, Any]] = {
    "environment": {"application_region": "gru", "database_region": "aws-sa-east-1", "postgres_major": 18,
                    "database_connection": "direct", "production": False},
    "scope": {"access": "read_only", "resource_level": "campaign", "days": 1, "pages": 1, "currency": "BRL",
              "metrics": ["clicks", "impressions", "spend"]},
    "clock": {"maximum_uncertainty_ms": MAXIMUM_CLOCK_UNCERTAINTY_MS,
              "margin_seconds": MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
              "reference_maximum_age_seconds": MAXIMUM_AGE_SECONDS},
    "permissions": PERMISSIONS,
    "database_grants": DATABASE_GRANTS,
    "stop": {"conditions": ["binding_mismatch", "clock_regression", "custody_lost", "evidence_expired",
                            "reference_rollback", "revocation", "scope_change", "uncertain_effect"],
             "termination": ["revoke_writer", "freeze_journal", "preserve_evidence", "reconcile_without_retry"]},
    "authority": {"effect_authorized": False, "dispatch_available": False, "real_credentials": False},
}
ACTIONS: Final[dict[str, str]] = {
    "contract": "Conferir esquema e política v1 sem ampliar permissões",
    "subject": "Refazer o vínculo com SHA, cerimônia, escopo e ambiente",
    "roles": "Designar um responsável distinto para cada papel",
    "transports": "Conferir descritores offline e referências sintéticas de credencial",
    "reference": "Obter do custodiante a referência vigente e a última retida",
    "revocation": "Suspender o item revogado e preparar outro contrato",
    "clock": "Conferir relógio, piso temporal e validade do contrato",
    "stop": "Manter a parada e seguir as etapas de encerramento",
}


class _Halt(ValueError):
    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


@dataclass(frozen=True, slots=True, repr=False)
class _Inputs:
    contract: Any
    reference: Any
    retained: Any
    subject: Any
    window: Any
    instant_us: Any


def bind(report: dict, evidence: dict, environment_ref: str) -> dict[str, Any]:
    """Subject of one private environment, from a v3 decision the caller has just recomputed."""
    subject = dict(homologation.subject(report, evidence), environment=ENVIRONMENT, environment_ref=environment_ref)
    _valid_subject(subject)
    return subject


def transport_entry(side: str, descriptor: dict, credential_ref: str) -> dict[str, str]:
    """Bind an offline descriptor by digest. The reference names a synthetic slot, never a secret."""
    _require(re.fullmatch(_SLOT, credential_ref) is not None and descriptor["provider"] == PROVIDERS[side])
    return dict(provider=PROVIDERS[side], descriptor_digest=_digest(descriptor), credential_ref=credential_ref)


def _valid_subject(subject: dict) -> None:
    _require(set(subject) == set(_SUBJECT))
    _require(all(re.fullmatch(pattern, subject[key]) for key, pattern in _SUBJECT.items()))


def _contract(ctx: _Inputs) -> None:
    if ctx.contract is None:
        raise _Halt("MISSING")
    _require(set(ctx.contract) == {"$schema", "subject", "policy", "principals", "transports",
                                   "issued_at_utc", "valid_until_utc"})
    # Digests keep JSON types apart, so 0 never passes for false.
    _require(ctx.contract["$schema"] == CONTRACT and _digest(ctx.contract["policy"]) == _digest(POLICY))


def _subject(ctx: _Inputs) -> None:
    _valid_subject(ctx.subject)
    _require(_digest(ctx.contract["subject"]) == _digest(ctx.subject))


def _roles(ctx: _Inputs) -> None:
    principals = ctx.contract["principals"]
    _require(set(principals) == set(PERMISSIONS) and len(set(principals.values())) == len(PERMISSIONS))
    _require(all(re.fullmatch(_PRINCIPAL, value) for value in principals.values()))


def _transports(ctx: _Inputs) -> None:
    entries = ctx.contract["transports"]
    _require(set(entries) == set(PROVIDERS))
    for side, entry in entries.items():
        _require(set(entry) == {"provider", "descriptor_digest", "credential_ref"})
        _require(entry["provider"] == PROVIDERS[side])
        _require(re.fullmatch(_SHA, entry["descriptor_digest"]) and re.fullmatch(_SLOT, entry["credential_ref"]))
    for key in ("descriptor_digest", "credential_ref"):
        _require(entries["candidate"][key] != entries["reference"][key])


def _valid_reference(doc: dict) -> None:
    _require(set(doc) == {"$schema", "contract_digest", "sequence", "predecessor", "state", "time_floor", "revoked",
                          "issued_at_utc", "valid_until_utc"})
    _require(doc["$schema"] == REFERENCE and re.fullmatch(_SHA, doc["contract_digest"]) is not None)
    _require(type(doc["sequence"]) is int and doc["sequence"] > 0 and doc["state"] in STATES)
    if doc["sequence"] == 1:
        _require(doc["predecessor"] is None)
    else:
        _require(re.fullmatch(_SHA, doc["predecessor"]) is not None)
    floor, revoked = doc["time_floor"], doc["revoked"]
    _require(set(floor) == {"instant_us", "lower_us"} and all(type(value) is int for value in floor.values()))
    _require(floor["lower_us"] <= floor["instant_us"])
    _require(type(revoked) is list and len(revoked) == len(set(revoked)))
    _require(all(re.fullmatch(f"{_SHA}|{_PRINCIPAL}|{_SLOT}", item) for item in revoked))


def _references(ctx: _Inputs) -> tuple[dict, dict]:
    if ctx.reference is None or ctx.retained is None:
        raise _Halt("MISSING")
    for doc in (ctx.retained, ctx.reference):
        _valid_reference(doc)
    return ctx.retained, ctx.reference


def _reference(ctx: _Inputs) -> None:
    """Accept only the retained reference itself or its direct successor, while it is fresh."""
    old, new = _references(ctx)
    for item in (old, new):
        _require(ceremony._us(item["issued_at_utc"]) < ceremony._us(item["valid_until_utc"]))
    _require(old["contract_digest"] == new["contract_digest"] == _digest(ctx.contract))
    if new["sequence"] < old["sequence"]:
        raise _Halt("ROLLBACK")
    if new["sequence"] == old["sequence"]:
        _require(_digest(new) == _digest(old))
    else:
        _require(new["sequence"] == old["sequence"] + 1 and new["predecessor"] == _digest(old))
        _require(set(old["revoked"]) <= set(new["revoked"]))
        _require(STATES.index(old["state"]) <= STATES.index(new["state"]))
        _require(all(new["time_floor"][key] >= value for key, value in old["time_floor"].items()))
        _require(ceremony._us(new["issued_at_utc"]) >= ceremony._us(old["issued_at_utc"]))
    ctx.window.window(new)
    if ctx.window.deadline >= ceremony._us(new["issued_at_utc"]) + MAXIMUM_AGE_SECONDS * 1_000_000:
        raise ceremony._Expired()


def _revocation(ctx: _Inputs) -> None:
    contract = ctx.contract
    used = {_digest(contract), contract["subject"]["ceremony_digest"], *contract["principals"].values()}
    used.update(contract["subject"][key] for key in ("checkpoint_digest", "scope_digest"))
    for entry in contract["transports"].values():
        used.update((entry["descriptor_digest"], entry["credential_ref"]))
    if any(used & set(doc["revoked"]) for doc in _references(ctx)):
        raise _Halt("REVOKED")


def _clock(ctx: _Inputs) -> None:
    for doc in _references(ctx):
        _require(ctx.instant_us >= doc["time_floor"]["instant_us"] and ctx.window.low >= doc["time_floor"]["lower_us"])
    ctx.window.window(ctx.contract)


def _stop(ctx: _Inputs) -> None:
    state = max((doc["state"] for doc in _references(ctx)), key=STATES.index)
    if state != "open":
        raise _Halt(state.upper())


_CHECKS = dict(contract=_contract, subject=_subject, roles=_roles, transports=_transports, reference=_reference,
               revocation=_revocation, clock=_clock, stop=_stop)


def _captured(doc: Any) -> Any:
    """Detach from the caller. Anything that is not strict JSON becomes an empty document and is refused."""
    if doc is None:
        return None
    try:
        return loads_strict_json(canonicalize_jcs(doc))
    except Exception:
        return {}


def assess(contract: Any, reference: Any, retained: Any, subject: Any, *, at: str, uncertainty_ms: int) -> dict:
    """Report whether the preparation is coherent. ``status`` is always BLOCKED and nothing is ever granted.

    ``reference`` and ``retained`` come from the custodian, never from the package. ``at`` is a sample the caller
    already authenticated, and ``subject`` comes from ``bind``.
    """
    try:
        window, instant = ceremony._Inventory({}, {}, at, uncertainty_ms), ceremony._us(at)
    except Exception:
        window = instant = None
    ctx = _Inputs(*map(_captured, (contract, reference, retained, subject)), window, instant)
    checks = {}
    for name, check in _CHECKS.items():
        try:
            check(ctx)
            checks[name] = "PASS"
        except _Halt as halt:
            checks[name] = halt.status
        except ceremony._Expired:
            checks[name] = "EXPIRED"
        except Exception:  # Never expose the refused value.
            checks[name] = "BLOCKED"
    blockers = [name for name, state in checks.items() if state != "PASS"]
    result = dict(schema="smart_ads/private_preparation_report/v1", scope="offline_preparation", checks=checks,
                  preparation="BLOCKED" if blockers else "PASS", blockers=blockers,
                  next_actions={name: ACTIONS[name] for name in blockers}, status="BLOCKED", operational="BLOCKED",
                  authorization="NOT_GRANTED", dispatch_available=False, effect_authorized=False)
    if window is not None:
        result.update(at=at, uncertainty_ms=uncertainty_ms)
    if checks["reference"] == "PASS":
        result["retain_digest"] = _digest(ctx.reference)
    if not blockers:
        result.update(contract_digest=_digest(ctx.contract), reference_digest=_digest(ctx.reference))
    return result
