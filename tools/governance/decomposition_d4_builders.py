"""Closed wire-shape builders and verifiers for D4 bootstrap envelopes."""
from __future__ import annotations

from collections.abc import Mapping, Sequence, Set as AbstractSet
import copy
from dataclasses import dataclass
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, Final

from tools.governance import p1
from tools.governance.decomposition_admission import profile_proposals
from tools.governance.decomposition_fs import (
    NoFollowStore,
    check_jcs_safe_ints,
    read_fd_bytes as _read_fd_bytes,
    read_regular_file_nofollow_bytes,
    read_store_object_nofollow,
    reject_private_key_fields,
    safe_int,
    validate_strict_id,
    validate_utc_second_timestamp,
)
from tools.governance.decomposition_governance import REPO_ROOT
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    COMMON,
    CONFIG,
    HEAD,
    INTEGRITY,
    INVENTORY,
    REGISTRY,
    STATE,
    TIMES,
    InstallationPins,
    exact_fields,
    hash_value,
    public_key,
    require,
    validity,
)
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.locator import Store, digest, timestamp, validate_locator

D4_CLI_P1_DOMAIN_PREFIXES: Final[Mapping[str, str]] = MappingProxyType(
    {
        INVENTORY: "SMART-ADS:ARTIFACT-CONTRACTS:V1\n",
        CHECKPOINT: "SMART-ADS:KEY-ANTI-ROLLBACK:V1\n",
        STATE: "SMART-ADS:CURRENT-KEY-STATE:V1\n",
        HEAD: "SMART-ADS:CURRENT-KEY-HEAD:V1\n",
    }
)
D4_ANCHOR_ACTIONS: Final[tuple[tuple[str, str], ...]] = (
    (INVENTORY, "contract_inventory_issue"),
    (STATE, "current_key_state_issue"),
    (HEAD, "current_key_state_head_issue"),
)
DECOMPOSITION_HEAD_SCHEMA: Final[str] = "smart_ads/decomposition_manifest_head/v1"
DECOMPOSITION_HEAD_ACTION: Final[str] = "decomposition_head_publish"
DECOMPOSITION_HEAD_ROLE: Final[str] = "decomposition_head_service"
CONFIG_SCHEMA: Final[str] = "smart_ads/cell_trust_anchor_config/v1"
_KEY_ID_RE: Final[re.Pattern[str]] = re.compile(r"\Akey:ed25519:[0-9a-f]{64}\Z")
_FORBIDDEN_KEY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "private_key",
        "private_key_pem",
        "private_key_base64",
        "private_key_path",
        "priv_pem",
        "signing_key",
        "signer_key_pem",
        "secret_key",
    }
)
_D4_ACTIONS_BY_SCHEMA: Final[Mapping[str, str]] = MappingProxyType(dict(D4_ANCHOR_ACTIONS))
_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_PIN_STR_FIELDS: Final[tuple[str, ...]] = (
    "installation_authority", "cell_id", "head_register", "checkpoint_register",
    "decomposition_head_register", "owner_principal", "owner_tenant",
    "head_service_principal", "head_service_tenant",
)
_PIN_REQ_FIELDS: Final[frozenset[str]] = frozenset({"configuration_digest", *_PIN_STR_FIELDS})


def _coerce_pre_head_locators(raw_pre: object) -> tuple[dict[str, Any], ...]:
    if raw_pre is None:
        return ()
    require(not isinstance(raw_pre, (str, bytes, bytearray)) and isinstance(raw_pre, Sequence), "invalid pre-head locators")
    checked = []
    for item in raw_pre:
        require(isinstance(item, Mapping), "pre-head registry locator must be Mapping")
        loc = copy.deepcopy(dict(item))
        validate_locator(loc, expected_type=REGISTRY)
        checked.append(loc)
    return tuple(checked)


@dataclass(frozen=True)
class B2InstallationPins(InstallationPins):
    """Out-of-band installation pins for Stage 4/5 local runtime verification."""

    decomposition_head_register: str
    head_service_principal: str
    head_service_tenant: str
    pinned_run_context_locator: dict[str, Any] | None = None
    pinned_pre_head_registry_locators: tuple[dict[str, Any], ...] = ()
    allow_synthetic_dispositions: bool = False

    def __post_init__(self) -> None:
        hash_value(self.configuration_digest)
        for attr in _PIN_STR_FIELDS:
            validate_strict_id(getattr(self, attr), field_name=f"B2InstallationPins.{attr}")
        require(len({self.head_register, self.checkpoint_register, self.decomposition_head_register}) == 3, "registers must be distinct")
        require(type(self.allow_synthetic_dispositions) is bool, "allow_synthetic_dispositions must be bool")
        if self.pinned_run_context_locator is not None:
            require(isinstance(self.pinned_run_context_locator, Mapping), "pinned_run_context_locator must be Mapping")
            loc = copy.deepcopy(dict(self.pinned_run_context_locator))
            validate_locator(loc, expected_type=_RUN_CONTEXT_SCHEMA)
            object.__setattr__(self, "pinned_run_context_locator", loc)
        object.__setattr__(self, "pinned_pre_head_registry_locators", _coerce_pre_head_locators(self.pinned_pre_head_registry_locators))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> B2InstallationPins:
        """Parse closed pins JSON object, rejecting private key fields."""
        require(isinstance(data, Mapping), "pins must be a JSON object")
        reject_private_key_fields(data, label="pins")
        check_jcs_safe_ints(data, label="pins")
        opt = {"pinned_run_context_locator", "pinned_pre_head_registry_locators", "allow_synthetic_dispositions"}
        if _PIN_REQ_FIELDS - set(data) or set(data) - (_PIN_REQ_FIELDS | opt):
            raise ValueError(f"pins: invalid keys (missing={sorted(_PIN_REQ_FIELDS - set(data))}, extra={sorted(set(data) - (_PIN_REQ_FIELDS | opt))})")
        allow_syn = data.get("allow_synthetic_dispositions", False)
        require(type(allow_syn) is bool, "pins.allow_synthetic_dispositions must be bool")
        return cls(
            **{k: data[k] for k in _PIN_REQ_FIELDS},
            pinned_run_context_locator=data.get("pinned_run_context_locator"),
            pinned_pre_head_registry_locators=_coerce_pre_head_locators(data.get("pinned_pre_head_registry_locators")),
            allow_synthetic_dispositions=allow_syn,
        )

    @classmethod
    def from_json_file(cls, path: str | Path) -> B2InstallationPins:
        """Load out-of-band pins from a regular non-symlink JSON file."""
        raw = read_regular_file_nofollow_bytes(path, label="pins")
        parsed = loads_strict(raw.decode("utf-8"))
        require(isinstance(parsed, Mapping), "pins: expected JSON object")
        return cls.from_dict(parsed)

    def to_dict(self) -> dict[str, Any]:
        """Serialize pins to a plain dict for JCS / subprocess serialization."""
        out: dict[str, Any] = {k: getattr(self, k) for k in _PIN_REQ_FIELDS}
        out["allow_synthetic_dispositions"] = self.allow_synthetic_dispositions
        if self.pinned_run_context_locator is not None:
            out["pinned_run_context_locator"] = copy.deepcopy(self.pinned_run_context_locator)
        if self.pinned_pre_head_registry_locators:
            out["pinned_pre_head_registry_locators"] = [copy.deepcopy(x) for x in self.pinned_pre_head_registry_locators]
        return out


def _load_adr_bytes(adr_bytes: bytes | None) -> bytes:
    if adr_bytes is not None:
        return adr_bytes
    adr_path = REPO_ROOT / "docs/adr/ADR-0001-smart-ads-read-gateway.md"
    return adr_path.read_bytes()


def validate_config_against_pins(raw_cfg: bytes, pins: Any, adr_bytes: bytes) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Verify protected configuration bytes against `pins` and approved ADR profiles."""
    require(digest(raw_cfg) == pins.configuration_digest, "configuration_digest mismatch against pins")
    cfg = loads_strict(raw_cfg.decode("utf-8"))
    check_jcs_safe_ints(cfg, label="protected configuration")
    exact_fields(cfg, CONFIG, "protected configuration")
    require(cfg["$schema"] == CONFIG_SCHEMA, "configuration schema mismatch")
    for f in ("cell_id", "head_register", "checkpoint_register", "installation_authority"):
        require(cfg[f] == getattr(pins, f), f"config.{f} mismatch against pins")
    public_key(cfg)
    validate_strict_id(cfg["trust_anchor_id"], field_name="trust_anchor_id")
    require(cfg["allowed_registry_artifact_types"] == [REGISTRY, INVENTORY], "bootstrap allowlist mismatch")
    profiles = {p["schema"]: p for p in profile_proposals(adr_bytes)}
    for fld, sch in (("inventory_bootstrap_profile", INVENTORY), ("anti_rollback_checkpoint_profile", CHECKPOINT)):
        require(canonicalize(cfg[fld]) == canonicalize(profiles[sch]), f"{fld} mismatch")
    return cfg, profiles


def _validate_signer_key_id(value: object, *, label: str = "signer_key_id") -> str:
    checked = validate_strict_id(value, field_name=label)
    if _KEY_ID_RE.fullmatch(checked) is None:
        raise ValueError(f"{label}: expected 'key:ed25519:<64hex>'")
    return checked


def _validate_optional_locator(
    value: object, *, expected_type: str, allow_none: bool, label: str
) -> dict[str, Any] | None:
    if value is None:
        if not allow_none:
            raise ValueError(f"{label}: locator cannot be null")
        return None
    if not isinstance(value, Mapping):
        raise ValueError(f"{label}: expected locator object")
    loc = copy.deepcopy(dict(value))
    validate_locator(loc, expected_type=expected_type)
    return loc


def _prepare_params(
    params: Mapping[str, Any],
    *,
    expected_schema: str,
    required_keys: AbstractSet[str],
    optional_keys: AbstractSet[str] = frozenset(),
) -> dict[str, Any]:
    if not isinstance(params, Mapping):
        raise ValueError("params: expected JSON object")
    reject_private_key_fields(params, label="params")
    check_jcs_safe_ints(params, label="params")
    data = copy.deepcopy(dict(params))
    if "$schema" in data and data["$schema"] != expected_schema:
        raise ValueError(f"params.$schema: expected {expected_schema!r}")
    keys = set(data) - {"$schema"}
    missing = set(required_keys) - keys
    extra = keys - (set(required_keys) | set(optional_keys))
    if missing or extra:
        raise ValueError(f"params: missing={sorted(missing)}, extra={sorted(extra)}")
    return data


def _validate_common_times(data: Mapping[str, Any]) -> dict[str, Any]:
    anchor_id = validate_strict_id(data["trust_anchor_id"], field_name="trust_anchor_id")
    cell_id = validate_strict_id(data["cell_id"], field_name="cell_id")
    issued = validate_utc_second_timestamp(data["issued_at_utc"], label="issued_at_utc")
    until = validate_utc_second_timestamp(data["valid_until_utc"], label="valid_until_utc")
    require(timestamp(issued) < timestamp(until), "issued_at_utc must precede valid_until_utc")
    max_age = safe_int(data["maximum_age_seconds"], 1, label="maximum_age_seconds")
    signer = _validate_signer_key_id(data["signer_key_id"])
    return {
        "trust_anchor_id": anchor_id,
        "cell_id": cell_id,
        "issued_at_utc": issued,
        "valid_until_utc": until,
        "maximum_age_seconds": max_age,
        "signer": signer,
    }


def build_d4_trust_anchor_config(
    params: Mapping[str, Any], adr_bytes: bytes | None = None
) -> dict[str, Any]:
    """Build an unsigned, non-signable 12-key `cell_trust_anchor_config/v1`."""
    required = {
        "trust_anchor_id",
        "public_key_base64",
        "public_key_sha256",
        "validity",
        "cell_id",
        "head_register",
        "checkpoint_register",
        "installation_authority",
    }
    data = _prepare_params(params, expected_schema=CONFIG_SCHEMA, required_keys=required)
    profiles = {p["schema"]: p for p in profile_proposals(_load_adr_bytes(adr_bytes))}
    public_key(data)
    val = data["validity"]
    exact_fields(val, {"from", "until"}, "validity")
    from_ts = validate_utc_second_timestamp(val["from"], label="validity.from")
    until_ts = validate_utc_second_timestamp(val["until"], label="validity.until")
    require(timestamp(from_ts) < timestamp(until_ts), "invalid config validity interval")
    head_reg = validate_strict_id(data["head_register"], field_name="head_register")
    ckpt_reg = validate_strict_id(data["checkpoint_register"], field_name="checkpoint_register")
    require(head_reg != ckpt_reg, "head_register and checkpoint_register must differ")
    return {
        "$schema": CONFIG_SCHEMA,
        "trust_anchor_id": validate_strict_id(data["trust_anchor_id"], field_name="trust_anchor_id"),
        "public_key_base64": data["public_key_base64"],
        "public_key_sha256": data["public_key_sha256"],
        "validity": {"from": from_ts, "until": until_ts},
        "allowed_registry_artifact_types": [REGISTRY, INVENTORY],
        "inventory_bootstrap_profile": copy.deepcopy(profiles[INVENTORY]),
        "anti_rollback_checkpoint_profile": copy.deepcopy(profiles[CHECKPOINT]),
        "cell_id": validate_strict_id(data["cell_id"], field_name="cell_id"),
        "head_register": head_reg,
        "checkpoint_register": ckpt_reg,
        "installation_authority": validate_strict_id(
            data["installation_authority"], field_name="installation_authority"
        ),
    }


def build_artifact_contract_inventory(
    params: Mapping[str, Any],
    *,
    store: Store | None = None,
    adr_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Build an unsigned `smart_ads/artifact_contract_inventory/v1` envelope."""
    required = {
        "trust_anchor_id", "cell_id", "issued_at_utc", "valid_until_utc",
        "maximum_age_seconds", "epoch", "predecessor_inventory_locator",
        "signer_key_id", "registry_locator",
    }
    data = _prepare_params(params, expected_schema=INVENTORY, required_keys=required)
    hdr = _validate_common_times(data)
    epoch = safe_int(data["epoch"], 1, label="epoch")
    pred = _validate_optional_locator(
        data["predecessor_inventory_locator"],
        expected_type=INVENTORY, allow_none=(epoch == 1), label="predecessor_inventory_locator",
    )
    require(epoch > 1 or pred is None, "inventory epoch 1 must have null predecessor")
    reg_loc = _validate_optional_locator(
        data["registry_locator"], expected_type=REGISTRY, allow_none=False, label="registry_locator"
    )
    if store is not None:
        reg_obj = read_store_object_nofollow(store, reg_loc, REGISTRY)
        require(reg_obj["trust_anchor_id"] == hdr["trust_anchor_id"], "registry anchor mismatch")
        if pred is not None:
            prev = read_store_object_nofollow(store, pred, INVENTORY)
            require(safe_int(prev["epoch"], 1, label="prev.epoch") + 1 == epoch, "inventory epoch skipped")
            require(prev["trust_anchor_id"] == hdr["trust_anchor_id"] and prev["cell_id"] == hdr["cell_id"], "inventory cell/anchor drift")
            require(timestamp(prev["issued_at_utc"]) <= timestamp(hdr["issued_at_utc"]), "inventory time reversed")
    profiles = profile_proposals(_load_adr_bytes(adr_bytes))
    return {
        "$schema": INVENTORY, "trust_anchor_id": hdr["trust_anchor_id"], "cell_id": hdr["cell_id"],
        "issued_at_utc": hdr["issued_at_utc"], "valid_until_utc": hdr["valid_until_utc"],
        "maximum_age_seconds": hdr["maximum_age_seconds"], "epoch": epoch,
        "predecessor_inventory_locator": pred, "profiles": profiles,
        "integrity": {"key_id": hdr["signer"], "key_registry_snapshot_locator": reg_loc},
    }


def build_key_state_checkpoint(params: Mapping[str, Any]) -> dict[str, Any]:
    """Build an unsigned `smart_ads/key_state_anti_rollback_checkpoint/v1` (Rule A)."""
    required = {
        "trust_anchor_id", "cell_id", "issued_at_utc", "valid_until_utc",
        "maximum_age_seconds", "highest_seen_epoch", "head_digest", "signer_key_id",
    }
    data = _prepare_params(
        params, expected_schema=CHECKPOINT, required_keys=required, optional_keys={"key_registry_snapshot_locator"}
    )
    if data.get("key_registry_snapshot_locator") is not None:
        raise ValueError("checkpoint: Rule A requires key_registry_snapshot_locator to be null")
    hdr = _validate_common_times(data)
    highest = safe_int(data["highest_seen_epoch"], 0, label="highest_seen_epoch")
    head_digest = data["head_digest"]
    if highest == 0:
        require(head_digest is None, "checkpoint epoch 0 requires null head_digest")
    else:
        hash_value(head_digest)
    return {
        "$schema": CHECKPOINT, "trust_anchor_id": hdr["trust_anchor_id"], "cell_id": hdr["cell_id"],
        "issued_at_utc": hdr["issued_at_utc"], "valid_until_utc": hdr["valid_until_utc"],
        "maximum_age_seconds": hdr["maximum_age_seconds"], "highest_seen_epoch": highest,
        "head_digest": head_digest, "integrity": {"key_id": hdr["signer"], "key_registry_snapshot_locator": None},
    }


def build_current_key_state(params: Mapping[str, Any], *, store: Store) -> dict[str, Any]:
    """Build an unsigned `smart_ads/current_key_state/v1` derived from `registry_locator`."""
    required = {
        "trust_anchor_id", "cell_id", "issued_at_utc", "valid_until_utc",
        "maximum_age_seconds", "epoch", "registry_locator",
        "predecessor_state_locator", "signer_key_id",
    }
    data = _prepare_params(params, expected_schema=STATE, required_keys=required)
    hdr = _validate_common_times(data)
    epoch = safe_int(data["epoch"], 1, label="epoch")
    reg_loc = _validate_optional_locator(
        data["registry_locator"], expected_type=REGISTRY, allow_none=False, label="registry_locator"
    )
    reg_obj = read_store_object_nofollow(store, reg_loc, REGISTRY)
    require(reg_obj["trust_anchor_id"] == hdr["trust_anchor_id"], "registry anchor mismatch")
    pred = _validate_optional_locator(
        data["predecessor_state_locator"],
        expected_type=STATE, allow_none=(epoch == 1), label="predecessor_state_locator",
    )
    require(epoch > 1 or pred is None, "state epoch 1 must have null predecessor")
    if pred is not None:
        prev = read_store_object_nofollow(store, pred, STATE)
        require(safe_int(prev["epoch"], 1, label="prev.epoch") + 1 == epoch, "state epoch skipped")
        require(prev["trust_anchor_id"] == hdr["trust_anchor_id"] and prev["cell_id"] == hdr["cell_id"], "state cell/anchor drift")
        require(timestamp(prev["issued_at_utc"]) <= timestamp(hdr["issued_at_utc"]), "state time reversed")
    key_states = [
        {"key_id": e["key_id"], "public_key_sha256": e["public_key_sha256"], "lifecycle_state": e["lifecycle_state"]}
        for e in reg_obj["entries"]
    ]
    return {
        "$schema": STATE, "trust_anchor_id": hdr["trust_anchor_id"], "cell_id": hdr["cell_id"],
        "issued_at_utc": hdr["issued_at_utc"], "valid_until_utc": hdr["valid_until_utc"],
        "maximum_age_seconds": hdr["maximum_age_seconds"], "epoch": epoch,
        "registry_locator": reg_loc, "predecessor_state_locator": pred, "key_states": key_states,
        "integrity": {"key_id": hdr["signer"], "key_registry_snapshot_locator": copy.deepcopy(reg_loc)},
    }


def build_current_key_state_head(params: Mapping[str, Any], *, store: Store) -> dict[str, Any]:
    """Build an unsigned `smart_ads/current_key_state_head/v1` linked to `current_state_locator`."""
    required = {
        "trust_anchor_id", "cell_id", "issued_at_utc", "valid_until_utc",
        "maximum_age_seconds", "epoch", "current_state_locator",
        "predecessor_head_locator", "signer_key_id",
    }
    data = _prepare_params(
        params, expected_schema=HEAD, required_keys=required,
        optional_keys={"current_state_digest", "predecessor_head_digest"},
    )
    hdr = _validate_common_times(data)
    epoch = safe_int(data["epoch"], 1, label="epoch")
    state_loc = _validate_optional_locator(
        data["current_state_locator"], expected_type=STATE, allow_none=False, label="current_state_locator"
    )
    state_obj = read_store_object_nofollow(store, state_loc, STATE)
    require(safe_int(state_obj["epoch"], 1, label="state.epoch") == epoch, "head/state epoch mismatch")
    require(state_obj["issued_at_utc"] == hdr["issued_at_utc"], "head/state issuance mismatch")
    require(state_obj["trust_anchor_id"] == hdr["trust_anchor_id"] and state_obj["cell_id"] == hdr["cell_id"], "head/state cell/anchor mismatch")
    if "current_state_digest" in data:
        require(data["current_state_digest"] == state_loc["content_digest"], "head/state digest mismatch")
    pred_loc = _validate_optional_locator(
        data["predecessor_head_locator"], expected_type=HEAD, allow_none=(epoch == 1), label="predecessor_head_locator"
    )
    pred_digest = None
    if epoch == 1:
        require(pred_loc is None and state_obj["predecessor_state_locator"] is None, "head epoch 1 requires null predecessors")
        require(data.get("predecessor_head_digest") is None, "head epoch 1 requires null predecessor digest")
    else:
        prev_head = read_store_object_nofollow(store, pred_loc, HEAD)
        require(safe_int(prev_head["epoch"], 1, label="prev_head.epoch") + 1 == epoch, "head epoch skipped")
        require(canonicalize(prev_head["current_state_locator"]) == canonicalize(state_obj["predecessor_state_locator"]), "state predecessor mismatch")
        require(timestamp(prev_head["issued_at_utc"]) <= timestamp(hdr["issued_at_utc"]), "head time reversed")
        pred_digest = pred_loc["content_digest"]
        if "predecessor_head_digest" in data:
            require(data["predecessor_head_digest"] == pred_digest, "predecessor_head_digest mismatch")
    return {
        "$schema": HEAD, "trust_anchor_id": hdr["trust_anchor_id"], "cell_id": hdr["cell_id"],
        "issued_at_utc": hdr["issued_at_utc"], "valid_until_utc": hdr["valid_until_utc"],
        "maximum_age_seconds": hdr["maximum_age_seconds"], "epoch": epoch,
        "current_state_locator": state_loc, "current_state_digest": state_loc["content_digest"],
        "predecessor_head_locator": pred_loc, "predecessor_head_digest": pred_digest,
        "integrity": {"key_id": hdr["signer"], "key_registry_snapshot_locator": copy.deepcopy(state_obj["registry_locator"])},
    }


def _verify_config_object(cfg: dict[str, Any], profiles: dict[str, dict[str, Any]]) -> dict[str, Any]:
    exact_fields(cfg, CONFIG, "cell_trust_anchor_config")
    public_key(cfg)
    exact_fields(cfg["validity"], {"from", "until"}, "config.validity")
    require(timestamp(cfg["validity"]["from"]) < timestamp(cfg["validity"]["until"]), "invalid config validity")
    require(cfg["allowed_registry_artifact_types"] == [REGISTRY, INVENTORY], "bootstrap allowlist mismatch")
    require(canonicalize(cfg["inventory_bootstrap_profile"]) == canonicalize(profiles[INVENTORY]), "inventory profile mismatch")
    require(canonicalize(cfg["anti_rollback_checkpoint_profile"]) == canonicalize(profiles[CHECKPOINT]), "checkpoint profile mismatch")
    validate_strict_id(cfg["trust_anchor_id"], field_name="trust_anchor_id")
    validate_strict_id(cfg["cell_id"], field_name="cell_id")
    validate_strict_id(cfg["head_register"], field_name="head_register")
    validate_strict_id(cfg["checkpoint_register"], field_name="checkpoint_register")
    validate_strict_id(cfg["installation_authority"], field_name="installation_authority")
    return {"status": "VERIFIED", "schema": CONFIG_SCHEMA, "signed": False}


def _verify_d4_shape(env: dict[str, Any], profiles: dict[str, dict[str, Any]]) -> str:
    schema = env.get("$schema")
    extra_by_schema = {
        INVENTORY: {"epoch", "predecessor_inventory_locator", "profiles"},
        CHECKPOINT: {"highest_seen_epoch", "head_digest"},
        STATE: {"epoch", "registry_locator", "predecessor_state_locator", "key_states"},
        HEAD: {"epoch", "current_state_locator", "current_state_digest", "predecessor_head_locator", "predecessor_head_digest"},
    }
    require(isinstance(schema, str) and schema in extra_by_schema, "unsupported D4 envelope schema")
    exact_fields(env, COMMON | TIMES | extra_by_schema[schema], schema)
    validate_strict_id(env["trust_anchor_id"], field_name="trust_anchor_id")
    validate_strict_id(env["cell_id"], field_name="cell_id")
    issued = validate_utc_second_timestamp(env["issued_at_utc"], label="issued_at_utc")
    until = validate_utc_second_timestamp(env["valid_until_utc"], label="valid_until_utc")
    require(timestamp(issued) < timestamp(until), "invalid envelope validity window")
    safe_int(env["maximum_age_seconds"], 1, label="maximum_age_seconds")
    if schema == INVENTORY:
        safe_int(env["epoch"], 1, label="epoch")
        require(canonicalize(env["profiles"]) == canonicalize(list(profiles.values())), "inventory profiles mismatch")
    elif schema == CHECKPOINT:
        require(env["integrity"].get("key_registry_snapshot_locator") is None, "checkpoint requires null registry locator")
        highest = safe_int(env["highest_seen_epoch"], 0, label="highest_seen_epoch")
        require(env["head_digest"] is None if highest == 0 else bool(hash_value(env["head_digest"])), "invalid checkpoint digest")
    else:
        safe_int(env["epoch"], 1, label="epoch")
    return schema


def _verify_d4_integrity(integ: object, schema: str) -> bool:
    require(isinstance(integ, dict), "integrity must be a JSON object")
    has_dig, has_sig = "content_digest" in integ, "signature_base64" in integ
    require(has_dig == has_sig, "partial signature integrity fields forbidden")
    expected = INTEGRITY if has_dig else {"key_id", "key_registry_snapshot_locator"}
    exact_fields(integ, expected, "P1 integrity")
    _validate_signer_key_id(integ["key_id"], label="integrity.key_id")
    reg_loc = integ["key_registry_snapshot_locator"]
    if schema == CHECKPOINT:
        require(reg_loc is None, "checkpoint requires null registry locator")
    else:
        require(reg_loc is not None, f"{schema} requires non-null registry locator")
        validate_locator(reg_loc, expected_type=REGISTRY)
    return has_dig


def verify_d4_bootstrap_envelope(
    envelope: Mapping[str, Any],
    *,
    config: Mapping[str, Any] | None = None,
    store: Store | None = None,
    adr_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Verify closed wire shape and optional config/P1 signature for a D4 object."""
    require(isinstance(envelope, Mapping), "envelope must be a JSON object")
    env = copy.deepcopy(dict(envelope))
    check_jcs_safe_ints(env, label="d4_envelope")
    profiles = {p["schema"]: p for p in profile_proposals(_load_adr_bytes(adr_bytes))}
    if env.get("$schema") == CONFIG_SCHEMA:
        return _verify_config_object(env, profiles)
    schema = _verify_d4_shape(env, profiles)
    integ = env["integrity"]
    signed = _verify_d4_integrity(integ, schema)
    if config is None:
        status = "SHAPE_AND_KEYS_VALID_NO_TRUST_CONFIG" if signed else "SHAPE_VALID_UNSIGNED"
        return {"status": status, "schema": schema, "signed": signed, "signature_verified": False}
    require(signed, "signed envelope required when config is provided")
    cfg = dict(config)
    require(env["trust_anchor_id"] == cfg["trust_anchor_id"] and env["cell_id"] == cfg["cell_id"], "cell or anchor mismatch")
    validity(cfg["validity"], env["issued_at_utc"])
    prefix = D4_CLI_P1_DOMAIN_PREFIXES[schema]
    p1.verify_envelope(env, prefix, public_key(cfg))
    if integ.get("key_registry_snapshot_locator") is not None and store is not None:
        reg_obj = read_store_object_nofollow(store, integ["key_registry_snapshot_locator"], REGISTRY)
        p1.verify_historical_signer(
            env, reg_obj, prefix, _D4_ACTIONS_BY_SCHEMA[schema], env["issued_at_utc"], required_role="trust_anchor"
        )
    return {"status": "VERIFIED", "schema": schema, "signed": True, "signature_verified": True}
