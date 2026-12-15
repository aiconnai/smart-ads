"""Signature- and digest-verifying wrapper around ``tools.d4_runtime.admin`` (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.storage import CellObjectStorePort
from tools.d4_runtime.admin import install_installation, publish_key_state
from tools.d4_runtime.registers import Connection
from tools.governance.decomposition_admission import profile_proposals
from tools.governance.decomposition_d4_builders import (
    B2InstallationPins,
    D4_ANCHOR_ACTIONS,
    validate_config_against_pins,
    verify_d4_bootstrap_envelope,
)
from tools.governance.decomposition_governance import REPO_ROOT
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, STATE, historical, registry
from tools.governance.locator import timestamp

_ACTION_BY_SCHEMA: Final[dict[str, str]] = dict(D4_ANCHOR_ACTIONS)


class VerifiedAdminError(ClosedValidationError):
    """Pre-install or pre-publish signature, digest, or chain check failed before touching PG."""


@runtime_checkable
class D4EnvelopeVerifierPort(Protocol):
    """Port verifying cryptographic integrity of D4 bootstrap head/checkpoint envelopes."""

    def verify_d4_envelope(
        self,
        *,
        envelope: Mapping[str, Any],
        profile: Mapping[str, Any],
        config: Mapping[str, Any],
        store: CellObjectStorePort,
    ) -> None:
        """Raise ``ClosedValidationError`` unless signature, preimage, and key chain verify."""
        ...


class _CellStoreAdapter:
    """Adapt ``CellObjectStorePort`` to ``Store.get(locator, expected_type)``."""

    def __init__(self, store: CellObjectStorePort) -> None:
        self._store = store

    def get(self, locator: Mapping[str, Any], expected_type: str | None = None) -> dict[str, Any]:
        loc = ArtifactLocator.from_dict(locator, expected_type=expected_type)
        return self._store.get_json_artifact(loc)


def _resolve_adr_bytes(adr_bytes: bytes | None) -> bytes:
    if adr_bytes is not None:
        return adr_bytes
    try:
        return (REPO_ROOT / "docs/adr/ADR-0001-smart-ads-read-gateway.md").read_bytes()
    except OSError as exc:
        raise VerifiedAdminError(f"verified_d4_admin: unable to read ADR bytes ({type(exc).__name__})") from None


class Ed25519D4Verifier:
    """Cryptographic verifier backing D4 admin operations via ``verify_d4_bootstrap_envelope``."""

    def __init__(self, *, adr_bytes: bytes | None = None) -> None:
        if adr_bytes is not None and type(adr_bytes) is not bytes:
            raise VerifiedAdminError("verified_d4_admin: adr_bytes must be bytes or None")
        self._adr_bytes = _resolve_adr_bytes(adr_bytes)
        self._profiles: dict[str, dict[str, Any]] = {p["schema"]: p for p in profile_proposals(self._adr_bytes)}

    def verify_d4_envelope(
        self,
        *,
        envelope: Mapping[str, Any],
        profile: Mapping[str, Any],
        config: Mapping[str, Any],
        store: CellObjectStorePort,
    ) -> None:
        _ = profile
        try:
            res = verify_d4_bootstrap_envelope(
                envelope, config=config, store=None, adr_bytes=self._adr_bytes
            )
            schema = res["schema"]
            integ = envelope.get("integrity") if isinstance(envelope, Mapping) else None
            reg_loc = integ.get("key_registry_snapshot_locator") if isinstance(integ, Mapping) else None
            if reg_loc is not None:
                historical(
                    _CellStoreAdapter(store),
                    dict(envelope),
                    dict(config),
                    self._profiles,
                    _ACTION_BY_SCHEMA[schema],
                    "trust_anchor",
                    str(envelope["issued_at_utc"]),
                )
        except VerifiedAdminError:
            raise
        except ClosedValidationError:
            raise VerifiedAdminError("verified_d4_admin: store object unavailable or invalid") from None
        except (ValueError, KeyError, TypeError) as exc:
            raise VerifiedAdminError(f"verified_d4_admin: {exc}") from None


class CallableD4Verifier:
    """Adapter binding a verification callback ``fn(envelope, profile, config, store)``."""

    def __init__(
        self, fn: Callable[[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], CellObjectStorePort], None]
    ) -> None:
        if not callable(fn):
            raise VerifiedAdminError("verified_d4_admin: verifier callback must be callable")
        self._fn = fn

    def verify_d4_envelope(
        self,
        *,
        envelope: Mapping[str, Any],
        profile: Mapping[str, Any],
        config: Mapping[str, Any],
        store: CellObjectStorePort,
    ) -> None:
        self._fn(envelope, profile, config, store)


def _load_verified_config(
    pins: B2InstallationPins, config_bytes: bytes, *, adr_bytes: bytes | None = None
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    if not isinstance(pins, B2InstallationPins) or type(config_bytes) is not bytes:
        raise VerifiedAdminError("verified_d4_admin: invalid pins or config_bytes")
    resolved_adr = _resolve_adr_bytes(adr_bytes)
    try:
        cfg, profiles = validate_config_against_pins(config_bytes, pins, resolved_adr)
        verify_d4_bootstrap_envelope(cfg, adr_bytes=resolved_adr)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        raise VerifiedAdminError(f"verified_d4_admin: {exc}") from None
    return cfg, profiles


def _load_and_verify_d4_object(
    store: CellObjectStorePort,
    raw_locator: Mapping[str, Any],
    *,
    expected_schema: str,
    profile_key: str,
    config: Mapping[str, Any],
    verifier: D4EnvelopeVerifierPort,
) -> tuple[ArtifactLocator, dict[str, Any]]:
    try:
        loc = ArtifactLocator.from_dict(raw_locator, expected_type=expected_schema)
        obj = store.get_json_artifact(loc)
    except ClosedValidationError:
        raise VerifiedAdminError(f"verified_d4_admin: failed to load {expected_schema}") from None
    if obj.get("cell_id") != config["cell_id"] or obj.get("trust_anchor_id") != config["trust_anchor_id"]:
        raise VerifiedAdminError(f"verified_d4_admin: {expected_schema} cell or trust anchor mismatch")
    profile = config.get(profile_key) if profile_key in config else None
    verifier.verify_d4_envelope(envelope=obj, profile=profile or {}, config=config, store=store)
    return loc, obj


def _extract_epoch(obj: Mapping[str, Any], field_name: str, *, minimum: int) -> int:
    val = obj.get(field_name)
    if type(val) is not int or val < minimum:
        raise VerifiedAdminError(f"verified_d4_admin: invalid {field_name}")
    return val


def _load_verified_registry_for_state(
    store: CellObjectStorePort,
    state_obj: Mapping[str, Any],
    head_obj: Mapping[str, Any],
    *,
    config: Mapping[str, Any],
    profiles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    reg_loc = state_obj.get("registry_locator")
    state_reg = (state_obj.get("integrity") or {}).get("key_registry_snapshot_locator")
    head_reg = (head_obj.get("integrity") or {}).get("key_registry_snapshot_locator")
    if reg_loc is None or reg_loc != state_reg or reg_loc != head_reg:
        raise VerifiedAdminError("verified_d4_admin: head/state registry_locator mismatch")
    try:
        reg_obj = registry(_CellStoreAdapter(store), dict(reg_loc), dict(config), profiles)
    except ClosedValidationError:
        raise VerifiedAdminError("verified_d4_admin: registry unavailable or invalid") from None
    except (ValueError, KeyError, TypeError) as exc:
        raise VerifiedAdminError(f"verified_d4_admin: invalid registry ({exc})") from None
    expected_states = [
        {
            "key_id": entry["key_id"],
            "public_key_sha256": entry["public_key_sha256"],
            "lifecycle_state": entry["lifecycle_state"],
        }
        for entry in reg_obj["entries"]
    ]
    if state_obj.get("key_states") != expected_states:
        raise VerifiedAdminError("verified_d4_admin: state key_states disagrees with registry entries")
    return reg_obj


def _verify_head_and_state(
    store: CellObjectStorePort,
    raw_head_locator: Mapping[str, Any],
    *,
    config: Mapping[str, Any],
    profiles: dict[str, dict[str, Any]],
    verifier: D4EnvelopeVerifierPort,
) -> tuple[ArtifactLocator, dict[str, Any], dict[str, Any], dict[str, Any]]:
    head_loc, head_obj = _load_and_verify_d4_object(
        store, raw_head_locator, expected_schema=HEAD, profile_key="", config=config, verifier=verifier
    )
    _state_loc, state_obj = _load_and_verify_d4_object(
        store, head_obj.get("current_state_locator") or {}, expected_schema=STATE, profile_key="", config=config, verifier=verifier
    )
    if _state_loc.content_digest != head_obj.get("current_state_digest"):
        raise VerifiedAdminError("verified_d4_admin: head current_state_digest mismatch")
    if _extract_epoch(state_obj, "epoch", minimum=1) != _extract_epoch(head_obj, "epoch", minimum=1):
        raise VerifiedAdminError("verified_d4_admin: head/state epoch mismatch")
    if state_obj.get("issued_at_utc") != head_obj.get("issued_at_utc"):
        raise VerifiedAdminError("verified_d4_admin: head/state issued_at_utc mismatch")
    reg_obj = _load_verified_registry_for_state(store, state_obj, head_obj, config=config, profiles=profiles)
    return head_loc, head_obj, state_obj, reg_obj


def _verify_floor_predecessor_chain(
    store: CellObjectStorePort,
    head_obj: Mapping[str, Any],
    *,
    floor_epoch: int,
    floor_digest: str,
    config: Mapping[str, Any],
    profiles: dict[str, dict[str, Any]],
    verifier: D4EnvelopeVerifierPort,
) -> None:
    cur_obj = head_obj
    cur_ep = _extract_epoch(cur_obj, "epoch", minimum=1)
    while cur_ep > floor_epoch:
        pred_loc_raw = cur_obj.get("predecessor_head_locator")
        if pred_loc_raw is None:
            raise VerifiedAdminError("verified_d4_admin: missing predecessor head for checkpoint floor")
        pred_loc, pred_obj, _ps, _pr = _verify_head_and_state(
            store, pred_loc_raw, config=config, profiles=profiles, verifier=verifier
        )
        pred_ep = _extract_epoch(pred_obj, "epoch", minimum=1)
        if pred_ep != cur_ep - 1 or pred_loc.content_digest != cur_obj.get("predecessor_head_digest"):
            raise VerifiedAdminError("verified_d4_admin: non-contiguous predecessor head chain")
        if pred_ep == floor_epoch:
            if pred_loc.content_digest != floor_digest:
                raise VerifiedAdminError("verified_d4_admin: checkpoint floor_digest disagrees with chain")
            return
        cur_obj, cur_ep = pred_obj, pred_ep


def _verify_install_floor(
    store: CellObjectStorePort,
    head_loc: ArtifactLocator,
    head_obj: Mapping[str, Any],
    ckpt_obj: Mapping[str, Any],
    *,
    config: Mapping[str, Any],
    profiles: dict[str, dict[str, Any]],
    verifier: D4EnvelopeVerifierPort,
) -> tuple[int, int, str | None]:
    head_epoch = _extract_epoch(head_obj, "epoch", minimum=1)
    floor_epoch = _extract_epoch(ckpt_obj, "highest_seen_epoch", minimum=0)
    floor_digest = ckpt_obj.get("head_digest")
    if floor_epoch == 0:
        if floor_digest is not None:
            raise VerifiedAdminError("verified_d4_admin: epoch-0 checkpoint requires null head_digest")
        return head_epoch, floor_epoch, floor_digest
    if floor_epoch > head_epoch or type(floor_digest) is not str:
        raise VerifiedAdminError("verified_d4_admin: checkpoint floor disagrees with initial head")
    if floor_epoch == head_epoch:
        if floor_digest != head_loc.content_digest:
            raise VerifiedAdminError("verified_d4_admin: checkpoint floor disagrees with initial head")
        return head_epoch, floor_epoch, floor_digest
    _verify_floor_predecessor_chain(
        store, head_obj, floor_epoch=floor_epoch, floor_digest=floor_digest,
        config=config, profiles=profiles, verifier=verifier,
    )
    return head_epoch, floor_epoch, floor_digest


def verified_install_installation(
    connection: Connection,
    *,
    pins: B2InstallationPins,
    config_bytes: bytes,
    store: CellObjectStorePort,
    head_locator: Mapping[str, Any],
    checkpoint_locator: Mapping[str, Any],
    envelope_verifier: D4EnvelopeVerifierPort | None = None,
    last_clock_lower_utc: str | None = None,
) -> tuple[int, int]:
    """Verify config, head, linked state, checkpoint signatures and epochs BEFORE ``install_installation``."""
    verifier = Ed25519D4Verifier() if envelope_verifier is None else envelope_verifier
    if not isinstance(store, CellObjectStorePort) or not isinstance(verifier, D4EnvelopeVerifierPort):
        raise VerifiedAdminError("verified_d4_admin: store and envelope_verifier ports required")
    if last_clock_lower_utc is not None:
        try:
            timestamp(last_clock_lower_utc)
        except ValueError:
            raise VerifiedAdminError("verified_d4_admin: invalid last_clock_lower_utc timestamp") from None
    cfg, profiles = _load_verified_config(pins, config_bytes)
    head_loc, head_obj, state_obj, _reg_obj = _verify_head_and_state(
        store, head_locator, config=cfg, profiles=profiles, verifier=verifier
    )
    ckpt_loc, ckpt_obj = _load_and_verify_d4_object(
        store, checkpoint_locator, expected_schema=CHECKPOINT,
        profile_key="anti_rollback_checkpoint_profile", config=cfg, verifier=verifier,
    )
    if _extract_epoch(head_obj, "epoch", minimum=1) == 1 and (
        head_obj.get("predecessor_head_locator") is not None
        or head_obj.get("predecessor_head_digest") is not None
        or state_obj.get("predecessor_state_locator") is not None
    ):
        raise VerifiedAdminError("verified_d4_admin: epoch-1 head/state requires null predecessors")
    head_epoch, floor_epoch, floor_digest = _verify_install_floor(
        store, head_loc, head_obj, ckpt_obj, config=cfg, profiles=profiles, verifier=verifier
    )
    install_installation(
        connection, pins=pins, config_bytes=config_bytes, head_locator=head_loc.to_dict(),
        key_head_epoch=head_epoch, checkpoint_locator=ckpt_loc.to_dict(),
        floor_epoch=floor_epoch, floor_head_digest=floor_digest, last_clock_lower_utc=last_clock_lower_utc,
    )
    return head_epoch, floor_epoch


def _check_publish_chain(
    old_loc: ArtifactLocator,
    old_obj: Mapping[str, Any],
    old_state: Mapping[str, Any],
    old_reg: Mapping[str, Any],
    new_loc: ArtifactLocator,
    new_obj: Mapping[str, Any],
    new_state: Mapping[str, Any],
    new_reg: Mapping[str, Any],
    ckpt_obj: Mapping[str, Any],
) -> int:
    old_ep = _extract_epoch(old_obj, "epoch", minimum=1)
    new_ep = _extract_epoch(new_obj, "epoch", minimum=1)
    ckpt_ep = _extract_epoch(ckpt_obj, "highest_seen_epoch", minimum=1)
    if new_ep != old_ep + 1 or old_loc == new_loc:
        raise VerifiedAdminError("verified_d4_admin: new key head must advance epoch strictly by +1")
    if new_obj.get("predecessor_head_locator") != old_loc.to_dict() or new_obj.get("predecessor_head_digest") != old_loc.content_digest:
        raise VerifiedAdminError("verified_d4_admin: predecessor head linkage mismatch")
    if new_state.get("predecessor_state_locator") != old_obj.get("current_state_locator"):
        raise VerifiedAdminError("verified_d4_admin: predecessor state linkage mismatch")
    if old_reg["epoch"] > new_reg["epoch"] or (old_reg["epoch"] == new_reg["epoch"] and old_state["registry_locator"] != new_state["registry_locator"]):
        raise VerifiedAdminError("verified_d4_admin: registry epoch regressed or forked")
    if timestamp(new_obj["issued_at_utc"]) < timestamp(old_obj["issued_at_utc"]):
        raise VerifiedAdminError("verified_d4_admin: key head issuance time regressed")
    if ckpt_ep != new_ep or ckpt_obj.get("head_digest") != new_loc.content_digest:
        raise VerifiedAdminError("verified_d4_admin: checkpoint must bind published head epoch and digest")
    return new_ep


def verified_publish_key_state(
    connection: Connection,
    *,
    pins: B2InstallationPins,
    config_bytes: bytes,
    store: CellObjectStorePort,
    expected_head_locator: Mapping[str, Any],
    new_head_locator: Mapping[str, Any],
    new_checkpoint_locator: Mapping[str, Any],
    envelope_verifier: D4EnvelopeVerifierPort | None = None,
) -> bool:
    """Verify old/new heads, states, registries, checkpoint and contiguous chain BEFORE ``publish_key_state``."""
    verifier = Ed25519D4Verifier() if envelope_verifier is None else envelope_verifier
    if not isinstance(store, CellObjectStorePort) or not isinstance(verifier, D4EnvelopeVerifierPort):
        raise VerifiedAdminError("verified_d4_admin: store and envelope_verifier ports required")
    cfg, profiles = _load_verified_config(pins, config_bytes)
    old_loc, old_obj, old_state, old_reg = _verify_head_and_state(
        store, expected_head_locator, config=cfg, profiles=profiles, verifier=verifier
    )
    new_loc, new_obj, new_state, new_reg = _verify_head_and_state(
        store, new_head_locator, config=cfg, profiles=profiles, verifier=verifier
    )
    ckpt_loc, ckpt_obj = _load_and_verify_d4_object(
        store, new_checkpoint_locator, expected_schema=CHECKPOINT,
        profile_key="anti_rollback_checkpoint_profile", config=cfg, verifier=verifier,
    )
    new_ep = _check_publish_chain(old_loc, old_obj, old_state, old_reg, new_loc, new_obj, new_state, new_reg, ckpt_obj)
    return publish_key_state(
        connection, pins=pins, expected_head_locator=old_loc.to_dict(),
        new_head_locator=new_loc.to_dict(), new_head_epoch=new_ep, new_checkpoint_locator=ckpt_loc.to_dict(),
    )
