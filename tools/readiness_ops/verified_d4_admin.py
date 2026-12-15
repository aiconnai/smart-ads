"""Signature- and digest-verifying wrapper around ``tools.d4_runtime.admin`` (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.storage import CellObjectStorePort
from tools.d4_runtime.admin import install_installation, publish_key_state
from tools.d4_runtime.registers import Connection
from tools.governance.p1 import verify_historical_signer
from tools.governance.decomposition_d4_builders import (
    B2InstallationPins,
    D4_ANCHOR_ACTIONS,
    D4_CLI_P1_DOMAIN_PREFIXES,
    validate_config_against_pins,
    verify_d4_bootstrap_envelope,
)
from tools.governance.decomposition_governance import REPO_ROOT
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, REGISTRY, STATE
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
                loc = ArtifactLocator.from_dict(reg_loc, expected_type=REGISTRY)
                reg_obj = store.get_json_artifact(loc)
                verify_historical_signer(
                    dict(envelope),
                    reg_obj,
                    D4_CLI_P1_DOMAIN_PREFIXES[schema],
                    _ACTION_BY_SCHEMA[schema],
                    str(envelope["issued_at_utc"]),
                    required_role="trust_anchor",
                )
        except ClosedValidationError:
            raise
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
) -> dict[str, Any]:
    if not isinstance(pins, B2InstallationPins) or type(config_bytes) is not bytes:
        raise VerifiedAdminError("verified_d4_admin: invalid pins or config_bytes")
    resolved_adr = _resolve_adr_bytes(adr_bytes)
    try:
        cfg, _profiles = validate_config_against_pins(config_bytes, pins, resolved_adr)
        verify_d4_bootstrap_envelope(cfg, adr_bytes=resolved_adr)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        raise VerifiedAdminError(f"verified_d4_admin: {exc}") from None
    return cfg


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


def _verify_head_and_state(
    store: CellObjectStorePort,
    raw_head_locator: Mapping[str, Any],
    *,
    config: Mapping[str, Any],
    verifier: D4EnvelopeVerifierPort,
) -> tuple[ArtifactLocator, dict[str, Any], ArtifactLocator, dict[str, Any]]:
    head_loc, head_obj = _load_and_verify_d4_object(
        store, raw_head_locator, expected_schema=HEAD, profile_key="", config=config, verifier=verifier
    )
    state_loc, state_obj = _load_and_verify_d4_object(
        store, head_obj.get("current_state_locator") or {}, expected_schema=STATE, profile_key="", config=config, verifier=verifier
    )
    if state_loc.content_digest != head_obj.get("current_state_digest"):
        raise VerifiedAdminError("verified_d4_admin: head current_state_digest mismatch")
    if _extract_epoch(state_obj, "epoch", minimum=1) != _extract_epoch(head_obj, "epoch", minimum=1):
        raise VerifiedAdminError("verified_d4_admin: head/state epoch mismatch")
    return head_loc, head_obj, state_loc, state_obj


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
    cfg = _load_verified_config(pins, config_bytes)
    head_loc, head_obj, _state_loc, _state_obj = _verify_head_and_state(
        store, head_locator, config=cfg, verifier=verifier
    )
    ckpt_loc, ckpt_obj = _load_and_verify_d4_object(
        store, checkpoint_locator, expected_schema=CHECKPOINT,
        profile_key="anti_rollback_checkpoint_profile", config=cfg, verifier=verifier,
    )
    head_epoch = _extract_epoch(head_obj, "epoch", minimum=1)
    floor_epoch = _extract_epoch(ckpt_obj, "highest_seen_epoch", minimum=0)
    floor_digest = ckpt_obj.get("head_digest")
    if floor_epoch == 0:
        if floor_digest is not None:
            raise VerifiedAdminError("verified_d4_admin: epoch-0 checkpoint requires null head_digest")
    elif floor_epoch > head_epoch or floor_digest is None or (floor_epoch == head_epoch and floor_digest != head_loc.content_digest):
        raise VerifiedAdminError("verified_d4_admin: checkpoint floor disagrees with initial head")
    install_installation(
        connection, pins=pins, config_bytes=config_bytes, head_locator=head_loc.to_dict(),
        key_head_epoch=head_epoch, checkpoint_locator=ckpt_loc.to_dict(),
        floor_epoch=floor_epoch, floor_head_digest=floor_digest, last_clock_lower_utc=last_clock_lower_utc,
    )
    return head_epoch, floor_epoch


def _check_publish_chain(
    old_loc: ArtifactLocator,
    old_obj: Mapping[str, Any],
    new_loc: ArtifactLocator,
    new_obj: Mapping[str, Any],
    new_state_obj: Mapping[str, Any],
    ckpt_obj: Mapping[str, Any],
) -> int:
    old_ep = _extract_epoch(old_obj, "epoch", minimum=1)
    new_ep = _extract_epoch(new_obj, "epoch", minimum=1)
    ckpt_ep = _extract_epoch(ckpt_obj, "highest_seen_epoch", minimum=1)
    if new_ep <= old_ep or old_loc == new_loc:
        raise VerifiedAdminError("verified_d4_admin: new key head must strictly advance epoch and digest")
    if new_obj.get("predecessor_head_locator") != old_loc.to_dict() or new_obj.get("predecessor_head_digest") != old_loc.content_digest:
        raise VerifiedAdminError("verified_d4_admin: predecessor head linkage mismatch")
    if new_state_obj.get("predecessor_state_locator") != old_obj.get("current_state_locator"):
        raise VerifiedAdminError("verified_d4_admin: predecessor state linkage mismatch")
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
    """Verify old/new heads, states, checkpoint signatures and chain BEFORE ``publish_key_state``."""
    verifier = Ed25519D4Verifier() if envelope_verifier is None else envelope_verifier
    if not isinstance(store, CellObjectStorePort) or not isinstance(verifier, D4EnvelopeVerifierPort):
        raise VerifiedAdminError("verified_d4_admin: store and envelope_verifier ports required")
    cfg = _load_verified_config(pins, config_bytes)
    old_loc, old_obj, _os, _oso = _verify_head_and_state(store, expected_head_locator, config=cfg, verifier=verifier)
    new_loc, new_obj, _ns, new_state_obj = _verify_head_and_state(store, new_head_locator, config=cfg, verifier=verifier)
    ckpt_loc, ckpt_obj = _load_and_verify_d4_object(
        store, new_checkpoint_locator, expected_schema=CHECKPOINT,
        profile_key="anti_rollback_checkpoint_profile", config=cfg, verifier=verifier,
    )
    new_ep = _check_publish_chain(old_loc, old_obj, new_loc, new_obj, new_state_obj, ckpt_obj)
    return publish_key_state(
        connection, pins=pins, expected_head_locator=old_loc.to_dict(),
        new_head_locator=new_loc.to_dict(), new_head_epoch=new_ep, new_checkpoint_locator=ckpt_loc.to_dict(),
    )
