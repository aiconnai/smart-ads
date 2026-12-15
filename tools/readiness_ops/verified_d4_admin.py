"""Signature- and digest-verifying wrapper around ``tools.d4_runtime.admin`` (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Protocol, runtime_checkable

from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.storage import CellObjectStorePort
from tools.d4_runtime.admin import install_installation, publish_key_state
from tools.d4_runtime.registers import Connection
from tools.governance.decomposition_d4_builders import B2InstallationPins
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD
from tools.governance.jcs import loads_strict
from tools.governance.locator import digest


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


def _load_verified_config(pins: B2InstallationPins, config_bytes: bytes) -> dict[str, Any]:
    if not isinstance(pins, B2InstallationPins) or type(config_bytes) is not bytes:
        raise VerifiedAdminError("verified_d4_admin: invalid pins or config_bytes")
    if digest(config_bytes) != pins.configuration_digest:
        raise VerifiedAdminError("verified_d4_admin: configuration_digest mismatch")
    try:
        cfg = loads_strict(config_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise VerifiedAdminError("verified_d4_admin: malformed config JSON") from None
    if not isinstance(cfg, dict) or cfg.get("$schema") != "smart_ads/cell_trust_anchor_config/v1":
        raise VerifiedAdminError("verified_d4_admin: unexpected trust anchor config schema")
    for key, expected in (
        ("cell_id", pins.cell_id),
        ("head_register", pins.head_register),
        ("checkpoint_register", pins.checkpoint_register),
        ("installation_authority", pins.installation_authority),
    ):
        if cfg.get(key) != expected:
            raise VerifiedAdminError(f"verified_d4_admin: config.{key} disagrees with pins")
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


def verified_install_installation(
    connection: Connection,
    *,
    pins: B2InstallationPins,
    config_bytes: bytes,
    store: CellObjectStorePort,
    head_locator: Mapping[str, Any],
    checkpoint_locator: Mapping[str, Any],
    envelope_verifier: D4EnvelopeVerifierPort,
    last_clock_lower_utc: str | None = None,
) -> tuple[int, int]:
    """Verify config digest, head/checkpoint signatures and epoch binding BEFORE ``install_installation``."""
    if not isinstance(store, CellObjectStorePort) or not isinstance(envelope_verifier, D4EnvelopeVerifierPort):
        raise VerifiedAdminError("verified_d4_admin: store and envelope_verifier ports required")
    cfg = _load_verified_config(pins, config_bytes)
    head_loc, head_obj = _load_and_verify_d4_object(
        store, head_locator, expected_schema=HEAD, profile_key="", config=cfg, verifier=envelope_verifier
    )
    ckpt_loc, ckpt_obj = _load_and_verify_d4_object(
        store,
        checkpoint_locator,
        expected_schema=CHECKPOINT,
        profile_key="anti_rollback_checkpoint_profile",
        config=cfg,
        verifier=envelope_verifier,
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
        connection,
        pins=pins,
        config_bytes=config_bytes,
        head_locator=head_loc.to_dict(),
        key_head_epoch=head_epoch,
        checkpoint_locator=ckpt_loc.to_dict(),
        floor_epoch=floor_epoch,
        floor_head_digest=floor_digest,
        last_clock_lower_utc=last_clock_lower_utc,
    )
    return head_epoch, floor_epoch


def verified_publish_key_state(
    connection: Connection,
    *,
    pins: B2InstallationPins,
    config_bytes: bytes,
    store: CellObjectStorePort,
    expected_head_locator: Mapping[str, Any],
    new_head_locator: Mapping[str, Any],
    new_checkpoint_locator: Mapping[str, Any],
    envelope_verifier: D4EnvelopeVerifierPort,
) -> bool:
    """Verify old head, new head, new checkpoint signatures, and monotonic advance BEFORE ``publish_key_state``."""
    if not isinstance(store, CellObjectStorePort) or not isinstance(envelope_verifier, D4EnvelopeVerifierPort):
        raise VerifiedAdminError("verified_d4_admin: store and envelope_verifier ports required")
    cfg = _load_verified_config(pins, config_bytes)
    old_loc, old_obj = _load_and_verify_d4_object(
        store, expected_head_locator, expected_schema=HEAD, profile_key="", config=cfg, verifier=envelope_verifier
    )
    new_loc, new_obj = _load_and_verify_d4_object(
        store, new_head_locator, expected_schema=HEAD, profile_key="", config=cfg, verifier=envelope_verifier
    )
    ckpt_loc, ckpt_obj = _load_and_verify_d4_object(
        store,
        new_checkpoint_locator,
        expected_schema=CHECKPOINT,
        profile_key="anti_rollback_checkpoint_profile",
        config=cfg,
        verifier=envelope_verifier,
    )
    old_ep = _extract_epoch(old_obj, "epoch", minimum=1)
    new_ep = _extract_epoch(new_obj, "epoch", minimum=1)
    ckpt_ep = _extract_epoch(ckpt_obj, "highest_seen_epoch", minimum=1)
    if new_ep <= old_ep or old_loc == new_loc:
        raise VerifiedAdminError("verified_d4_admin: new key head must strictly advance epoch and digest")
    if ckpt_ep != new_ep or ckpt_obj.get("head_digest") != new_loc.content_digest:
        raise VerifiedAdminError("verified_d4_admin: checkpoint must bind published head epoch and digest")
    return publish_key_state(
        connection,
        pins=pins,
        expected_head_locator=old_loc.to_dict(),
        new_head_locator=new_loc.to_dict(),
        new_head_epoch=new_ep,
        new_checkpoint_locator=ckpt_loc.to_dict(),
    )


class CallableD4Verifier:
    """Adapter binding a verification callback ``fn(envelope, profile, config, store)``."""

    def __init__(self, fn: Callable[[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], CellObjectStorePort], None]) -> None:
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
