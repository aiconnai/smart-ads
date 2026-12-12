"""Seal a P1 envelope through an optional ``EnvelopeSignerPort`` (NON-PRODUCTION helper).

With a signer the envelope is signed/stored and re-parsed with ``require_signed=True``; the signed
payload must equal the unsigned envelope outside ``integrity`` and the returned locator must be the
canonical-bytes locator. Without a signer the unsigned envelope is addressed locally, mirroring
``smart_ads.application.admission``/``collection``.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, TypeVar

from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs
from smart_ads.ports.cell_runtime import EnvelopeSignerPort

from tools.provider_runtime.ports import SealingError

_E = TypeVar("_E")


def seal_envelope(envelope: _E, *, signer: EnvelopeSignerPort | None) -> tuple[_E, ArtifactLocator, bytes]:
    """Return ``(sealed_envelope, locator, canonical_bytes)`` for a P1 envelope instance."""
    cls: Any = type(envelope)
    if signer is None:
        canonical = canonicalize_jcs(envelope.to_dict())  # type: ignore[attr-defined]
        return envelope, ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonical), canonical
    out = signer.sign_and_store(
        envelope.to_dict(),  # type: ignore[attr-defined]
        domain_prefix=ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA],
    )
    if not isinstance(out, tuple) or len(out) != 2:
        raise SealingError("sealing: signer must return (signed_dict, ArtifactLocator)")
    signed_dict, locator = out
    signed = cls.from_dict(signed_dict, require_signed=True)
    if replace(signed, integrity=None) != envelope:
        raise SealingError("sealing: signer mutated payload outside integrity")
    canonical = canonicalize_jcs(signed.to_dict())
    if locator != ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonical):
        raise SealingError("sealing: signer locator inconsistent with signed envelope")
    return signed, locator, canonical


__all__ = ["seal_envelope"]
