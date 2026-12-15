"""Operational readiness helpers outside the ``smart_ads`` wheel (NON-PRODUCTION, ``effect_authorized: false``)."""
from __future__ import annotations

from tools.readiness_ops.authenticated_clock import (
    AuthenticatedClockError,
    SignedHttpClockAdapter,
    SignedHttpClockConfig,
    compute_clock_attestation_id,
)
from tools.readiness_ops.cert7b_cli import (
    build_and_verify_7b_record,
    build_gate3_selection_draft,
    main as cert7b_main,
)
from tools.readiness_ops.meta_reference_harness import (
    MetaReferenceConfig,
    MetaReferenceHarness,
)
from tools.readiness_ops.pipeboard_transport import (
    BearerCredentialPort,
    PipeboardHttpTransport,
    PipeboardHttpTransportFactory,
    PipeboardTransportConfig,
    ZeroizableCredentialHandle,
)
from tools.readiness_ops.verified_d4_admin import (
    CallableD4Verifier,
    D4EnvelopeVerifierPort,
    Ed25519D4Verifier,
    VerifiedAdminError,
    verified_install_installation,
    verified_publish_key_state,
)

__all__ = [
    "AuthenticatedClockError",
    "BearerCredentialPort",
    "CallableD4Verifier",
    "D4EnvelopeVerifierPort",
    "Ed25519D4Verifier",
    "MetaReferenceConfig",
    "MetaReferenceHarness",
    "PipeboardHttpTransport",
    "PipeboardHttpTransportFactory",
    "PipeboardTransportConfig",
    "SignedHttpClockAdapter",
    "SignedHttpClockConfig",
    "VerifiedAdminError",
    "ZeroizableCredentialHandle",
    "build_and_verify_7b_record",
    "build_gate3_selection_draft",
    "cert7b_main",
    "compute_clock_attestation_id",
    "verified_install_installation",
    "verified_publish_key_state",
]
