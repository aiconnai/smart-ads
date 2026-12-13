"""Non-production GOV1 admission with the installed PostgreSQL D4 adapter.

Called by the trusted installer, never from MCP or a candidate summary. The
installer supplies independent release pins, authenticated time (via runtime),
the immutable store and the isolated wheel runner. No keys or issuer here.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from tools.d4_runtime import PostgresProtectedRuntime
from tools.governance import gov1_7a_certification as cert7a, gov1_7a_negative, gov1_7a_runner
from tools.governance.decomposition_runtime import load_object
from tools.governance.gov1_convergence import (
    CERTIFICATION_7A_SCHEMA, GOV1_CONVERGENCE_SCHEMA, Gov1AdmissionVerifier,
)
from tools.governance.gov1_d4_helpers import (
    Gov1InstallationPins, _git_oid_str, _read_nonempty_regular_file, _sha256_str, _strict_str,
)
from tools.governance.gov1_wheel import (
    IsolatedWheelProbeRunner, WHEEL_BOUNDARY_REPORT_SCHEMA, WHEEL_BUILD_PROVENANCE_SCHEMA,
)
from tools.governance.locator import Store, digest, validate_locator


@dataclass(frozen=True)
class Gov1Release:
    """Out-of-band pins for one build and its exact pair of signed envelopes."""

    source_commit_sha: str
    build_run_id: str
    wheel_digest: str
    certification_7a_record_locator: Mapping[str, str]
    gov1_convergence_record_locator: Mapping[str, str]

    def __post_init__(self) -> None:
        _git_oid_str(self.source_commit_sha, "source_commit_sha")
        _strict_str(self.build_run_id, "build_run_id")
        _sha256_str(self.wheel_digest, "wheel_digest")
        for field, schema in (
            ("certification_7a_record_locator", CERTIFICATION_7A_SCHEMA),
            ("gov1_convergence_record_locator", GOV1_CONVERGENCE_SCHEMA),
        ):
            value = getattr(self, field)
            if not isinstance(value, Mapping):
                raise ValueError(f"{field} must be a locator")
            locator = dict(value)
            validate_locator(locator, schema)
            # Locator values are strings. Detach and freeze both installer pins.
            object.__setattr__(self, field, MappingProxyType(locator))


def _installation_pins(
    runtime: PostgresProtectedRuntime, expected: Gov1InstallationPins,
) -> Gov1InstallationPins:
    if type(runtime) is not PostgresProtectedRuntime:
        raise ValueError("GOV1 requires an installed PostgreSQL D4 runtime")
    pins = runtime.pins
    if pins.allow_synthetic_dispositions or pins.pinned_run_context_locator is None:
        raise ValueError("GOV1 requires non-synthetic pins and an explicit run context")
    if pins.installation_authority == "ephemeral-etapa11-installation":
        raise ValueError("ephemeral OCI authority is not an installation")
    if type(expected) is not Gov1InstallationPins:
        raise ValueError("GOV1 requires independent installation pins")
    expected = replace(expected)  # revalidate and detach the nested installation locators
    for field in fields(expected):
        if getattr(pins, field.name) != getattr(expected, field.name):
            raise ValueError(f"GOV1 installation pin mismatch: {field.name}")
    return expected


def admit_gov1_release(
    *, runtime: PostgresProtectedRuntime, installation_pins: Gov1InstallationPins,
    release: Gov1Release, store: Store, adr: bytes,
    inventory_locator: dict[str, Any], repo_root: Path, wheel_path: Path, corpus_path: Path,
    seccomp_profile: dict[str, Any], probe_runner: IsolatedWheelProbeRunner,
    legacy_repo: Path | None = None, legacy_blobs_dir: Path | None = None,
) -> dict[str, Any]:
    """Replay a signed pair and advance the protected floor only via Gov1AdmissionVerifier.

    Selecting the pair and checking build pins must happen before the verifier's
    CAS. Any post-CAS error requires readback, never automatic reissuance.
    """
    pins = _installation_pins(runtime, installation_pins)
    if type(release) is not Gov1Release:
        raise ValueError("independent GOV1 release pins required")
    loc = dict(release.gov1_convergence_record_locator)
    # Bind the initial comparison to the same canonical envelope the verifier reloads.
    conv = load_object(store, loc, GOV1_CONVERGENCE_SCHEMA)
    for field in ("source_commit_sha", "build_run_id", "wheel_digest", "certification_7a_record_locator"):
        if conv.get(field) != getattr(release, field):
            raise ValueError(f"GOV1 release pin mismatch: {field}")
    if conv.get("migration_run_context_locator") != pins.pinned_run_context_locator:
        raise ValueError("GOV1 run context pin mismatch")
    boundary = load_object(store, conv.get("wheel_boundary_report_locator"), WHEEL_BOUNDARY_REPORT_SCHEMA)
    provenance = load_object(store, boundary.get("wheel_build_provenance_locator"), WHEEL_BUILD_PROVENANCE_SCHEMA)
    _, wheel = _read_nonempty_regular_file(wheel_path, "wheel")
    if digest(wheel) != release.wheel_digest:
        raise ValueError("GOV1 wheel bytes disagree with release pin")
    _, corpus = _read_nonempty_regular_file(corpus_path, "corpus")
    git_blobs = cert7a.resolve_7a_smart_ads_git_blobs(repo_root, release.source_commit_sha)
    legacy = gov1_7a_runner.resolve_pinned_pipeboard_d26_blobs(
        legacy_repo=legacy_repo, legacy_blobs_dir=legacy_blobs_dir,
    )
    replay = cert7a.SevenAConstituentVerifier(
        wheel_bytes=wheel, corpus_bytes=corpus,
        stripped_provenance_payload=gov1_7a_negative.extract_provenance_payload(provenance),
        resolved_git_blobs=git_blobs, resolved_d26_blobs=legacy,
    )
    verifier = Gov1AdmissionVerifier(
        runtime, pins, store, adr, inventory_locator=inventory_locator, pr3_verifier=replay,
        isolated_probe_runner=probe_runner, corpus_path=corpus_path,
        legacy_repo=legacy_repo, legacy_blobs_dir=legacy_blobs_dir,
    )
    receipt = verifier.verify_artifact(loc, seccomp_profile=seccomp_profile, wheel_path=wheel_path, repo_root=repo_root)
    return {**receipt, "authority_mode": runtime.AUTHORITY_MODE}
