"""Deterministic in-memory/file-backed fakes for the live lifecycle tests. No network, no env vars."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.provider import AdmittedProviderCall, ProviderObservationBatch

from tools.provider_runtime.ports import AuthorityHead

SECRET = "TOKEN-SECRET-9f8e7d6c5b4a"  # synthetic marker; never a real credential


def log_line(path: str | None, text: str) -> None:
    """Append one durable line so counters survive ``os._exit`` and span processes."""
    if path is None:
        return
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (text + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def count_lines(path: str | None, text: str) -> int:
    if path is None or not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as handle:
        return sum(1 for line in handle if line.strip() == text)


class ScriptedClock:
    """ClockAttestationPort returning successive states; the last one repeats."""

    def __init__(self, *states: Any) -> None:
        self._states = list(states)
        self.calls = 0

    def get_authenticated_clock(self) -> Any:
        state = self._states[min(self.calls, len(self._states) - 1)]
        self.calls += 1
        if isinstance(state, Exception):
            raise state
        return state


class ScriptedSelection:
    """Gate3SelectionResolverPort: successive results (states or exceptions); last repeats."""

    def __init__(self, *results: Any) -> None:
        self._results = list(results)
        self.calls: list[tuple[ArtifactLocator, str, bool]] = []

    def resolve_current_selection(
        self, *, selection_locator: ArtifactLocator, expected_role: str, recheck_keys: bool
    ) -> Any:
        self.calls.append((selection_locator, expected_role, recheck_keys))
        item = self._results[min(len(self.calls) - 1, len(self._results) - 1)]
        if isinstance(item, Exception):
            raise item
        return item


class ScriptedAuthority:
    """AuthorityHeadPort: successive heads (or exceptions); last repeats."""

    def __init__(self, *heads: AuthorityHead | Exception) -> None:
        self._heads = list(heads)
        self.calls = 0

    def observe_authority_head(self) -> Any:
        item = self._heads[min(self.calls, len(self._heads) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


class FakeCredential:
    """Credential handle holding a synthetic secret until zeroized."""

    def __init__(self) -> None:
        self.secret: str | None = SECRET
        self.zeroized = False

    def zeroize(self) -> None:
        self.secret = None
        self.zeroized = True

    def __repr__(self) -> str:
        return "FakeCredential(<redacted>)"


class FakeCredentials:
    """CredentialMaterializerPort; ``fail`` makes materialization raise with the secret in the text."""

    def __init__(self, *, fail: bool = False, log_path: str | None = None) -> None:
        self.fail = fail
        self.lookups = 0
        self.issued: list[FakeCredential] = []
        self._log = log_path

    def materialize(self, *, tenant_ref: str, binding_ref: str, account_ref: str) -> FakeCredential:
        self.lookups += 1
        log_line(self._log, "credential")
        if self.fail:
            raise RuntimeError(f"vault unavailable for {SECRET}")
        credential = FakeCredential()
        self.issued.append(credential)
        return credential


class FakeTransport:
    """One-shot transport fake; ``mode`` selects the scripted outcome. Never opens a socket."""

    def __init__(self, factory: FakeTransportFactory, credential: Any) -> None:
        self._factory = factory
        self._credential = credential
        self.closed = False

    def fetch(self, call: AdmittedProviderCall, *, deadline_seconds: int) -> Any:
        factory = self._factory
        factory.fetches += 1
        factory.deadlines.append(deadline_seconds)
        factory.saw_secret = getattr(self._credential, "secret", None) == SECRET
        log_line(factory.log_path, "dispatch")
        if factory.mode == "raise_on_fetch":
            raise RuntimeError(f"connection reset while sending {SECRET}")
        if factory.mode == "bad_batch":
            return {"not": "a batch"}
        if factory.mode == "network_down":
            return factory.network_down_batch
        return factory.batch

    def close(self) -> None:
        self.closed = True
        self._factory.closes += 1


@dataclass
class FakeTransportFactory:
    """TransportFactoryPort that records build/fetch/close counts (file-backed when log_path set)."""

    batch: ProviderObservationBatch
    mode: str = "ok"
    log_path: str | None = None
    network_down_batch: ProviderObservationBatch | None = None
    builds: int = 0
    fetches: int = 0
    closes: int = 0
    saw_secret: bool = False
    deadlines: list[int] = field(default_factory=list)

    def build_transport(self, credential: Any) -> FakeTransport:
        self.builds += 1
        log_line(self.log_path, "build")
        if self.mode == "raise_on_build":
            raise RuntimeError(f"cannot build transport with {SECRET}")
        return FakeTransport(self, credential)


class StaticBundles:
    """AdmittedCallResolverPort over a fixed set of bundles keyed by locator."""

    def __init__(self, *bundles: Any) -> None:
        self._by_locator = {bundle.locator: bundle for bundle in bundles}

    def resolve_admitted(self, locator: ArtifactLocator) -> Any:
        try:
            return self._by_locator[locator]
        except KeyError:
            raise ClosedValidationError("unknown admitted collection") from None


class StaticAuthorizations:
    """AuthorizationResolverPort returning a fixed receipt per call side."""

    def __init__(self, **by_side: AuthorizationReceipt) -> None:
        self._by_side = by_side

    def resolve_authorization(
        self, *, admitted_collection_locator: ArtifactLocator, call_side: str
    ) -> AuthorizationReceipt:
        return self._by_side[call_side]
