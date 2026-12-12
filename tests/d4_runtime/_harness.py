"""Backend-neutral harness: the same world, pins and clock run against every backend.

Backends: `local` (existing LocalFileProtectedRuntime), `pg-fake` (adapter over the in-memory
SQL model) and `pg-real` (adapter over a disposable PostgreSQL, opt-in).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tests.d4_runtime._fake_pg import FakeServer
from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    build_ephemeral_b2_world,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
    sign_and_put,
)
from tools.d4_runtime import PostgresProtectedRuntime, admin
from tools.governance import decomposition as dec
from tools.governance.decomposition_local_runtime import (
    B2InstallationPins,
    LocalFileProtectedRuntime,
    init_local_d4_runtime,
)
from tools.governance.decomposition_runtime import MANIFEST, ClockInterval, Floor
from tools.governance.jcs import canonicalize

NOW = ClockInterval(DEFAULT_NOW, DEFAULT_NOW)


def constant_clock(interval: ClockInterval = NOW) -> Callable[[], ClockInterval]:
    return make_sequence_clock_provider([interval])


@dataclass
class Harness:
    backend: str
    world: dict[str, Any]
    pins: B2InstallationPins
    config_bytes: bytes
    head_locator: dict[str, Any]
    checkpoint_locator: dict[str, Any]
    factory: Callable[[Callable[[], ClockInterval]], Any]
    server: FakeServer | None = None
    connect_runtime: Callable[[], Any] | None = None
    connect_admin: Callable[[], Any] | None = None

    def runtime(self, clock: Callable[[], ClockInterval] | None = None) -> Any:
        return self.factory(clock or constant_clock())

    @property
    def head_digest(self) -> str:
        return self.head_locator["content_digest"]

    def floor(self) -> Floor:
        return self.runtime().read_checkpoint(self.pins.checkpoint_register)[1]

    def cas(self, runtime: Any, expected: Floor, new: Floor, head: dict[str, Any] | None = None) -> bool:
        return runtime.compare_and_swap(
            self.pins.checkpoint_register, expected, new, self.pins.head_register,
            self.head_locator if head is None else head,
        )


def _install_pg(world: dict[str, Any], connection: Any, config_bytes: bytes) -> None:
    admin.install_installation(
        connection, pins=world["pins"], config_bytes=config_bytes,
        head_locator=world["head"][1], key_head_epoch=world["head"][0]["epoch"],
        checkpoint_locator=world["checkpoint"][1], floor_epoch=0, floor_head_digest=None,
        last_clock_lower_utc=DEFAULT_NOW,
    )
    connection.close()


def build_harness(backend: str, tmp_path: Path, pg: Any = None) -> Harness:
    """Provision one backend with an epoch-0 floor (`v:1`) and head epoch 1."""
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    pins, config_bytes = world["pins"], canonicalize(world["config"])
    common = dict(
        backend=backend, world=world, pins=pins, config_bytes=config_bytes,
        head_locator=world["head"][1], checkpoint_locator=world["checkpoint"][1],
    )
    if backend == "local":
        rt_dir = tmp_path / "runtime-state"
        init_local_d4_runtime(
            runtime_state_dir=rt_dir, store=world["store"], pins=pins, config=world["config"],
            adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1],
            head_locator=world["head"][1], clock_provider=constant_clock(), pre_bootstrap_floor=True,
        )
        return Harness(factory=lambda clock: LocalFileProtectedRuntime(rt_dir, pins, clock_provider=clock), **common)
    if backend == "pg-fake":
        server = FakeServer()
        _install_pg(world, server.connect(), config_bytes)
        return Harness(
            factory=lambda clock: PostgresProtectedRuntime(server.connect, pins, clock_provider=clock),
            server=server, connect_runtime=server.connect, connect_admin=server.connect, **common,
        )
    admin_connect = lambda: pg.connect("smart_ads_d4_admin")  # noqa: E731
    runtime_connect = lambda: pg.connect("smart_ads_d4_runtime")  # noqa: E731
    _install_pg(world, admin_connect(), config_bytes)
    return Harness(
        factory=lambda clock: PostgresProtectedRuntime(runtime_connect, pins, clock_provider=clock),
        connect_runtime=runtime_connect, connect_admin=admin_connect, **common,
    )


def build_manifest(world: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    """Signed genesis manifest over the sample source (mirrors the existing local-runtime test)."""
    source, entries = make_sample_source_and_entries()
    inventory = dec.resolve_inventory(source)
    payload = dec.build_candidate(source, inventory, entries, DEFAULT_ISSUED)["payload"]
    unsigned = dict(payload, **{"$schema": MANIFEST})
    unsigned["manifest_digest"] = dec.manifest_digest(unsigned)
    unsigned["integrity"] = {"key_id": world["owner_key"][2], "key_registry_snapshot_locator": world["registry"][1]}
    _, locator = sign_and_put(
        world["store"], unsigned, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0]
    )
    return source, locator
