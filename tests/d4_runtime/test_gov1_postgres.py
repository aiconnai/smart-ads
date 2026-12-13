"""Signed 7A → GOV1 → D4 with synthetic keys, a probe double and disposable PostgreSQL."""
from dataclasses import replace

import pytest

from tests.d4_runtime._fake_pg import FakeServer
from tests.governance.test_gov1_convergence import (
    ALT_RUN_CONTEXT_LOCATOR, BUILD_RUN_ID, REPO_ROOT, Gov1D4World, baseline_artifacts, synthetic_gov1_keys,
)
from tests.governance.test_gov1_etapa11_d4 import _build_signed_conv_in_world
from tools.d4_runtime import PostgresProtectedRuntime, ProtectedRuntimeError, RuntimeUnavailableError, admin
from tools.governance import p1
from tools.governance.decomposition_d4_builders import B2InstallationPins
from tools.governance.decomposition_runtime import ClockInterval, Floor
from tools.governance.gov1_postgres import Gov1Release, admit_gov1_release
from tools.governance.locator import digest, make_locator

__all__ = ["baseline_artifacts", "synthetic_gov1_keys"]

EARLIER = ClockInterval("2026-09-07T10:00:19Z", "2026-09-07T10:00:19Z")


def _installed(world, pg=None):
    pins = B2InstallationPins(
        **vars(world.pins), decomposition_head_register="head:decomposition",
        head_service_principal="principal:head", head_service_tenant=world.pins.owner_tenant,
    )
    server = FakeServer()
    connection = server.connect() if pg is None else pg.connect("smart_ads_d4_admin")
    try:
        admin.install_installation(
            connection, pins=pins, config_bytes=world.runtime.configuration_bytes(),
            head_locator=world.head_loc, key_head_epoch=world.objects["head"]["epoch"],
            checkpoint_locator=world.checkpoint_loc, floor_epoch=0, floor_head_digest=None,
        )
    finally:
        connection.close()

    def connect():
        return server.connect() if pg is None else pg.connect("smart_ads_d4_runtime")

    return PostgresProtectedRuntime(connect, pins, clock_provider=world.runtime.authenticated_clock)


def _pair(world):
    base = world.baseline
    _, loc = _build_signed_conv_in_world(world, world.keys, base)
    # Build outputs and publication locators are independent of the envelope read at admission.
    return Gov1Release(base["snapshot"].commit_sha, BUILD_RUN_ID, digest(base["wheel_bytes"]), world.cert7a_loc, loc)


@pytest.fixture(scope="module")
def signed_pair(tmp_path_factory, baseline_artifacts, synthetic_gov1_keys):
    world = Gov1D4World(tmp_path_factory.mktemp("signed_pair"), synthetic_gov1_keys, baseline_artifacts)
    return world, _pair(world)


@pytest.fixture(params=["model", "postgres"])
def installation(request, signed_pair):
    world, release = signed_pair
    runtime = _installed(world, request.getfixturevalue("pg") if request.param == "postgres" else None)
    return world, release, runtime


def _admit(world, release, runtime, **changes):
    base = world.baseline
    kwargs = dict(
        installation_pins=world.pins, store=world.store, adr=world.adr, inventory_locator=world.inventory_loc,
        repo_root=REPO_ROOT, corpus_path=world.corpus_path, wheel_path=base["wheel_path"],
        seccomp_profile=base["seccomp_profile"], probe_runner=world.probe_runner,
        legacy_blobs_dir=world.legacy_blobs_dir,
    )
    return admit_gov1_release(runtime=runtime, release=release, **{**kwargs, **changes})


def _checkpoint(runtime):
    return runtime.read_checkpoint(runtime.pins.checkpoint_register)


def test_admit_exact_pair_only(installation, monkeypatch):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    with monkeypatch.context() as patch:
        patch.setattr(runtime, "compare_and_swap", lambda *args: False)
        with pytest.raises(ValueError, match="protected CAS conflict"):
            _admit(world, release, runtime)
    assert _checkpoint(runtime) == before
    receipt = _admit(world, release, runtime)
    assert receipt["verification_status"] == "VERIFIED"
    assert receipt["authority_mode"] == "postgres_protected_runtime_non_production"
    assert receipt["effect_authorized"] is False
    assert receipt["material"]["payload"]["certification_7a_record_locator"] == world.cert7a_loc
    assert receipt["artifact_locator"] == release.gov1_convergence_record_locator
    assert _checkpoint(runtime) == (world.checkpoint_loc, Floor(1, world.head_loc["content_digest"], "v:2"))


def test_release_pins_detach_input_and_reject_invalid_shapes(signed_pair):
    world, release = signed_pair
    loc = dict(release.gov1_convergence_record_locator)
    pinned = replace(release, gov1_convergence_record_locator=loc)
    loc.clear()
    assert pinned == release
    with pytest.raises(TypeError):
        pinned.certification_7a_record_locator["content_digest"] = digest(b"other")
    for changes in (
        dict(source_commit_sha="HEAD"), dict(build_run_id=" "), dict(wheel_digest="invalid"),
        dict(certification_7a_record_locator=world.neg_loc), dict(gov1_convergence_record_locator=world.cert_cand),
    ):
        with pytest.raises(ValueError):
            replace(release, **changes)


def test_mismatches_never_advance_floor(installation, tmp_path, monkeypatch):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    with pytest.raises(ValueError, match="installed PostgreSQL"):
        _admit(world, release, world.runtime)
    for field, value in (
        ("source_commit_sha", "0" * 40), ("build_run_id", "other-run"), ("wheel_digest", digest(b"other")),
        ("certification_7a_record_locator", make_locator(world.cert7a_loc["artifact_type"], b"another")),
    ):
        with pytest.raises(ValueError, match=f"release pin mismatch: {field}"):
            _admit(world, replace(release, **{field: value}), runtime)
        assert _checkpoint(runtime) == before
    for field, value in (
        ("owner_principal", "principal:other"), ("owner_tenant", "other"), ("cell_id", "other-cell"),
        ("installation_authority", "other-authority"), ("configuration_digest", digest(b"other")),
        ("head_register", "head:other"), ("checkpoint_register", "checkpoint:other"),
        ("pinned_run_context_locator", ALT_RUN_CONTEXT_LOCATOR),
        ("pinned_pre_head_registry_locators", ()),
    ):
        with pytest.raises(ValueError, match=f"installation pin mismatch: {field}"):
            _admit(world, release, runtime, installation_pins=replace(world.pins, **{field: value}))
        assert _checkpoint(runtime) == before
    for changes, message in (
        (dict(allow_synthetic_dispositions=True), "non-synthetic"),
        (dict(pinned_run_context_locator=None), "explicit run context"),
        (dict(installation_authority="ephemeral-etapa11-installation"), "ephemeral OCI"),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(runtime, "pins", replace(runtime.pins, **changes))
            with pytest.raises(ValueError, match=message):
                _admit(world, release, runtime)
        assert _checkpoint(runtime) == before
    wheel = tmp_path / "altered.whl"
    wheel.write_bytes(b"another wheel")
    with pytest.raises(ValueError, match="wheel bytes disagree"):
        _admit(world, release, runtime, wheel_path=wheel)
    assert _checkpoint(runtime) == before


def test_inconsistent_store_cannot_bypass_build_pin(installation, monkeypatch):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    get = world.store.get
    first = True

    def inconsistent_get(locator, expected_type=None):
        nonlocal first
        obj = get(locator, expected_type)
        if first and locator == release.gov1_convergence_record_locator:
            first = False
            obj["build_run_id"] = "another-build"
        return obj

    monkeypatch.setattr(world.store, "get", inconsistent_get)
    with pytest.raises(ValueError, match="locator must address canonical envelope bytes"):
        _admit(world, replace(release, build_run_id="another-build"), runtime)
    assert _checkpoint(runtime) == before


def test_store_cannot_redirect_a_pinned_locator_in_place(installation, monkeypatch):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    get = world.store.get
    actual = release.gov1_convergence_record_locator
    pinned = make_locator(actual["artifact_type"], b"independent record")

    def redirect(locator, expected_type=None):
        if locator == pinned:
            locator.update(actual)
        return get(locator, expected_type)

    monkeypatch.setattr(world.store, "get", redirect)
    with pytest.raises(ValueError, match="locator must address canonical envelope bytes"):
        _admit(world, replace(release, gov1_convergence_record_locator=pinned), runtime)
    assert _checkpoint(runtime) == before


def test_pair_must_match_installed_tenant_and_run_context(installation, monkeypatch):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    for changes, message in (
        (dict(owner_tenant="other"), "signer tenant mismatch"),
        (dict(pinned_run_context_locator=ALT_RUN_CONTEXT_LOCATOR), "run context pin mismatch"),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(runtime, "pins", replace(runtime.pins, **changes))
            with pytest.raises(ValueError, match=message):
                _admit(world, release, runtime, installation_pins=replace(world.pins, **changes))
        assert _checkpoint(runtime) == before


def test_bad_signature_in_either_record_cannot_advance_floor(installation):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    conv = world.store.get(dict(release.gov1_convergence_record_locator))
    wrong_domain = "SMART-ADS:WRONG-DOMAIN:V1\n"
    signer = world.keys["gov1_convergence_verifier"][0]
    bad_conv = p1.sign_envelope(conv, wrong_domain, signer)
    bad_cert = p1.sign_envelope(world.cert7a_env, wrong_domain, world.keys["independent_7a_verifier"][0])
    conv["certification_7a_record_locator"] = world.store.put(bad_cert)
    signed_over_bad_cert = p1.sign_envelope(conv, world.profiles[conv["$schema"]]["domain_prefix"], signer)
    for record in (bad_conv, signed_over_bad_cert):
        invalid = replace(
            release, certification_7a_record_locator=record["certification_7a_record_locator"],
            gov1_convergence_record_locator=world.store.put(record),
        )
        with pytest.raises(ValueError, match="signature verification failed"):
            _admit(world, invalid, runtime)
        assert _checkpoint(runtime) == before


def test_backdated_sandbox_cannot_advance_floor(tmp_path, baseline_artifacts, synthetic_gov1_keys):
    def start_after_sandbox(registry):
        owner = next(entry for entry in registry["entries"] if entry["role"] == "security_owner")
        owner["validity"] = {**owner["validity"], "from": "2026-09-07T10:00:01Z"}

    world = Gov1D4World(tmp_path, synthetic_gov1_keys, baseline_artifacts, registry_mutation=start_after_sandbox)
    runtime = _installed(world)
    before = _checkpoint(runtime)
    with pytest.raises(ValueError, match="outside historical validity interval"):
        _admit(world, _pair(world), runtime)
    assert _checkpoint(runtime) == before


def test_clock_regression_before_and_after_cas(installation, monkeypatch):
    world, release, runtime = installation
    before = _checkpoint(runtime)
    runtime.authenticated_clock()
    with monkeypatch.context() as patch:
        patch.setattr(world.runtime, "clock", EARLIER)
        with pytest.raises(ProtectedRuntimeError, match="clock moved backwards"):
            _admit(world, release, runtime)
    assert _checkpoint(runtime) == before

    cas = runtime.compare_and_swap

    def regress_after_cas(*args):
        committed = cas(*args)
        monkeypatch.setattr(world.runtime, "clock", EARLIER)
        return committed

    monkeypatch.setattr(runtime, "compare_and_swap", regress_after_cas)
    with pytest.raises(ProtectedRuntimeError, match="clock moved backwards"):
        _admit(world, release, runtime)
    # The floor is durable even though final observation denied a receipt.
    assert _checkpoint(runtime) == (world.checkpoint_loc, Floor(1, world.head_loc["content_digest"], "v:2"))


@pytest.mark.parametrize("applied", [False, True])
def test_lost_commit_requires_readback_no_automatic_retry(pg, signed_pair, monkeypatch, applied):
    world, release = signed_pair
    runtime = _installed(world, pg)
    before = _checkpoint(runtime)
    cas, connect = runtime.compare_and_swap, pg.connect
    attempts = []

    def lose_ack(*args):
        connection = connect(*args)
        commit = connection.commit

        def ambiguous_commit():
            attempts.append(1)
            if applied:
                commit()
            raise ConnectionError("lost commit acknowledgement")

        connection.commit = ambiguous_commit
        return connection

    def ambiguous_cas(*args):
        with monkeypatch.context() as patch:
            patch.setattr(pg, "connect", lose_ack)
            return cas(*args)

    monkeypatch.setattr(runtime, "compare_and_swap", ambiguous_cas)
    with pytest.raises(RuntimeUnavailableError, match="commit outcome unknown"):
        _admit(world, release, runtime)
    assert len(attempts) == 1
    state = runtime.observe_coherent_state_and_clock()
    assert state["key_state_head_locator"] == world.head_loc
    assert state["floor"] == (Floor(1, world.head_loc["content_digest"], "v:2") if applied else before[1])
    assert _checkpoint(runtime) == (world.checkpoint_loc, state["floor"])
