from pathlib import Path
import tomllib

import pytest

from tools.runtime_host.h31_profile import inspect_profile

AT = "2026-12-28T14:00:00Z"
END = "2026-12-28T16:00:00Z"
GIT_SHA = "a" * 40
SOURCE_REPO = "https://git.invalid/smart-ads/core"
ISSUER = "https://provenance.invalid/ci"


def profile(*, git_sha=GIT_SHA, images=None):
    files = {}
    observations = {"provenance": {}}
    clock_app = "smart-ads-h31-abcdef12-clock"
    clock_host = clock_app + ".internal"
    identities = {
        "executor": {"user": "h31_executor", "uid": 10001, "gid": 10001},
        "clock": {"user": "h31_clock", "uid": 10002, "gid": 10002},
        "supervisor": {"user": "h31_supervisor", "uid": 10003, "gid": 10003},
    }
    pins = {
        "apps": {},
        "images": {},
        "expiry": END,
        "clock_host": clock_host,
        "git_sha": git_sha,
        "source_repo": SOURCE_REPO,
        "provenance_issuer": ISSUER,
        "identities": identities,
        "authority_store": "h31_authority",
    }
    for kind, img_digit, att_digit in (("executor", "1", "3"), ("clock", "2", "4")):
        name = pins["apps"][kind] = f"smart-ads-h31-abcdef12-{kind}"
        digest = "sha256:" + img_digit * 64 if images is None else images[kind]
        image = pins["images"][kind] = f"registry.invalid/h31-{kind}@{digest}"
        raw = Path(f"deploy/homologation/h31-{kind}.fly.toml").read_text()
        files[kind] = (
            raw.replace(f"REPLACE_PRIVATE_H31_{kind.upper()}", name)
            .replace(f"REPLACE_H31_{kind.upper()}_IMAGE_BY_DIGEST", image)
            .replace("REPLACE_PRIVATE_H31_CLOCK_HOST", clock_host)
            .replace("REPLACE_EXPIRY", END)
        )
        channel = {
            "host": clock_host,
            "port": 8080,
            "private": True,
            "authenticated": True,
        }
        if kind == "clock":
            channel["bind_host"] = "fly-local-6pn"
        observations[kind] = {
            "config": tomllib.loads(files[kind]),
            "region": "gru",
            "total": 1,
            "running": 1,
            "state": "started",
            "app": name,
            "image": image,
            "at": AT,
            "public_ingress": False,
            "public_ports": [],
            "provider_egress": False,
            "auto_start": False,
            "auto_restart": False,
            "identity": dict(identities[kind]),
            "clock_channel": channel,
            "attestation": {
                "role": kind,
                "app": name,
                "image": image,
                "image_digest": digest,
                "git_sha": git_sha,
                "identity": dict(identities[kind]),
                "statement_digest": "sha256:" + att_digit * 64,
                "verified": True,
                "at": AT,
            },
        }
        observations["provenance"][kind] = {
            "role": kind,
            "image": image,
            "image_digest": digest,
            "git_sha": git_sha,
            "source_repo": SOURCE_REPO,
            "issuer": ISSUER,
            "predicate_type": "https://slsa.dev/provenance/v1",
            "verified": True,
            "at": AT,
        }
    observations["authority"] = {
        "path": "/authority",
        "store": "h31_authority",
        "durable": True,
        "outside_data": True,
        "supervisor_only": True,
        "executor_access": False,
        "clock_access": False,
        "identity": dict(identities["supervisor"]),
        "writer_revoked": False,
        "at": AT,
    }
    return files, pins, observations


def _mark_stopped(observed, at=END):
    for kind in ("executor", "clock"):
        observed[kind].update(at=at, running=0, state="stopped")
        observed[kind]["attestation"]["at"] = at
        observed["provenance"][kind]["at"] = at
    observed["authority"].update(at=at, writer_revoked=True)


def test_profile_match_never_authorizes_effects_or_release():
    files, pins, observed = profile()
    result = inspect_profile(files, pins, observed, at=AT)
    assert result == {
        "status": "PROFILE_MATCH",
        "effect_authorized": False,
        "dispatch_available": False,
        "release_authorized": False,
    }


def test_regional_internal_clock_host_is_accepted():
    files, pins, observed = profile()
    regional = "gru." + pins["clock_host"]
    files["executor"] = files["executor"].replace(pins["clock_host"], regional)
    pins["clock_host"] = regional
    observed["executor"]["config"]["env"]["SMART_ADS_CLOCK_HOST"] = regional
    observed["executor"]["clock_channel"]["host"] = regional
    observed["clock"]["clock_channel"]["host"] = regional
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "PROFILE_MATCH"


def test_templates_are_nondeployable_and_realistic_fly_toml():
    _, pins, observed = profile()
    raw_files = {
        kind: Path(f"deploy/homologation/h31-{kind}.fly.toml").read_text()
        for kind in ("executor", "clock")
    }
    assert inspect_profile(raw_files, pins, observed, at=AT)["status"] == "BLOCKED"
    sources = set()
    for raw in raw_files.values():
        cfg = tomllib.loads(raw)
        assert set(cfg) == {"app", "primary_region", "build", "env", "mounts", "restart"}
        assert cfg["restart"] == [{"policy": "never"}]
        mount, = cfg["mounts"]
        assert mount["destination"] == "/data"
        sources.add(mount["source"])
        assert cfg["env"]["SMART_ADS_EFFECT_AUTHORIZED"] == "false"
        assert cfg["env"]["SMART_ADS_EGRESS"] == "deny"
        assert cfg["env"]["SMART_ADS_CLOCK_AUTH_REQUIRED"] == "true"
    assert sources == {"h31_executor", "h31_clock"}


def test_explicit_shutdown_and_expiry_limits():
    files, pins, observed = profile()
    _mark_stopped(observed, at=END)
    assert inspect_profile(files, pins, observed, at=END)["status"] == "BLOCKED"
    stopped = inspect_profile(files, pins, observed, at=END, stopped=True)
    assert stopped == {
        "status": "STOPPED",
        "effect_authorized": False,
        "dispatch_available": False,
        "release_authorized": False,
    }

    observed["clock"]["running"] = 1
    assert inspect_profile(files, pins, observed, at=END, stopped=True)["status"] == "BLOCKED"
    observed["clock"]["running"] = 0

    observed["executor"]["state"] = "started"
    assert inspect_profile(files, pins, observed, at=END, stopped=True)["status"] == "BLOCKED"
    observed["executor"]["state"] = "stopped"

    observed["authority"]["writer_revoked"] = False
    assert inspect_profile(files, pins, observed, at=END, stopped=True)["status"] == "BLOCKED"
    observed["authority"]["writer_revoked"] = True

    observed["authority"]["at"] = AT
    assert inspect_profile(files, pins, observed, at=END, stopped=True)["status"] == "BLOCKED"


def test_expiry_over_two_hours_is_blocked():
    files, pins, observed = profile()
    over = "2026-12-28T16:00:01Z"
    pins["expiry"] = over
    for kind in ("executor", "clock"):
        files[kind] = files[kind].replace(END, over)
        observed[kind]["config"]["env"]["SMART_ADS_EXPIRES_UTC"] = over
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"
    _mark_stopped(observed, at=AT)
    assert inspect_profile(files, pins, observed, at=AT, stopped=True)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    "bad_host",
    [
        "127.0.0.1",
        "::1",
        "localhost",
        "0.0.0.0",
        "::",
        "fly-local-6pn",
        "smart-ads-h31-abcdef12-clock.fly.dev",
        "8.8.8.8",
        "10.0.0.2",
        "smart-ads-h31-99999999-clock.internal",
        "smart-ads-h31-abcdef12-executor.internal",
        "iad.smart-ads-h31-abcdef12-clock.internal",
    ],
)
def test_rejects_public_loopback_or_unpinned_clock_host(bad_host):
    files, pins, observed = profile()
    old = pins["clock_host"]
    files["executor"] = files["executor"].replace(old, bad_host)
    pins["clock_host"] = bad_host
    observed["executor"]["config"]["env"]["SMART_ADS_CLOCK_HOST"] = bad_host
    observed["executor"]["clock_channel"]["host"] = bad_host
    observed["clock"]["clock_channel"]["host"] = bad_host
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize("bad_bind", ["127.0.0.1", "0.0.0.0", "::", "localhost"])
def test_rejects_clock_loopback_or_wildcard_bind(bad_bind):
    files, pins, observed = profile()
    files["clock"] = files["clock"].replace("fly-local-6pn", bad_bind)
    observed["clock"]["config"]["env"]["SMART_ADS_CLOCK_HOST"] = bad_bind
    observed["clock"]["clock_channel"]["bind_host"] = bad_bind
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("public_ingress", True),
        ("public_ports", [8080]),
        ("public_ports", False),
        ("provider_egress", True),
        ("auto_start", True),
        ("auto_restart", True),
        ("total", 2),
        ("running", True),
        ("state", "stopped"),
        ("at", END),
    ],
)
def test_rejects_role_observation_violations(field, value):
    files, pins, observed = profile()
    observed["executor"][field] = value
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    ("field", "value"),
    [("private", False), ("private", 1), ("authenticated", False), ("port", True)],
)
def test_rejects_unauthenticated_or_non_private_clock_channel(field, value):
    files, pins, observed = profile()
    observed["executor"]["clock_channel"][field] = value
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    "section",
    [
        '[http_service]\ninternal_port = 8080',
        '[[services]]\ninternal_port = 8080',
        '[processes]\napp = "run"',
        '[deploy]\nstrategy = "immediate"',
        '[[mounts]]\nsource = "h31_authority"\ndestination = "/authority"',
    ],
)
def test_rejects_unexpected_toml_sections_and_second_mount(section):
    files, pins, observed = profile()
    files["executor"] += "\n" + section + "\n"
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("path", "/data/authority"),
        ("path", "/data"),
        ("durable", False),
        ("outside_data", False),
        ("supervisor_only", False),
        ("executor_access", True),
        ("clock_access", True),
        ("store", "h31_executor"),
        ("store", "h31_clock"),
        ("writer_revoked", 1),
    ],
)
def test_requires_separate_durable_supervisor_only_authority(field, value):
    files, pins, observed = profile()
    if field == "store":
        pins["authority_store"] = value
    observed["authority"][field] = value
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    "bad_identity",
    [
        {"user": "root", "uid": 10001, "gid": 10001},
        {"user": "h31_executor", "uid": 0, "gid": 10001},
        {"user": "h31_executor", "uid": 10001, "gid": 0},
        {"user": "nobody", "uid": 10001, "gid": 10001},
        {"user": "h31_executor", "uid": 65534, "gid": 10001},
        {"user": "h31_executor", "uid": True, "gid": 10001},
        {"user": "h31_clock", "uid": 10001, "gid": 10001},
        {"user": "h31_executor", "uid": 10002, "gid": 10001},
        {"user": "h31_executor", "uid": 10001, "gid": 10003},
    ],
)
def test_requires_unique_non_root_identity(bad_identity):
    files, pins, observed = profile()
    pins["identities"]["executor"] = bad_identity
    observed["executor"]["identity"] = dict(bad_identity)
    observed["executor"]["attestation"]["identity"] = dict(bad_identity)
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


def test_provenance_binds_both_images_to_same_full_git_sha():
    files, pins, observed = profile()
    short_sha = "a" * 12
    pins["git_sha"] = short_sha
    for kind in ("executor", "clock"):
        observed["provenance"][kind]["git_sha"] = short_sha
        observed[kind]["attestation"]["git_sha"] = short_sha
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"

    files, pins, observed = profile()
    observed["provenance"]["clock"]["git_sha"] = "b" * 40
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"

    files, pins, observed = profile()
    observed["provenance"]["executor"]["verified"] = False
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"

    files, pins, observed = profile()
    same_digest = "sha256:" + "1" * 64
    same_image = f"registry.invalid/h31-clock@{same_digest}"
    old_image = pins["images"]["clock"]
    files["clock"] = files["clock"].replace(old_image, same_image)
    pins["images"]["clock"] = same_image
    observed["clock"]["image"] = same_image
    observed["clock"]["config"]["build"]["image"] = same_image
    observed["clock"]["attestation"].update(image=same_image, image_digest=same_digest)
    observed["provenance"]["clock"].update(image=same_image, image_digest=same_digest)
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


def test_attestations_observed_per_role_and_h22_rejected():
    files, pins, observed = profile()
    observed["clock"]["attestation"]["statement_digest"] = (
        observed["executor"]["attestation"]["statement_digest"]
    )
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"

    files, pins, observed = profile()
    observed["executor"]["attestation"]["verified"] = False
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"

    files, pins, observed = profile()
    observed["executor"]["attestation"]["role"] = "clock"
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"

    files, pins, observed = profile()
    for kind in ("executor", "clock"):
        old = pins["apps"][kind]
        h22 = old.replace("h31", "h22")
        pins["apps"][kind] = h22
        files[kind] = files[kind].replace(old, h22)
        observed[kind]["app"] = h22
        observed[kind]["config"]["app"] = h22
        observed[kind]["attestation"]["app"] = h22
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


def test_malformed_inputs_fail_closed():
    files, pins, observed = profile()
    files["clock"] = "app = [unterminated"
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"
    assert inspect_profile(None, pins, observed, at=AT)["status"] == "BLOCKED"



@pytest.mark.parametrize("role", ["executor", "clock"])
def test_effective_region_must_match(role):
    files, pins, observations = profile()
    observations[role]["region"] = "iad"
    assert inspect_profile(files, pins, observations, at=AT)["status"] == "BLOCKED"
