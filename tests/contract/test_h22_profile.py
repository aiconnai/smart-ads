from pathlib import Path

import tomllib

import pytest

from tools.runtime_host.private_profile import inspect_profile

AT = "2026-12-22T02:00:00Z"
END = "2026-12-22T04:00:00Z"


def profile():
    files, observations = {}, {}
    pins = dict(apps={}, images={}, expiry=END)
    for kind, digit in (("executor", "1"), ("clock", "2")):
        name = pins["apps"][kind] = "smart-ads-h22-abcdef12-" + kind
        image = pins["images"][kind] = "registry.invalid/" + kind + "@sha256:" + digit * 64
        raw = Path(f"deploy/homologation/{kind}.fly.toml").read_text()
        files[kind] = (raw.replace("REPLACE_PRIVATE_" + kind.upper(), name)
                       .replace("REPLACE_" + kind.upper() + "_IMAGE_BY_DIGEST", image)
                       .replace("REPLACE_EXPIRY", END))
        observations[kind] = dict(config=tomllib.loads(files[kind]), total=1, app=name, image=image, at=AT, running=1, public_ingress=False,
                                  provider_egress=False, auto_start=False)
    return files, pins, observations


def test_shutdown_requires_both_machines():
    files, pins, observed = profile()
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "PROFILE_MATCH"
    for item in observed.values():
        item.update(at=END, running=0)
    assert inspect_profile(files, pins, observed, at=END)["status"] == "BLOCKED"
    assert inspect_profile(files, pins, observed, at=END, stopped=True)["status"] == "STOPPED"
    observed["clock"]["running"] = 1
    assert inspect_profile(files, pins, observed, at=END, stopped=True)["status"] == "BLOCKED"


@pytest.mark.parametrize("field", ["public_ingress", "provider_egress", "auto_start", "running", "image", "at", "total", "config"])
def test_independent_observation(field):
    files, pins, observed = profile()
    observed["executor"][field] = True
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


@pytest.mark.parametrize("change", ["[http_service]", "[[services]]", "[processes]", "[deploy]"])
def test_unexpected_sections(change):
    files, pins, observed = profile()
    files["clock"] += "\n" + change
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


def test_observed_env_drift():
    files, pins, observed = profile()
    observed["executor"]["config"]["env"]["SMART_ADS_EFFECT_AUTHORIZED"] = "true"
    assert inspect_profile(files, pins, observed, at=AT)["status"] == "BLOCKED"


def test_no_public_services_shared_volume_or_automatic_restart():
    files, _, _ = profile()
    sources = set()
    for raw in files.values():
        config = tomllib.loads(raw)
        assert not {"http_service", "services", "processes"} & config.keys()
        assert config["restart"] == [{"policy": "never"}]
        mount, = config["mounts"]
        assert mount["destination"] == "/data"
        sources.add(mount["source"])
        assert config["env"]["SMART_ADS_EFFECT_AUTHORIZED"] == "false"
        assert config["env"]["SMART_ADS_EGRESS"] == "deny"
    assert len(sources) == 2
