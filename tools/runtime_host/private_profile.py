"""NON-PRODUCTION. Compare prepared private manifests and independent observations offline."""
from datetime import datetime, timezone
import re
import tomllib


def _instant(value):
    if type(value) is not str or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value, re.ASCII):
        raise ValueError("invalid UTC")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _expected(kind, name, image, expiry):
    if not re.fullmatch(r"smart-ads-h22-[a-z0-9]{8,32}-" + kind, name):
        raise ValueError("invalid private app")
    if not re.fullmatch(r"[a-z0-9./_-]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("digest required")
    env = dict(SMART_ADS_EFFECT_AUTHORIZED="false", SMART_ADS_PROFILE="synthetic",
               SMART_ADS_EGRESS="deny", SMART_ADS_EXPIRES_UTC=expiry)
    if kind == "clock":
        env.update(SMART_ADS_RUNTIME_MODE="mcp_runtime_non_production", SMART_ADS_CLOCK_HOST="127.0.0.1",
                   SMART_ADS_CLOCK_FLOOR_PATH="/data/clock_floor.sqlite", PORT="8080")
    else:
        env["SMART_ADS_RUNTIME_MODE"] = "h22_synthetic"
    return dict(app=name, primary_region="gru", build=dict(image=image), env=env,
                mounts=[dict(source="h22_" + kind, destination="/data")], restart=[dict(policy="never")])


def inspect_profile(files, pins, observations, *, at, stopped=False):
    """Inputs are trusted operator captures. This never creates resources or enforces a firewall."""
    blocked = dict(status="BLOCKED", effect_authorized=False, dispatch_available=False)
    try:
        kinds = {"executor", "clock"}
        if type(stopped) is not bool or set(files) != kinds or set(observations) != kinds:
            return blocked
        if set(pins) != {"expiry", "apps", "images"} or any(set(pins[k]) != kinds for k in ("apps", "images")):
            return blocked
        if len(set(pins["images"].values())) != 2:
            return blocked
        if pins["apps"]["executor"].removesuffix("-executor") != pins["apps"]["clock"].removesuffix("-clock"):
            return blocked
        expiry = pins["expiry"]
        remaining = (_instant(expiry) - _instant(at)).total_seconds()
        if remaining > 7200 or (not stopped and remaining <= 0):
            return blocked
        for kind in kinds:
            app, image = pins["apps"][kind], pins["images"][kind]
            expected = _expected(kind, app, image, expiry)
            if tomllib.loads(files[kind]) != expected:
                return blocked
            observed = observations[kind]
            if observed["config"] != expected or type(observed["total"]) is not int or observed["total"] != 1:
                return blocked
            if (observed["app"] != app or observed["image"] != image or observed["at"] != at
                    or observed["public_ingress"] is not False or observed["provider_egress"] is not False
                    or observed["auto_start"] is not False or type(observed["running"]) is not int
                    or observed["running"] != (0 if stopped else 1)):
                return blocked
        return dict(blocked, status="STOPPED" if stopped else "PROFILE_MATCH")
    except (KeyError, TypeError, ValueError, AttributeError):
        return blocked
