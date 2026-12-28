"""NON-PRODUCTION. Offline fail-closed verifier for Smart Ads H3.1 profile captures."""
from datetime import datetime, timezone
import re
import tomllib

REGION = "gru"
CLOCK_BIND_HOST = "fly-local-6pn"
CLOCK_PORT = 8080
MAX_WINDOW_SECONDS = 7200
KINDS = frozenset({"executor", "clock"})
IDENTITY_ROLES = frozenset({"executor", "clock", "supervisor"})
PIN_KEYS = frozenset({
    "expiry", "apps", "images", "clock_host", "git_sha",
    "source_repo", "provenance_issuer", "identities", "authority_store",
})
OBS_KEYS = frozenset({"executor", "clock", "authority", "provenance"})
ROLE_OBS_KEYS = frozenset({
    "config", "region", "total", "running", "state", "app", "image", "at",
    "public_ingress", "public_ports", "provider_egress",
    "auto_start", "auto_restart", "identity", "clock_channel", "attestation",
})
AUTH_OBS_KEYS = frozenset({
    "path", "store", "durable", "outside_data", "supervisor_only",
    "executor_access", "clock_access", "identity", "writer_revoked", "at",
})
PROV_KEYS = frozenset({
    "role", "image", "image_digest", "git_sha", "source_repo",
    "issuer", "predicate_type", "verified", "at",
})
ATT_KEYS = frozenset({
    "role", "app", "image", "image_digest", "git_sha",
    "identity", "statement_digest", "verified", "at",
})
ID_KEYS = frozenset({"user", "uid", "gid"})
FORBIDDEN_USERS = frozenset({"root", "nobody", "nogroup"})
DATA_VOLUMES = frozenset({"h31_executor", "h31_clock", "h22_executor", "h22_clock"})

_UTC_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", re.ASCII)
_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}", re.ASCII)
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_SHA_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
_STORE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{2,63}", re.ASCII)
_REPO_RE = re.compile(r"https://[a-z0-9.-]+/[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+", re.ASCII)
_HTTPS_RE = re.compile(r"https://[a-z0-9.-]+(?:/[a-zA-Z0-9._/-]+)?", re.ASCII)
_SLSA_RE = re.compile(r"https://slsa\.dev/provenance/v[0-9.]+", re.ASCII)


def _instant(value):
    if type(value) is not str or not _UTC_RE.fullmatch(value):
        raise ValueError("invalid UTC")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _clean_url(value, pattern):
    if type(value) is not str or not pattern.fullmatch(value):
        return False
    rest = value.removeprefix("https://")
    host = rest.split("/", 1)[0]
    return (
        ".." not in value
        and "//" not in rest
        and host[0].isalnum()
        and host[-1].isalnum()
    )


def _parse_image(image):
    if (type(image) is not str or not _IMAGE_RE.fullmatch(image)
            or ".." in image or "//" in image):
        raise ValueError("digest required")
    return image.rsplit("@", 1)[1]


def _valid_app(kind, name):
    return type(name) is str and bool(
        re.fullmatch(r"smart-ads-h31-[a-z0-9]{8,32}-" + kind, name, re.ASCII)
    )


def _valid_identity(identity):
    if type(identity) is not dict or set(identity) != ID_KEYS:
        return False
    user, uid, gid = identity["user"], identity["uid"], identity["gid"]
    return (
        type(user) is str
        and bool(_USER_RE.fullmatch(user))
        and user not in FORBIDDEN_USERS
        and type(uid) is int
        and 1 <= uid < 65534
        and type(gid) is int
        and 1 <= gid < 65534
    )


def _same_identity(observed, expected):
    return _valid_identity(observed) and observed == expected


def _valid_identities(identities):
    if type(identities) is not dict or set(identities) != IDENTITY_ROLES:
        return False
    if not all(_valid_identity(identities[r]) for r in IDENTITY_ROLES):
        return False
    return (
        len({identities[r]["user"] for r in IDENTITY_ROLES}) == 3
        and len({identities[r]["uid"] for r in IDENTITY_ROLES}) == 3
        and len({identities[r]["gid"] for r in IDENTITY_ROLES}) == 3
    )


def _expected(kind, app, image, expiry, clock_host):
    if not _valid_app(kind, app):
        raise ValueError("invalid app")
    _parse_image(image)
    env = {
        "SMART_ADS_EFFECT_AUTHORIZED": "false",
        "SMART_ADS_PROFILE": "synthetic",
        "SMART_ADS_EGRESS": "deny",
        "SMART_ADS_EXPIRES_UTC": expiry,
        "SMART_ADS_CLOCK_AUTH_REQUIRED": "true",
    }
    if kind == "clock":
        env.update({
            "SMART_ADS_RUNTIME_MODE": "mcp_runtime_non_production",
            "SMART_ADS_CLOCK_HOST": CLOCK_BIND_HOST,
            "SMART_ADS_CLOCK_FLOOR_PATH": "/data/clock_floor.sqlite",
            "PORT": str(CLOCK_PORT),
        })
    else:
        env.update({
            "SMART_ADS_RUNTIME_MODE": "h31_synthetic",
            "SMART_ADS_CLOCK_HOST": clock_host,
            "SMART_ADS_CLOCK_PORT": str(CLOCK_PORT),
        })
    return {
        "app": app,
        "primary_region": REGION,
        "build": {"image": image},
        "env": env,
        "mounts": [{"source": "h31_" + kind, "destination": "/data"}],
        "restart": [{"policy": "never"}],
    }


def _valid_clock_channel(kind, channel, clock_host):
    keys = {"host", "port", "private", "authenticated"}
    if kind == "clock":
        keys = keys | {"bind_host"}
    if type(channel) is not dict or set(channel) != keys:
        return False
    if (channel["host"] != clock_host
            or type(channel["port"]) is not int or channel["port"] != CLOCK_PORT
            or channel["private"] is not True
            or channel["authenticated"] is not True):
        return False
    return kind != "clock" or channel["bind_host"] == CLOCK_BIND_HOST


def _valid_provenance(kind, prov, image, digest, git_sha, source_repo, issuer, at):
    return (
        type(prov) is dict
        and set(prov) == PROV_KEYS
        and prov["role"] == kind
        and prov["image"] == image
        and prov["image_digest"] == digest
        and prov["git_sha"] == git_sha
        and prov["source_repo"] == source_repo
        and prov["issuer"] == issuer
        and type(prov["predicate_type"]) is str
        and bool(_SLSA_RE.fullmatch(prov["predicate_type"]))
        and prov["verified"] is True
        and prov["at"] == at
    )


def _valid_attestation(kind, att, app, image, digest, git_sha, identity, at):
    return (
        type(att) is dict
        and set(att) == ATT_KEYS
        and att["role"] == kind
        and att["app"] == app
        and att["image"] == image
        and att["image_digest"] == digest
        and att["git_sha"] == git_sha
        and _same_identity(att["identity"], identity)
        and type(att["statement_digest"]) is str
        and bool(_DIGEST_RE.fullmatch(att["statement_digest"]))
        and att["verified"] is True
        and att["at"] == at
    )


def _valid_authority(auth, store, supervisor_identity, at, stopped):
    return (
        type(auth) is dict
        and set(auth) == AUTH_OBS_KEYS
        and auth["path"] == "/authority"
        and auth["store"] == store
        and auth["durable"] is True
        and auth["outside_data"] is True
        and auth["supervisor_only"] is True
        and auth["executor_access"] is False
        and auth["clock_access"] is False
        and _same_identity(auth["identity"], supervisor_identity)
        and type(auth["writer_revoked"]) is bool
        and (not stopped or auth["writer_revoked"] is True)
        and auth["at"] == at
    )


def inspect_profile(files, pins, observations, *, at, stopped=False):
    """Compare prepared H3.1 manifests against pins and trusted external observations.

    This verifier is offline and fail-closed. It never creates infrastructure,
    enforces network/firewall policy, enables retries, or authorizes effects/release.
    """
    blocked = {
        "status": "BLOCKED",
        "effect_authorized": False,
        "dispatch_available": False,
        "release_authorized": False,
    }
    try:
        if (type(stopped) is not bool
                or type(files) is not dict or set(files) != KINDS
                or type(pins) is not dict or set(pins) != PIN_KEYS
                or type(observations) is not dict or set(observations) != OBS_KEYS):
            return blocked
        apps, images = pins["apps"], pins["images"]
        provenance = observations["provenance"]
        if (type(apps) is not dict or set(apps) != KINDS
                or type(images) is not dict or set(images) != KINDS
                or type(provenance) is not dict or set(provenance) != KINDS):
            return blocked
        if not all(_valid_app(k, apps[k]) for k in KINDS):
            return blocked
        if apps["executor"].removesuffix("-executor") != apps["clock"].removesuffix("-clock"):
            return blocked

        digests = {kind: _parse_image(images[kind]) for kind in KINDS}
        if len(set(images.values())) != 2 or len(set(digests.values())) != 2:
            return blocked

        clock_host = pins["clock_host"]
        clock_app = apps["clock"]
        if (type(clock_host) is not str
                or clock_host not in {f"{clock_app}.internal", f"{REGION}.{clock_app}.internal"}):
            return blocked

        git_sha = pins["git_sha"]
        source_repo = pins["source_repo"]
        issuer = pins["provenance_issuer"]
        authority_store = pins["authority_store"]
        if (type(git_sha) is not str or not _SHA_RE.fullmatch(git_sha)
                or not _clean_url(source_repo, _REPO_RE)
                or not _clean_url(issuer, _HTTPS_RE)
                or type(authority_store) is not str
                or not _STORE_RE.fullmatch(authority_store)
                or authority_store in DATA_VOLUMES
                or not _valid_identities(pins["identities"])):
            return blocked

        expiry = pins["expiry"]
        remaining = (_instant(expiry) - _instant(at)).total_seconds()
        if remaining > MAX_WINDOW_SECONDS or (not stopped and remaining <= 0):
            return blocked

        if not _valid_authority(
            observations["authority"],
            authority_store,
            pins["identities"]["supervisor"],
            at,
            stopped,
        ):
            return blocked

        statement_digests = set()
        expected_running = 0 if stopped else 1
        expected_state = "stopped" if stopped else "started"
        for kind in ("executor", "clock"):
            app, image, digest = apps[kind], images[kind], digests[kind]
            expected = _expected(kind, app, image, expiry, clock_host)
            raw = files[kind]
            if type(raw) is not str or tomllib.loads(raw) != expected:
                return blocked
            observed = observations[kind]
            if type(observed) is not dict or set(observed) != ROLE_OBS_KEYS:
                return blocked
            if (observed["config"] != expected
                    or type(observed["total"]) is not int or observed["total"] != 1
                    or type(observed["running"]) is not int or observed["running"] != expected_running
                    or observed["state"] != expected_state
                    or observed["region"] != REGION
                    or observed["app"] != app
                    or observed["image"] != image
                    or observed["at"] != at
                    or observed["public_ingress"] is not False
                    or type(observed["public_ports"]) is not list or observed["public_ports"]
                    or observed["provider_egress"] is not False
                    or observed["auto_start"] is not False
                    or observed["auto_restart"] is not False
                    or not _same_identity(observed["identity"], pins["identities"][kind])
                    or not _valid_clock_channel(kind, observed["clock_channel"], clock_host)):
                return blocked
            if not _valid_provenance(
                kind, provenance[kind], image, digest, git_sha, source_repo, issuer, at
            ):
                return blocked
            att = observed["attestation"]
            if not _valid_attestation(
                kind, att, app, image, digest, git_sha, pins["identities"][kind], at
            ):
                return blocked
            statement_digests.add(att["statement_digest"])

        if len(statement_digests) != 2 or not statement_digests.isdisjoint(digests.values()):
            return blocked

        return {**blocked, "status": "STOPPED" if stopped else "PROFILE_MATCH"}
    except (KeyError, TypeError, ValueError, AttributeError):
        return blocked
