"""NON-PRODUCTION. In-process rehearsal entry point for isolated synthetic fixtures only."""
from tools.readiness_ops import private_reconciliation, private_supervision
from tools.runtime_host.private_profile import inspect_profile, _instant


def run(store, *, admission, latest, files, pins, observations, simulate, approve, publish):
    """External witnesses are trusted inputs, never inferred from the restored copy."""
    hold = dict(state="BLOCKED", operational="BLOCKED", dispatch_available=False, effect_authorized=False)
    try:
        clock = admission["clock"]
        result = inspect_profile(files, pins, observations, at=clock["at"])
        if result["status"] != "PROFILE_MATCH" or pins["images"]["executor"].split("@")[-1] != admission["image"]:
            return hold
        record = admission["record"]
        witness = private_reconciliation.anchor(store, record, latest, clock, admission["challenge"])
    except Exception:
        return hold

    def guarded(*args, **kwargs):
        if (_instant(pins["expiry"]) - _instant(args[2]["at"])).total_seconds() * 1000 <= args[2]["uncertainty_ms"]:
            raise ValueError("profile expired")
        current = private_reconciliation.anchor(store, record, latest, args[2], kwargs["challenge"])
        if witness != current:
            raise ValueError("external reference changed")
        return publish(*args, **kwargs)

    return private_supervision.run(store, admission=admission, simulate=simulate, approve=approve, publish=guarded)
