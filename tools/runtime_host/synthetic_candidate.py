"""NON-PRODUCTION. Deterministic local simulation. No transport or provider."""
from smart_ads.contracts.jcs import ArtifactLocator
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.live_certification_db import HeadAdvance, LiveCertHeadIdentity


def candidate(profile, lease, installation, at):
    fingerprint = _digest(dict(profile=profile, ceremony=lease.ceremony_digest, generation=lease.generation,
                               installation=installation, at=at))
    identity = LiveCertHeadIdentity("tenant:synthetic", "binding:offline", "scope:rehearsal",
                                    "pipeboard_hosted", _digest(profile))

    def locator(kind):
        return ArtifactLocator.from_digest(f"smart_ads/live_certification_{kind}/v1",
                                           _digest(dict(kind=kind, fingerprint=fingerprint)))

    head = HeadAdvance(head_locator=locator("head"), transition_locator=locator("transition"),
                       certificate_locator=locator("certificate"), certified_fingerprint_digest=fingerprint,
                       published_at_utc=at)
    return dict(identity=identity, lease=lease, head=head, installation=installation, expected_previous=None)
