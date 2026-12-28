"""CI only. Run inside the networkless clock image via stdin, never copied into the image."""
import base64
from datetime import datetime, timezone
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, p1_signing_message
from smart_ads.ports.cell_runtime import ClockAttestation
from tools.governance._openssl_ed25519 import try_sign_ed25519_pem, try_verify_ed25519
from tools.runtime_host.clock_server import ClockSyncSample, parse_challenged_attestation


def signer():
    return lambda message: try_sign_ed25519_pem(Path("/data/vector.pem"), message)


def sample():
    return lambda: ClockSyncSample(datetime.now(timezone.utc), 250, True)


def probe():
    # RFC 8032 test vector 1. No operational keys, no network beyond loopback.
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    seed = bytes.fromhex("302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    Path("/data/vector.pem").write_bytes(b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(seed)
                                         + b"\n-----END PRIVATE KEY-----\n")
    registry = ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "a" * 64)
    env = dict(os.environ, PYTHONPATH=os.environ["PYTHONPATH"] + ":/data",
               SMART_ADS_CLOCK_KEY_REGISTRY=json.dumps(registry.to_dict()),
               SMART_ADS_CLOCK_KEY_ID="key:ed25519:" + hashlib.sha256(public).hexdigest(),
               SMART_ADS_CLOCK_SIGNER_FACTORY="probe:signer", SMART_ADS_CLOCK_SYNC_SAMPLE_FACTORY="probe:sample",
               SMART_ADS_CLOCK_FLOOR_PATH="/data/floor.sqlite", SMART_ADS_CLOCK_INITIALIZE_FLOOR="1")
    child = subprocess.Popen([sys.executable, "-m", "tools.runtime_host.clock_entrypoint"], env=env)
    try:
        nonce = "h31-isolated-clock-probe"
        for _ in range(100):
            conn = HTTPConnection("127.0.0.1", 8080, timeout=3)
            try:
                conn.request("GET", "/clock/attestation?nonce=" + nonce)
                response = conn.getresponse()
                assert response.status == 200 and response.getheader("X-Effect-Authorized") == "false"
                att = parse_challenged_attestation(json.loads(response.read()), nonce=nonce)
                assert att.integrity.key_id == env["SMART_ADS_CLOCK_KEY_ID"]
                assert att.integrity.key_registry_snapshot_locator == registry
                msg = p1_signing_message(att.to_dict(), ADR_P1_DOMAIN_PREFIXES[ClockAttestation.SCHEMA])
                assert try_verify_ed25519(public, msg, base64.b64decode(att.integrity.signature_base64)) is True
                return
            except ConnectionRefusedError:
                assert child.poll() is None
                time.sleep(.1)
            finally:
                conn.close()
        raise TimeoutError("clock startup")
    finally:
        child.kill()
        child.wait(timeout=5)


if __name__ == "__main__":
    probe()
