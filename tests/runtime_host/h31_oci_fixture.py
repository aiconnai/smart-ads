"""Generate a disposable offline smoke fixture on the host, never in the image."""
import json
from pathlib import Path
import subprocess
import sys

from tests.contract.test_h31_profile import profile
from tests.runtime_host.test_h31_identity import make_signers
from tests.runtime_host.test_h31_rehearsal import packet


def prepare(directory, inventory):
    images = json.loads(inventory.read_text())
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if (images["sha"] != revision or images["schema"] != "smart_ads/h31_image_configs/v1"
            or images["synthetic"] is not True or images["effect_authorized"] is not False):
        raise ValueError("offline image inventory mismatch")
    keys = directory / "keys"
    keys.mkdir(mode=0o700)
    data = profile(git_sha=revision, images=images["config_digests"])
    trust, envelope = packet(make_signers(keys), data)
    (directory / "request.json").write_text(json.dumps(envelope))
    public = directory / "trusted.json"
    public.write_text(json.dumps(trust))
    public.chmod(0o644)  # only this public snapshot is mounted for UID 10003


if __name__ == "__main__":
    prepare(Path(sys.argv[1]), Path(sys.argv[2]))
