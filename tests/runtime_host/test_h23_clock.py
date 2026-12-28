import base64
from contextlib import contextmanager
from datetime import timedelta
import multiprocessing
from pathlib import Path

import pytest
from tests.runtime_host.test_clock_server import (
    _DOMAIN, p1_signing_message, _CONFIG, _BASE, _sample, request, ed25519, ClockAttestationService, ClockHttpServer,
    SqliteClockFloor, parse_challenged_attestation,
)


def serve(pipe, root, initialize, offset, base):
    # Only the synthetic signing fixture is available in this child.
    sign, _ = ed25519.__wrapped__(root)
    floor = SqliteClockFloor(str(root / "floor.sqlite"), initialize=initialize)
    from itertools import count
    ticks = count()
    service = ClockAttestationService(_CONFIG, signer=sign, floor=floor,
                                      sample_provider=lambda: _sample(base + timedelta(seconds=offset, microseconds=next(ticks))))
    with ClockHttpServer(service) as server:
        pipe.send(server.server_port)
        server.serve_forever()


@contextmanager
def clock(root, initialize=False, offset=0, base=_BASE):
    ctx = multiprocessing.get_context("spawn")
    read, write = ctx.Pipe(duplex=False)
    process = ctx.Process(target=serve, args=(write, root, initialize, offset, base))
    process.start()
    write.close()
    try:
        assert read.poll(15)
        yield read.recv()
    finally:
        read.close()
        process.terminate()
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join(5)
        assert not process.is_alive()


def test_clock_restart_and_loss(tmp_path, ed25519):
    url = "/clock/attestation?nonce=first-clock-nonce"
    with clock(tmp_path, initialize=True) as port:
        status, doc = request(port, "GET", url)
        assert status == 200
        att = parse_challenged_attestation(doc, nonce="first-clock-nonce")
        assert att.uncertainty_ms == 250
        assert ed25519[1](p1_signing_message(att.to_dict(), _DOMAIN), base64.b64decode(att.integrity.signature_base64))
    with pytest.raises(OSError):
        request(port, "GET", url)
    with clock(tmp_path, offset=-10) as port:
        assert request(port, "GET", url)[0] == 503
    with clock(tmp_path, offset=10) as port:
        assert request(port, "GET", url)[0] == 200


def test_separate_image_targets():
    source = Path("deploy/homologation/Containerfile").read_text()
    assert source.count("ENTRYPOINT") == 2
    assert [line for line in source.splitlines() if line.startswith("USER ")] == [
        "USER h31_clock:h31_clock", "USER h31_executor:h31_executor"]
    assert source.count("FROM base AS ") == 2
    assert "EXPOSE" not in source
    assert "clock_entrypoint" in source and "offline_executor" in source
    assert "mcp_entrypoint" not in source
    assert "docs/adr/ADR-0001-smart-ads-read-gateway.md" in source
    assert '"/data", "/authority"' in source and "offline_witness.py" in source
    assert "bash deploy/homologation/smoke.sh" in Path(".github/workflows/pytest.yml").read_text()
