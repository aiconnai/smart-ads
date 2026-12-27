"""NON-PRODUCTION. Single synthetic invocation against a dedicated offline packet directory."""
import json
import multiprocessing
import os
import sqlite3
import sys
from pathlib import Path

from tools.readiness_ops import private_custody as pc
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.diagnose import _dependencies
from tools.readiness_ops.live_certification_db import LiveCertHeadStore, SQLITE_HEAD_DIALECT
from tools.readiness_ops.postgres_fence import WriterLease
from tools.runtime_host import private_rehearsal, offline_witness
from tools.readiness_ops.private_reconciliation import anchor
from tools.runtime_host.synthetic_candidate import candidate

ROLES = ("custodian", "clock", "approver", "supervisor", "release", "reviewer", "publisher")


def open_synthetic(root):
    keys = pc.SyntheticKeyring([pc.PinnedKey("key:hmac-sha256:synthetic-" + role, role, bytes([i + 1]) * 32)
                                for i, role in enumerate(ROLES)])
    return pc.PrivateCustodyStore(root / "custody.sqlite", keyring=keys, custodian_key_id="key:hmac-sha256:synthetic-custodian",
                                  custody_id="custody:synthetic-h2")


def simulate(profile, subject, at):
    lease = WriterLease(subject["ceremony_digest"], 1, "offline")
    return candidate(profile, lease, _digest({"local": profile["contract"]}), at)


def local_publish(path, store, grant, clock, *, record, challenge, identity, head, admission, expected_previous, **_):
    def connect():
        conn = sqlite3.connect(path, isolation_level=None)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA recursive_triggers=ON")
        return conn

    database = LiveCertHeadStore(connect, SQLITE_HEAD_DIALECT)
    if expected_previous is not None or path.is_symlink() or path.exists():
        raise ValueError("expected unused output")
    profile = admission["payload"]
    store.consume_receipt(grant, clock, expected_kind="publication", expected_role="approver",
                          expected_contract_digest=record.contract_digest, expected_subject_digest=record.subject_digest,
                          expected_custody_record_digest=record.record_digest, expected_challenge=challenge,
                          require_current_head=True, check_revocation_items=[_digest(grant["payload"]), _digest(profile),
                                                  profile["composition"], profile["image"], _digest(admission)])
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    database.install_schema()
    return database.compare_and_set(identity, expected_previous=None, build=lambda *_: head)


def _run(root, request, authority):
    store = open_synthetic(root)
    admission = request["admission"]
    pin = request["pin_file"]
    if Path(pin).name != pin or not pin.endswith(".json") or (root / pin).is_symlink():
        raise ValueError("invalid pin")
    admission.update(record=store.verify_pin(request["record"]),
                     decision_inputs=(root, root / "pins.json", root / pin, root / "head.json", _dependencies))
    subject = admission["case"]["contract"]["subject"]
    return private_rehearsal.run(
        store, admission=admission, files=request["files"], observations=request["observations"], pins=request["pins"],
        latest=lambda key: offline_witness.access(authority / "anchor.sqlite", key, request["chain"]),
        simulate=lambda profile: simulate(profile, subject, admission["clock"]["at"]),
        approve=lambda: (request["clock"], request["challenge"], lambda _: request["grant"]),
        publish=lambda *a, **kw: local_publish(root / "result.sqlite", *a, **kw))


def _worker(pipe, root, request, authority):
    with pipe:
        pipe.send(_run(root, request, authority))


def execute(root, request, authority):
    """One invocation. The supervisor owns a fixed directory outside the replaceable worker."""
    if (authority.resolve() != authority or authority.is_relative_to(root) or root.is_relative_to(authority)
            or not authority.is_dir() or authority.stat().st_mode & 0o077):
        raise ValueError("separate authority required")
    pin = request["pin_file"]
    if Path(pin).name != pin or not pin.endswith(".json"):
        raise ValueError("invalid pin")
    record = open_synthetic(root).verify_pin(request["record"])
    adm = request["admission"]
    signed, digest = offline_witness.access(authority / "anchor.sqlite", record.contract_digest, request["chain"])
    anchor(open_synthetic(root), record, lambda _: (signed, digest), adm["clock"], adm["challenge"])
    claim = offline_witness.reserve(authority, signed, request["chain"])
    hold = dict(state="QUARANTINED", operational="BLOCKED", effect_authorized=False, dispatch_available=False)
    try:
        offline_witness.intent(claim, dict(packet=_digest(request), record=record.record_digest,
                                           admission=adm["approval"], grant=request.get("grant")))
        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        worker = ctx.Process(target=_worker, args=(writer, root, request, authority))
        worker.start()
        writer.close()
        try:
            with reader:
                report = reader.recv() if reader.poll(30) else hold
            worker.join(3)
            return report if worker.exitcode == 0 else hold
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(5)
    except Exception:
        return hold


def main():
    try:
        if len(sys.argv) != 3 or Path(sys.argv[1]).is_symlink():
            raise ValueError("invalid directory")
        root = Path(sys.argv[1]).resolve(strict=True)
        if any(item.is_symlink() for item in root.rglob("*")):
            raise ValueError("unexpected link")
        raw = sys.stdin.buffer.read(4_194_305)
        if len(raw) > 4_194_304 or not (root / "custody.sqlite").is_file():
            raise ValueError("invalid packet")
        report = execute(root, json.loads(raw), Path(sys.argv[2]).absolute())
    except Exception:
        report = dict(state="BLOCKED", operational="BLOCKED", effect_authorized=False, dispatch_available=False)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["state"] == "PUBLISHED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
