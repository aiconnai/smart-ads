"""NON-PRODUCTION. Single synthetic invocation against a dedicated offline packet directory."""
import json
import os
import sqlite3
import sys
from pathlib import Path

from tools.readiness_ops import private_custody as pc
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.diagnose import _dependencies
from tools.readiness_ops.live_certification_db import LiveCertHeadStore, SQLITE_HEAD_DIALECT
from tools.readiness_ops.postgres_fence import WriterLease
from tools.runtime_host import private_rehearsal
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


def execute(root, request):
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
        latest=lambda _: request["witness"],
        simulate=lambda profile: simulate(profile, subject, admission["clock"]["at"]),
        approve=lambda: (request["clock"], request["challenge"], lambda _: request["grant"]),
        publish=lambda *a, **kw: local_publish(root / "result.sqlite", *a, **kw))


def main():
    try:
        if len(sys.argv) != 2 or Path(sys.argv[1]).is_symlink():
            raise ValueError("invalid directory")
        root = Path(sys.argv[1]).resolve(strict=True)
        if any(item.is_symlink() for item in root.rglob("*")):
            raise ValueError("unexpected link")
        raw = sys.stdin.buffer.read(4_194_305)
        if len(raw) > 4_194_304 or not (root / "custody.sqlite").is_file():
            raise ValueError("invalid packet")
        report = execute(root, json.loads(raw))
    except Exception:
        report = dict(state="BLOCKED", operational="BLOCKED", effect_authorized=False, dispatch_available=False)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["state"] == "PUBLISHED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
