"""Common fixtures for offline H2 tests. All keys are public test data."""
from tests.readiness_ops._private_contract import AT, private_world
from tools.readiness_ops import private_custody as pc

UNTIL = "2026-11-11T04:35:00Z"
ROLES = ("custodian", "clock", "approver", "supervisor", "release", "reviewer", "publisher")
IDS = {role: "key:hmac-sha256:synthetic-" + role for role in ROLES}
KEYS = pc.SyntheticKeyring([pc.PinnedKey(IDS[r], r, bytes([i + 1]) * 32) for i, r in enumerate(ROLES)])


def sample(n, at=AT, uncertainty_ms=100):
    return pc.issue_clock_sample(KEYS, key_id=IDS["clock"], sample_id=f"clock:synthetic-{n}",
                                 at=at, uncertainty_ms=uncertainty_ms, challenge=f"challenge_{n:016d}")


def reopen(path):
    return pc.PrivateCustodyStore(path / "custody.sqlite", keyring=KEYS, custodian_key_id=IDS["custodian"],
                                  custody_id="custody:synthetic-h2")


def enrolled(path, world=None):
    world = world or private_world()
    store = reopen(path)
    record = store.enroll(world.contract, world.subject, sample(1), valid_until_utc=UNTIL)
    return store, world, record


def receipt(store, record, kind, role, payload, n=2):
    return store.issue_bound_receipt(record.contract_digest, sample(n), key_id=IDS[role], role=role,
                                     receipt_kind=kind, nonce=f"nonce_{n:016d}", valid_until_utc=UNTIL, payload=payload)
