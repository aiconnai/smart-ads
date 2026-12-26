import pytest

from tests.readiness_ops._h2 import IDS, enrolled, receipt, reopen, sample
from tools.readiness_ops import private_custody as pc


def test_reopen_and_revoke(tmp_path):
    store, world, rec = enrolled(tmp_path)
    assert reopen(tmp_path).verify_pin(rec.envelope) == rec
    revoked = store.advance(rec.contract_digest, sample(3), expected_sequence=1,
                            expected_reference_digest=rec.reference_digest,
                            add_revoked=[world.contract["principals"]["executor"]])
    assert reopen(tmp_path).read_head(rec.contract_digest) == revoked
    with pytest.raises(pc.PrivateCustodyError):
        receipt(store, revoked, "publication", "approver", {"id": 1})
    with pytest.raises(pc.PrivateCustodyError):
        store.advance(rec.contract_digest, sample(4), expected_sequence=1,
                      expected_reference_digest=rec.reference_digest)


def test_clock_and_receipt_replay(tmp_path):
    store, world, rec = enrolled(tmp_path)
    grant = receipt(store, rec, "publication", "approver", {"id": 1})
    broken = sample(3)
    broken["uncertainty_ms"] = 0
    for wrong in (dict(grant, payload={}), grant):
        with pytest.raises(pc.PrivateCustodyError):
            store.consume_receipt(wrong, sample(3) if wrong != grant else broken)
    store.consume_receipt(grant, sample(3), expected_kind="publication", expected_role="approver")
    with pytest.raises(pc.PrivateCustodyError):
        reopen(tmp_path).consume_receipt(grant, sample(4))
    other = receipt(store, rec, "publication", "approver", {"id": 2}, n=5)
    with pytest.raises(pc.PrivateCustodyError):
        store.consume_receipt(other, sample(3))


def test_terminal_state(tmp_path):
    store, _, rec = enrolled(tmp_path)
    stopped = store.advance(rec.contract_digest, sample(2), expected_sequence=1,
                            expected_reference_digest=rec.reference_digest, state="stopped")
    with pytest.raises(pc.PrivateCustodyError):
        reopen(tmp_path).advance(rec.contract_digest, sample(3), expected_sequence=2,
                                 expected_reference_digest=stopped.reference_digest, state="open")


def test_separate_role_keys():
    with pytest.raises(pc.CustodySignatureError):
        pc.SyntheticKeyring([pc.PinnedKey(IDS["clock"], "clock", b"a" * 32),
                             pc.PinnedKey(IDS["approver"], "approver", b"a" * 32 + b"\0")])
