import json
import os
import subprocess
import sys
import pytest
from tests.readiness_ops._h2 import enrolled, receipt, sample, reopen
from tools.readiness_ops.private_reconciliation import anchor


def call(path, contract, pin, append=None):
    args = dict(contract=contract, pin=pin)
    if append:
        args["append"] = append
    result = subprocess.run([sys.executable, "-m", "tools.runtime_host.offline_witness",
                             "append" if append else "read", str(path)], env=dict(os.environ, PYTHONPATH="src:."),
                            input=json.dumps(args), text=True, capture_output=True, timeout=15)
    if result.returncode:
        raise ValueError("witness unavailable")
    return json.loads(result.stdout)


def test_rollback_and_replay(tmp_path):
    path = tmp_path / "independent.sqlite"
    store, _, rec = enrolled(tmp_path)
    key = rec.contract_digest
    signed = receipt(store, rec, "anchor", "supervisor", dict(sequence=1, record=rec.record_digest))
    _, pin = call(path, key, None, signed)
    original = path.read_bytes()
    assert anchor(store, rec, lambda k: call(path, k, pin), sample(3), "challenge_0000000000000003") == pin
    with pytest.raises(ValueError):
        call(path, key, pin, signed)
    import sqlite3
    from contextlib import closing
    old = tmp_path / "old"
    old.mkdir()
    with closing(sqlite3.connect(tmp_path / "custody.sqlite")) as src, closing(sqlite3.connect(old / "custody.sqlite")) as dst:
        src.backup(dst)
    new = store.advance(key, sample(4), expected_sequence=1, expected_reference_digest=rec.reference_digest)
    signed2 = receipt(store, new, "anchor", "supervisor", dict(sequence=2, record=new.record_digest), 5)
    _, pin2 = call(path, key, pin, signed2)
    with pytest.raises(ValueError):
        call(path, key, pin)
    with pytest.raises(ValueError):
        anchor(reopen(old), rec, lambda k: call(path, k, pin2), sample(7), "challenge_0000000000000007")
    path.write_bytes(original)
    with pytest.raises(ValueError):
        call(path, key, pin2)
    path.unlink()
    with pytest.raises(ValueError):
        call(path, key, pin2)
    assert not path.exists()
