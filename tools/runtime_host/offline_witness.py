"""NON-PRODUCTION. Separate synthetic supervisor process with an append-only reference chain."""
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tools.readiness_ops.ceremony_identity import _digest


def _check(receipt, contract, sequence):
    if (receipt["contract_digest"] != contract or receipt["role"] != "supervisor"
            or receipt["receipt_kind"] != "anchor" or type(receipt["custody_sequence"]) is not int
            or receipt["custody_sequence"] != sequence
            or _digest(receipt["payload"]) != _digest(dict(sequence=sequence, record=receipt["custody_record_digest"]))):
        raise ValueError("invalid witness")


def _chain(seq, prior, current):
    return _digest(dict(sequence=seq, prior=prior, receipt=_digest(current)))


def _read(db, contract):
    digest, count, current = None, 0, None
    for seq, prior, raw in db.execute("SELECT seq, prior, envelope FROM entries ORDER BY seq"):
        if seq != count + 1 or prior != digest:
            raise ValueError("broken chain")
        current = json.loads(raw)
        _check(current, contract, seq)
        count, digest = seq, _chain(seq, prior, current)
    return count, digest, current


def access(path, contract, pin, *, append=None):
    """Only the independent supervisor may append. Readers supply an independently retained pin."""
    path = Path(path).absolute()
    if path.resolve() != path or path.is_symlink() or (append is None and pin is None):
        raise ValueError("missing external reference")
    if append is not None and pin is None:
        _check(append, contract, 1)
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    mode = "ro" if append is None else "rw"
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True, isolation_level=None)) as db:
        if append is not None:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS entries(seq INTEGER PRIMARY KEY, prior TEXT, envelope TEXT NOT NULL)")
        count, digest, current = _read(db, contract)
        if digest != pin:
            raise ValueError("witness rollback or drift")
        if append is not None:
            _check(append, contract, count + 1)
            pending = _chain(count + 1, pin, append)
            expected = dict(contract=contract, pin=pending, receipt=_digest(append))
            _persist(_pending(path, count + 1), expected)
            db.execute("INSERT INTO entries VALUES(?,?,?)", (count + 1, digest, json.dumps(append)))
            db.commit()
            current, digest = append, _digest(append)
        return current, _digest(current) if append is None else _chain(count + 1, pin, current)


def main():
    try:
        if len(sys.argv) != 3:
            return 1
        raw = sys.stdin.buffer.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("oversize")
        args = json.loads(raw)
        if sys.argv[1] == "reserve" and set(args) == {"chain_pin", "signed"}:
            result = reserve(sys.argv[2], **args).name
        elif sys.argv[1] == "confirm" and set(args) == {"contract", "sequence"}:
            result = confirm(sys.argv[2], **args)
        elif sys.argv[1] == "read" and set(args) == {"contract", "pin"}:
            result = access(sys.argv[2], **args)
        elif sys.argv[1] == "append" and set(args) == {"contract", "pin", "append"} and args["append"]:
            result = access(sys.argv[2], **args)
        else:
            return 1
        print(json.dumps(result))
        return 0
    except Exception:
        return 1





def reserve(directory, signed, chain_pin):
    """Supervisor-only durable one-shot claim outside executor storage, never reset on error."""
    root = Path(directory).absolute()
    if root.resolve() != root or not root.is_dir() or root.stat().st_mode & 0o077:
        raise ValueError("private supervisor directory required")
    claim = _digest(dict(contract=signed["contract_digest"], record=signed["custody_record_digest"]))
    path = root / claim.split(":")[1]
    _persist(path, dict(chain=chain_pin, receipt=_digest(signed)))
    return path


def _persist(path, value):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(json.dumps(value, sort_keys=True).encode())
        file.flush()
        os.fsync(file.fileno())
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _pending(path, sequence):
    if type(sequence) is not int or sequence < 1:
        raise ValueError("invalid sequence")
    return Path(path).with_suffix(f".pending-{sequence}.json")


def confirm(path, contract, sequence):
    """Lost append response: verify the prepared chain without issuing another write."""
    pending = json.loads(_pending(path, sequence).read_bytes())
    current, digest = access(path, contract, pending["pin"])
    if (pending["contract"] != contract or current["custody_sequence"] != sequence
            or digest != pending["receipt"]):
        raise ValueError("unconfirmed append")
    return current, pending["pin"]


def intent(claim, data):
    _persist(claim.with_suffix(".intent"), data)


if __name__ == "__main__":
    raise SystemExit(main())
