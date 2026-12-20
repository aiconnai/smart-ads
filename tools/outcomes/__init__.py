"""Pure offline evaluation of a single complete synthetic revision history."""
from collections.abc import Iterable
from hashlib import sha256

from .admission import SERIES, admit
from .report import project


def evaluate_outcomes(batches: Iterable[bytes], *, scope: str = "suppressed") -> dict:
    """Return a snapshot, never publish. External consumers deduplicate by receipt."""
    if scope != "finance":
        return {"status": "suppressed"}
    accepted = {}
    rejected = []
    unique = set()
    for raw in batches:
        if not isinstance(raw, bytes):
            raise TypeError("expected original bytes for each batch")
        unique.add(raw)
    if not unique:
        return {"disposition": "empty", "rejected": []}
    for raw in unique:
        digest = sha256(raw).hexdigest()
        try:
            data, age = admit(raw)
        except (ValueError, RecursionError):
            rejected.append(digest)
            continue
        accepted[digest] = (data, age)

    diagnostic = {"rejected": sorted(rejected)}
    if not accepted:
        return dict(diagnostic, disposition="rejected")
    keys = {tuple(data[k] for k in SERIES) for data, _ in accepted.values()}
    if len(keys) != 1:
        return dict(diagnostic, disposition="mixed_scope")
    if len({data["batch"] for data, _ in accepted.values()}) != 1:
        return dict(diagnostic, disposition="concurrent", contested=sorted(accepted))

    ordered = sorted((data["revision"], digest) for digest, (data, _) in accepted.items())
    previous, cutoff = 0, ""
    for revision, digest in ordered:
        data, age = accepted[digest]
        if revision == previous or data["cutoff"] < cutoff:
            return dict(diagnostic, disposition="conflict",
                        history_through=max((r for r, _ in ordered if r < revision), default=None),
                        contested=[h for r, h in ordered if r >= revision])
        previous, cutoff = revision, data["cutoff"]
    prior = next(((accepted[h][0], h) for _, h in reversed(ordered[:-1])
                  if all(r["d30"] is not None for r in accepted[h][0]["rows"])), None)
    return dict(diagnostic, disposition="selected", **project(data, age, digest, prior))
