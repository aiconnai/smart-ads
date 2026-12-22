"""NON-PRODUCTION. One in-memory authority per ceremony, shared by synthetic supervisors."""
from dataclasses import dataclass
import re
from threading import Lock

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from tools.readiness_ops.ceremony import _require
from tools.readiness_ops.ceremony_identity import _digest, _OBSERVATION, _SCHEMA, _STATES, _successor


def _validated(checkpoint, trusted_head_digest):
    # Capture once. No mutable reference from the caller enters custody.
    saved = loads_strict_json(canonicalize_jcs(checkpoint))
    _require(saved["schema"] == _SCHEMA and _digest(saved) == trusted_head_digest)
    for field in ("ceremony_digest", "release_digest", "snapshot", "composition_digest"):
        _require(re.fullmatch("sha256:[0-9a-f]{64}", saved[field]))
    _require(type(saved["sequence"]) is int and 1 <= saved["sequence"] <= _STATES.index(saved["stage"]) + 1)
    if saved["sequence"] == 1:
        _require(saved["stage"] == "new" and saved["predecessor"] is None)
    else:
        _require(re.fullmatch("sha256:[0-9a-f]{64}", saved["predecessor"]))
    _require(type(saved["members"]) is dict and all(
        re.fullmatch("[0-9a-f]{64}", value) for value in saved["members"].values()))
    _require(type(saved["lower_us"]) is int and type(saved["instant_us"]) is int)
    _require(saved["lower_us"] <= saved["instant_us"])
    return saved


def assess(checkpoint, trusted_head_digest):
    """Compare an inspected checkpoint with an independently supplied head, without acquiring it."""
    try:
        _validated(checkpoint, trusted_head_digest)
        status = "PASS"
    except Exception:
        status = "BLOCKED"
    return dict(status=status, synthetic=True, effect_authorized=False, operational="NOT_EVALUATED")


@dataclass(frozen=True, eq=False)
class Lease:
    generation: int


class SimulatedCustody:
    """Model atomic fencing at the sink. The sink accepts only inert markers."""

    def __init__(self):
        self._lock = Lock()
        self._head = self._lease = self._observed = None
        self._markers = []
        self._available = True
        self._revoked = False

    @property
    def markers(self):
        with self._lock:
            return tuple(self._markers)

    def set_available(self, available):
        with self._lock:
            _require(type(available) is bool)
            self._available = available
            if not available:
                self._revoked = True

    def _check(self, lease, expected_digest):
        _require(self._available and lease is not None and lease is self._lease)
        _require(_digest(self._head) == expected_digest)

    def enroll(self, inspection, trusted_digest):
        with self._lock:
            _require(self._available and self._head is None)
            first = _inspection(inspection, trusted_digest)
            _require(first["sequence"] == 1)
            self._head = first
            self._lease = Lease(1)
            self._revoked = False
            return self._lease

    def replace(self, lease, expected_digest):
        """Supervisor only. Also required to explicitly reacquire after an outage."""
        with self._lock:
            self._check(lease, expected_digest)
            self._lease = Lease(lease.generation + 1)
            self._revoked = False
            return self._lease

    def advance(self, lease, inspection, trusted_digest):
        with self._lock:
            current = _inspection(inspection, trusted_digest)
            self._check(lease, current["predecessor"])
            _require(not self._revoked)
            _successor(self._head, current["predecessor"], current)
            _require(_digest(current) == trusted_digest)
            if self._observed is not None:
                _require(all(current[key] >= self._observed[key] for key in ("instant_us", "lower_us")))
            self._head, self._observed = current, None

    def observe(self, lease, inspection, trusted_digest):
        """Retain a later time floor from ``reobserve``. The head and the lease stay unchanged."""
        with self._lock:
            _require(inspection["status"] == "PASS" and inspection["effect_authorized"] is False)
            seen = loads_strict_json(canonicalize_jcs(inspection["observation"]))
            _require(seen["schema"] == _OBSERVATION and _digest(seen) == trusted_digest)
            self._check(lease, seen["head_digest"])
            _require(not self._revoked)
            _require(all(seen[key] == self._head[key]
                         for key in ("ceremony_digest", "release_digest", "snapshot", "stage", "sequence")))
            floor = self._observed or self._head
            _require(seen["instant_us"] > floor["instant_us"] and seen["lower_us"] >= floor["lower_us"])
            self._observed = seen

    def write(self, lease, expected_digest, marker):
        with self._lock:
            self._check(lease, expected_digest)
            _require(not self._revoked and type(marker) is str and marker and marker not in self._markers)
            self._markers.append(marker)


def _inspection(inspection, trusted_digest):
    _require(inspection["status"] == "PASS" and inspection["effect_authorized"] is False)
    _require(inspection["dispatch_available"] is False and inspection["checkpoint_digest"] == trusted_digest)
    return _validated(inspection["checkpoint"], trusted_digest)
