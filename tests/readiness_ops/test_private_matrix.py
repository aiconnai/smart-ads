"""H1 private suites must be part of the mandatory PostgreSQL receipt."""
from collections import Counter

from tools.ci.acceptance_evidence import matrix


def test_private_baseline():
    cases, _ = matrix()
    counts = Counter(module for module, _ in cases)
    for name, size in EXPECTED.items():
        assert counts["tests.readiness_ops.test_private_" + name] == size


EXPECTED = {
    "roles": 55,
    "contract": 59,
    "composition": 50,
}
