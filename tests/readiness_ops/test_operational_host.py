from dataclasses import replace

import pytest

from smart_ads.contracts.effects import AuthorizationReceipt
from tests.readiness_ops.test_ceremony import AT, packet, role_keys
from tools.readiness_ops import operational_host as host
from tools.readiness_ops.certification_runner import CertificationRunner


@pytest.fixture
def setup(tmp_path, packet):
    _, evidence, pins = packet
    journal = tmp_path.resolve() / "private"
    journal.mkdir(mode=0o700)
    a, b = [AuthorizationReceipt.from_dict(evidence[k], require_signed=True) for k in ("candidate", "reference")]
    run = a.migration_run_context_locator.content_digest
    lock = journal / "executor.lock"
    lock.write_text(run)
    lock.chmod(0o600)
    config = host.HostContract(journal, run, host.checkpoint_digest(journal, run),
                               a.subject.provider_target_ref, b.subject.provider_target_ref,
                               persistent=True, fenced=True, supervised=True)

    def check(expected="BLOCKED", *, docs=evidence, at=AT, **changes):
        result = host.assess(replace(config, **changes), docs, pins, at=at, uncertainty_ms=0)
        assert result["status"] == expected, result
        assert result["effect_authorized"] is False
        assert str(journal) not in str(result)
        return result

    return config, lock, check, evidence


def test_inventory_and_host_are_both_required(setup):
    config, lock, check, evidence = setup
    check("PASS")
    for field in ("persistent", "fenced", "supervised"):
        check(**{field: False})
        check(**{field: 1})
    check(checkpoint_digest="sha256:" + "0" * 64)
    check(candidate_target=config.reference_target)
    check(reference_target="")
    check(run_digest="sha256:" + "1" * 64)
    check(at="2026-11-12T04:12:00Z")
    for side in ("candidate", "reference"):
        check(docs={k: v for k, v in evidence.items() if k != side})
    assert list(config.journal.iterdir()) == [lock]


def test_lock_cannot_be_stolen_or_recreated(setup):
    config, lock, check, _ = setup
    with host._exclusive(config.journal, config.run_digest):
        check()
    check("PASS")
    lock.unlink()
    check()
    assert not lock.exists()


@pytest.mark.parametrize("problem", ["public", "alias", "missing", "link", "foreign", "changed", "other"])
def test_reject_unsafe_journal(setup, problem):
    config, lock, check, _ = setup
    journal = config.journal
    other = journal.parent / "other"
    if problem == "public":
        journal.chmod(0o755)
    elif problem == "alias":
        other.symlink_to(journal)
        journal = other
    elif problem == "missing":
        journal = other
    elif problem == "link":
        lock.rename(other)
        lock.symlink_to(other)
    elif problem == "foreign":
        other.hardlink_to(lock)
    elif problem == "changed":
        lock.write_text("wrong run")
    else:
        (journal / "unknown").touch()
    check(journal=journal)


def test_existing_intent_never_admits_a_fresh_start(setup):
    config, _, check, _ = setup
    CertificationRunner(config.journal, config.run_digest)._write("collect")
    assert check()["journal_state"] == "collection_in_doubt"
