from types import SimpleNamespace

import pytest

from tests.readiness_ops._h2 import receipt, sample
from tests.readiness_ops.test_private_admission import admission, fresh_decision
from tests.readiness_ops import test_live_certification_service as heads
from tools.readiness_ops import private_supervision as supervision
from tools.readiness_ops.postgres_fence import WriterLease


def setup_run(tmp_path):
    args = admission(tmp_path)
    store, record = args.pop("store"), args["record"]
    lease = WriterLease(args["case"]["contract"]["subject"]["ceremony_digest"], 1, "fixture")
    candidate = dict(lease=lease, identity=heads._IDENT, head=heads._advance(),
                     expected_previous=None, installation="synthetic")

    def approve():
        return sample(5), "challenge_0000000000000005", lambda payload: receipt(
            store, record, "publication", "approver", payload, 4)

    def publish(*args, **kwargs):
        args[0].consume_receipt(args[1], args[2])
        return SimpleNamespace(identity=kwargs["identity"], **{key: getattr(kwargs["head"], key) for key in kwargs["head"].__dataclass_fields__})

    return dict(store=store, admission=args, simulate=lambda _: candidate, approve=approve, publish=publish)


@pytest.mark.usefixtures("fresh_decision")
def test_once(tmp_path):
    run = setup_run(tmp_path)
    report = supervision.run(**run)
    assert report["state"] == "PUBLISHED", report
    assert not report["effect_authorized"] and not report["dispatch_available"]
    assert supervision.run(**run)["state"] == "BLOCKED"


@pytest.mark.usefixtures("fresh_decision")
@pytest.mark.parametrize("where", ["simulate", "approve", "publish"])
def test_uncertain_run_is_never_retried(tmp_path, where):
    args = setup_run(tmp_path)
    called = []

    def fail(*a, **kw):
        called.append(where)
        raise TimeoutError("synthetic private text")

    args[where] = fail
    report = supervision.run(**args)
    assert report["state"] == "QUARANTINED" and report["reconciliation_required"]
    assert "private text" not in str(report)
    assert report["simulated"] == (where != "simulate") and report["run_id"]
    assert supervision.run(**args)["state"] == "BLOCKED"
    assert called == [where]


@pytest.mark.usefixtures("fresh_decision")
def test_invalid_admission_prevents_simulation(tmp_path):
    args = setup_run(tmp_path)
    args["admission"]["approval"] = None
    args["simulate"] = lambda _: pytest.fail("unexpected simulation")
    assert supervision.run(**args)["state"] == "BLOCKED"
