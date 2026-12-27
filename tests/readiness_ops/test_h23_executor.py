import os
import json
import subprocess
import sys
from tests.readiness_ops.test_h22_integration import scenario, flags, enrolled, setup, packet, role_keys
from tests.readiness_ops._h2 import sample, receipt
from tools.runtime_host.offline_executor import simulate
from tools.runtime_host import offline_witness
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.private_publication import payload_for


def package(args):
    store, latest = args.pop("store"), args.pop("latest")
    adm = args["admission"]
    record = adm.pop("record")
    pin = adm.pop("decision_inputs")[2]
    profile = adm["approval"]["payload"]
    result = simulate(profile, adm["case"]["contract"]["subject"], adm["clock"]["at"])
    payload = dict(payload_for(**result), admission=_digest(adm["approval"]), manifest=_digest(profile))
    grant = receipt(store, record, "publication", "approver", payload, 4)
    return dict(args, record=record.envelope, pin_file=pin.name, witness=latest(record.contract_digest),
                clock=sample(5), challenge="challenge_0000000000000005", grant=grant)


def invoke(root, data):
    authority = root.with_name(root.name + "-authority")
    authority.mkdir(mode=0o700, exist_ok=True)
    if "chain" not in data:
        signed = data["witness"][0]
        key = signed["contract_digest"]
        path = authority / "anchor.sqlite"
        if not path.exists():
            offline_witness.access(path, key, None, append=signed)
        data["chain"] = offline_witness.confirm(path, key, 1)[1]
    process = subprocess.run([sys.executable, "-m", "tools.runtime_host.offline_executor", str(root), str(authority)],
                             env=dict(os.environ, PYTHONPATH="src:."), input=json.dumps(data), capture_output=True, text=True, timeout=40)
    report = json.loads(process.stdout)
    assert report["operational"] == "BLOCKED" and not report["effect_authorized"]
    assert process.returncode == int(report["state"] != "PUBLISHED")
    return report


def test_process_once(tmp_path, flags, enrolled):
    data = package(scenario(tmp_path, flags, enrolled))
    link = tmp_path / "result.sqlite"
    link.symlink_to(tmp_path / "missing")
    assert invoke(tmp_path, data)["state"] == "BLOCKED"
    link.unlink()
    assert invoke(tmp_path, dict(data, pin_file="../bad.json"))["state"] == "BLOCKED"
    import shutil
    snapshot = tmp_path.with_name("snapshot")
    shutil.copytree(tmp_path, snapshot)
    report = invoke(tmp_path, data)
    assert report["state"] == "PUBLISHED", report
    assert report["result_digest"] == data["grant"]["payload"]["result"]["content_digest"]
    assert invoke(tmp_path, data)["state"] == "BLOCKED"
    tmp_path.rename(tmp_path.with_name("spent"))
    snapshot.rename(tmp_path)
    assert invoke(tmp_path, data)["state"] == "BLOCKED"
    assert not (tmp_path / "result.sqlite").exists()


def test_lost_grant_quarantines(tmp_path, flags, enrolled):
    data = package(scenario(tmp_path, flags, enrolled))
    link = tmp_path / "result.sqlite"
    link.symlink_to(tmp_path / "missing")
    assert invoke(tmp_path, data)["state"] == "BLOCKED"
    link.unlink()
    assert invoke(tmp_path, dict(data, grant=None))["state"] == "QUARANTINED"
    assert invoke(tmp_path, data)["state"] == "BLOCKED"
    assert not (tmp_path / "result.sqlite").exists()


def test_anchor_advances_during_simulation(tmp_path, flags, enrolled, monkeypatch):
    from tools.runtime_host import offline_executor
    data = package(scenario(tmp_path, flags, enrolled))
    signed = data["witness"][0]
    key = signed["contract_digest"]
    authority = tmp_path.with_name(tmp_path.name + "-supervisor")
    authority.mkdir(mode=0o700)
    path = authority / "anchor.sqlite"
    _, data["chain"] = offline_witness.access(path, key, None, append=signed)
    offline_witness.reserve(authority, signed, data["chain"])
    advanced = []

    def advance(*args):
        # Independent witness changes. Keep the worker's own custody and grant unchanged.
        value = dict(signed, custody_sequence=2, payload=dict(sequence=2, record=signed["custody_record_digest"]))
        advanced.append(offline_witness.access(path, key, data["chain"], append=value))
        return simulate(*args)

    monkeypatch.setattr(offline_executor, "simulate", advance)
    report = offline_executor._run(tmp_path, data, authority)
    assert len(advanced) == 1 and report["state"] == "QUARANTINED"
    assert not (tmp_path / "result.sqlite").exists()
