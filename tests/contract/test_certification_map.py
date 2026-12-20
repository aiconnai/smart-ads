"""The 7B diagram separates preflight, isolated exercise and post-intent recovery."""
from pathlib import Path
from xml.etree import ElementTree

import pytest

DOCS = Path(__file__).resolve().parents[2] / "docs"
BPMN = DOCS / "bpmn"
ROOT = ElementTree.parse(BPMN / "certificacao-7b.bpmn").getroot()


def test_complete_diagram_and_non_executable_processes():
    processes = ROOT.findall("{*}process")
    assert {p.get("id") for p in processes} == {"Admission", "Pair", "Recovery"}
    assert all(p.get("isExecutable") == "false" for p in processes)
    participants = ROOT.findall("{*}collaboration/{*}participant")
    assert {p.get("processRef") for p in participants} == {p.get("id") for p in processes}
    plane = ROOT.find(".//{*}BPMNPlane")
    assert plane.get("bpmnElement") == ROOT.find("{*}collaboration").get("id")
    elements = participants + [e for p in processes for e in p if e.get("id")]
    expected = {e.get("id"): "BPMNEdge" if e.tag.endswith("sequenceFlow") else "BPMNShape" for e in elements}
    assert len(plane) == len(elements) == len(expected)
    assert {e.get("bpmnElement"): e.tag.split("}")[-1] for e in plane} == expected


@pytest.mark.parametrize("key", ["Admission", "Pair", "Recovery"])
def test_stop_at_first_failure_and_never_recollect(key):
    process = ROOT.find(f"{{*}}process[@id='{key}']")
    nodes = {e.get("id"): e for e in process if e.get("id")}
    flows = process.findall("{*}sequenceFlow")

    def next_steps(name):
        source = key + name
        edges = [e for e in flows if e.get("sourceRef") == source]
        assert {n.text for n in nodes[source].findall("{*}outgoing")} == {e.get("id") for e in edges}
        for edge in edges:
            target = edge.get("targetRef")
            assert edge.get("id") in {n.text for n in nodes[target].findall("{*}incoming")}
        return [(e.get("name"), e.get("targetRef").removeprefix(key)) for e in edges]

    assert next_steps("Start") == [(None, "Step1")]
    for index in range(1, 4):
        assert next_steps(f"Step{index}") == [(None, f"Check{index}")]
        assert nodes[key + f"Check{index}"].tag.endswith("exclusiveGateway")
        assert sorted(next_steps(f"Check{index}")) == [
            ("Não", f"Hold{index}"), ("Sim", f"Step{index + 1}" if index < 3 else "Finish")
        ]
        assert next_steps(f"Hold{index}") == [(None, f"Stop{index}")]
        assert next_steps(f"Stop{index}") == []
        assert nodes[key + f"Stop{index}"].tag.endswith("endEvent")
    assert next_steps("Finish") == [(None, "End")]
    assert next_steps("End") == []
    assert len(flows) == 14
    if key == "Recovery":
        assert "intenção de publicação" in process.get("name")
        assert "sem repetir o CAS" in nodes["RecoveryHold3"].get("name")
    if key == "Pair":
        assert "cliques e gasto" in nodes["PairStep2"].get("name")
        assert "assinaturas" in nodes["PairStep3"].get("name")
        assert "CAS" in nodes["PairFinish"].get("name")
    if key == "Admission":
        assert "sem conceder efeito" in nodes["AdmissionFinish"].get("name")


@pytest.mark.parametrize("name", ["smart-ads", "campanhas", "certificacao-7b", "outcomes"])
def test_map_has_editable_source_and_pdf(name):
    architecture = (DOCS / "ARCHITECTURE.md").read_text(encoding="utf-8")
    for extension in ("bpmn", "pdf"):
        assert f"(bpmn/{name}.{extension})" in architecture
    pdf = (BPMN / f"{name}.pdf").read_bytes()
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
