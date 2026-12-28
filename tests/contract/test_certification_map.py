"""The 7B diagram separates preflight, isolated exercise and post-intent recovery."""
from pathlib import Path
import re
from xml.etree import ElementTree

import pytest

DOCS = Path(__file__).resolve().parents[2] / "docs"
BPMN = DOCS / "bpmn"
ROOT = ElementTree.parse(BPMN / "certificacao-7b.bpmn").getroot()


def test_complete_diagram_and_non_executable_processes():
    processes = ROOT.findall("{*}process")
    assert {p.get("id") for p in processes} == {"Admission", "Pair", "Recovery", "Sealed", "Incident", "PrivateComposition", "AdmissionH2", "SupervisedH22", "ExecutorH23", "ClosureH23", "PairH31", "IntegratedH31"}
    assert all(p.get("isExecutable") == "false" for p in processes)
    participants = ROOT.findall("{*}collaboration/{*}participant")
    assert {p.get("processRef") for p in participants} == {p.get("id") for p in processes}
    plane = ROOT.find(".//{*}BPMNPlane")
    assert plane.get("bpmnElement") == ROOT.find("{*}collaboration").get("id")
    elements = participants + [e for p in processes for e in p if e.get("id")]
    expected = {e.get("id"): "BPMNEdge" if e.tag.endswith("sequenceFlow") else "BPMNShape" for e in elements}
    assert len(plane) == len(elements) == len(expected)
    assert {e.get("bpmnElement"): e.tag.split("}")[-1] for e in plane} == expected


@pytest.mark.parametrize("key", ["Admission", "Pair", "Recovery", "Sealed", "Incident", "PrivateComposition", "AdmissionH2", "SupervisedH22", "ExecutorH23", "ClosureH23", "PairH31", "IntegratedH31",
                                 "IdentityH31", "ProfileH31", "PermitH31", "ContinuityH31"])
def test_stop_at_first_failure_and_never_recollect(key):
    source = {"IdentityH31": "preparacao-7b", "ProfileH31": "preparacao-7b",
              "PermitH31": "preparacao-7b", "ContinuityH31": "continuidade"}.get(key)
    root = ElementTree.parse(BPMN / f"{source}.bpmn").getroot() if source else ROOT
    process = root.find(f"{{*}}process[@id='{key}']")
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
    if key == "PrivateComposition":
        assert "Pipeboard" in nodes["PrivateCompositionStep2"].get("name")
        assert "Sem chamada" in nodes["PrivateCompositionEnd"].get("name")
    if key == "Incident":
        assert "encerramentos" in nodes["IncidentStep3"].get("name")
        assert "Releitura permitida" in nodes["IncidentCheck3"].get("name")
        assert "sem repetir coleta ou publicação" in nodes["IncidentFinish"].get("name")
    if key == "Sealed":
        assert "Sem intenção" in nodes["SealedCheck1"].get("name")
        assert "primeiro CAS" in nodes["SealedFinish"].get("name")
    if key == "Recovery":
        assert "intenção de publicação" in process.get("name")
        assert "sem repetir o CAS" in nodes["RecoveryHold3"].get("name")
    if key == "Pair":
        assert "único" in nodes["PairCheck1"].get("name")
        assert "sem repetir chamadas" in nodes["PairHold1"].get("name")
        assert "recibos duráveis" in process.find("{*}documentation").text
        assert "cliques e gasto" in nodes["PairStep2"].get("name")
        assert "assinaturas" in nodes["PairStep3"].get("name")
        assert "revalidar admissão" in nodes["PairStep3"].get("name")
        assert "sem head" in nodes["PairCheck3"].get("name")
        assert "CAS" in nodes["PairFinish"].get("name")
        assert "fluxo 03" in nodes["PairEnd"].get("name")
    if key == "Admission":
        assert "isolamento" in nodes["AdmissionFinish"].get("name")
        assert "antes da coleta e da publicação" in process.find("{*}documentation").text
        assert "sem conceder efeito" in nodes["AdmissionFinish"].get("name")


@pytest.mark.parametrize("name", ["smart-ads", "campanhas", "preparacao-7b", "certificacao-7b", "outcomes", "continuidade"])
def test_map_has_editable_source_and_pdf(name):
    architecture = (DOCS / "ARCHITECTURE.md").read_text(encoding="utf-8")
    for extension in ("bpmn", "pdf"):
        assert f"(bpmn/{name}.{extension})" in architecture
    pdf = (BPMN / f"{name}.pdf").read_bytes()
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
    # The checked-in renderers emit plain page dictionaries, one per process.
    processes = ElementTree.parse(BPMN / f"{name}.bpmn").getroot().findall("{*}process")
    assert len(re.findall(rb"/Type\s*/Page\b", pdf)) == len(processes)
    if name in ("preparacao-7b", "continuidade"):
        expected = {"preparacao-7b": "Homologation", "continuidade": "Capacity"}
        assert expected[name] in {process.get("id") for process in processes}
    if name == "certificacao-7b":
        assert len(processes) == 12
        assert "PDF em doze páginas" in (DOCS.parent / "README.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["smart-ads", "campanhas", "preparacao-7b", "certificacao-7b", "outcomes", "continuidade"])
def test_every_process_has_consistent_flow_and_diagram_references(name):
    root = ElementTree.parse(BPMN / f"{name}.bpmn").getroot()
    expected = {p.get("id") for p in root.findall("{*}collaboration/{*}participant")}
    for process in root.findall("{*}process"):
        assert process.get("isExecutable") == "false"
        nodes = {e.get("id"): e for e in process if e.get("id") and not e.tag.endswith("sequenceFlow")}
        flows = {e.get("id"): e for e in process.findall("{*}sequenceFlow")}
        assert nodes and flows
        assert all(f.get("sourceRef") in nodes and f.get("targetRef") in nodes for f in flows.values())
        for key, node in nodes.items():
            for direction, attr in (("incoming", "targetRef"), ("outgoing", "sourceRef")):
                assert sorted(ref.text for ref in node.findall("{*}" + direction)) == sorted(
                    fid for fid, flow in flows.items() if flow.get(attr) == key
                )
        expected.update(nodes)
        expected.update(flows)
    plane = root.find(".//{*}BPMNPlane")
    assert sorted(e.get("bpmnElement") for e in plane) == sorted(expected)

@pytest.mark.parametrize("name", ["preparacao-7b", "certificacao-7b", "continuidade"])
def test_h23_titles_and_page_totals(name):
    import zlib
    pdf = (BPMN / f"{name}.pdf").read_bytes()
    processes = ElementTree.parse(BPMN / f"{name}.bpmn").getroot().findall("{*}process")
    streams = []
    for raw in re.findall(rb"\bstream\r?\n(.*?)\nendstream", pdf, re.S):
        try:
            streams.append(zlib.decompress(raw))
        except zlib.error:
            streams.append(raw)
    data = b" ".join(streams)
    for index, process in enumerate(processes, 1):
        label = f"{index:02} / {len(processes):02}".encode()
        assert data.count(label.replace(b" / ", b"   /   ")) + data.count(label.hex().encode()) == 1
        if process.get("id").endswith(("H23", "H31")):
            assert process.get("name").encode("latin-1").hex().encode() in data
        if process.get("id") == "ClosureH23":
            for key, text in (("Hold1", "Isolar, bloquear e manter a reserva"),
                              ("Step2", "Publicar uma vez, isolar e revogar")):
                assert process.find(f"{{*}}task[@id='ClosureH23{key}']").get("name") == text
                assert text.encode().hex().encode() in data
