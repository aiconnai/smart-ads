"""Behavioural BPMN contracts for the recovery paths of the editable Smart Ads map."""
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

import pytest

REPO = Path(__file__).resolve().parents[2]
ROOT = ElementTree.parse(REPO / "docs/bpmn/smart-ads.bpmn")
PLANE = ROOT.find(".//{*}BPMNPlane")
XSI_TYPE = "{http://www.w3.org/2001/XMLSchema-instance}type"
PROCESS_IDS = [process.attrib["id"] for process in ROOT.findall("{*}process")]


@dataclass
class Process:
    nodes: dict[str, ElementTree.Element]
    outgoing: dict[str, list[str]]
    incoming: dict[str, list[str]]

    def kind(self, node: str) -> str:
        return self.nodes[node].tag.rsplit("}", 1)[-1]


def graph(pid: str) -> Process:
    process = ROOT.find(f"{{*}}process[@id='{pid}']")
    assert process is not None, pid
    outgoing, incoming = defaultdict(list), defaultdict(list)
    for flow in process.findall("{*}sequenceFlow"):
        source, target = flow.attrib["sourceRef"], flow.attrib["targetRef"]
        outgoing[source].append(target)
        incoming[target].append(source)
    nodes = {item.attrib["id"]: item for item in process if "id" in item.attrib and not item.tag.endswith("sequenceFlow")}
    return Process(nodes, outgoing, incoming)


def routes(g: Process, start: str | None = None) -> list[tuple[str, ...]]:
    starts = [start] if start else [n for n in g.nodes if g.kind(n) == "startEvent"]

    def walk(node: str, prefix: tuple[str, ...]) -> list[tuple[str, ...]]:
        assert node not in prefix, f"cycle through {node}"
        path = (*prefix, node)
        if not g.outgoing[node]:
            assert g.kind(node) == "endEvent", f"dead end at {node}"
            return [path]
        return [r for nxt in g.outgoing[node] for r in walk(nxt, path)]

    return [r for s in starts for r in walk(s, ())]


def ordered(route: tuple[str, ...], *nodes: str) -> None:
    assert tuple(n for n in route if n in nodes) == nodes, route


def ending(g: Process, end: str) -> list[tuple[str, ...]]:
    found = [r for r in routes(g) if r[-1] == end]
    assert found, end
    return found


def documentation(pid: str) -> list[str]:
    process = ROOT.find(f"{{*}}process[@id='{pid}']")
    assert process is not None, pid
    return (process.findtext("{*}documentation") or "").splitlines()


def code_references(pid: str) -> list[str]:
    lines = documentation(pid)
    stamp = next(i for i, line in enumerate(lines) if line.startswith("Código de referência · "))
    return lines[stamp + 1:]


def node_documentation(node: str) -> list[str]:
    return (graph(node.split("_")[0]).nodes[node].findtext("{*}documentation") or "").splitlines()


def bounds(element: ElementTree.Element) -> tuple[float, float, float, float]:
    box = element.find("{*}Bounds")
    assert box is not None
    return tuple(float(box.attrib[k]) for k in ("x", "y", "width", "height"))


def inside(inner: tuple[float, ...], outer: tuple[float, ...]) -> bool:
    x, y, w, h = inner
    ox, oy, ow, oh = outer
    return ox <= x and x + w <= ox + ow and oy <= y and y + h <= oy + oh


def overlap(a: tuple[float, ...], b: tuple[float, ...]) -> bool:
    return a[0] < b[0] + b[2] and b[0] < a[0] + a[2] and a[1] < b[1] + b[3] and b[1] < a[1] + a[3]


@pytest.mark.parametrize(
    ("source", "branches"),
    [
        ("P01_N1", {"Sim": "P01_N2", "Não": "P01_X1"}),
        ("P01_Pinned", {"Sim": "P01_N2", "Não": "P01_X4"}),
        ("P01_N4", {"Sim": "P01_N5", "Não": "P01_X4"}),
        ("P01_N6", {"Sim": "P01_N7", "Não": "P01_X6", "Incerto": "P01_XReadback"}),
        ("P01_N9", {"Sim": "P01_N10", "Não": "P01_X9"}),
        ("P02_N3", {"Sim": "P02_N4", "Não": "P02_X3"}),
        ("P02_N5", {"Sim": "P02_N6", "Não": "P02_X5"}),
        ("P02_N7", {"Sim": "P02_N8", "Não": "P02_X7"}),
        ("P02_N9", {"Sim": "P02_N10", "Não": "P02_X9"}),
        ("P03_Complete", {"Sim": "P03_Cut", "Não": "P03_XPartial"}),
        ("P03_Committed", {"Sim": "P03_Pin", "Não": "P03_XCut"}),
        ("P03_Pinned", {"Sim": "P03_Ensure", "Recusado": "P03_XPin", "Incerto": "P03_XUncertain"}),
        ("P03_Valid", {"Sim": "P03_Ensure", "Não": "P03_XIntegrity"}),
        ("P03_Verified", {"Íntegro": "P03_Published", "Incerto": "P03_XUncertain", "Inválido": "P03_XIntegrity"}),
        ("P04_N4", {"Sim": "P04_N5", "Não": "P04_X4"}),
        ("P04_N5", {"Sim": "P04_N6", "Não": "P04_X5"}),
        ("P05_Read", {"Sim": "P05_N3", "Não": "P05_XRefuse"}),
        ("P05_N5", {"Sim": "P05_N6", "Não": "P05_XRefuse"}),
        ("P05_Reduced", {"Sim": "P05_N7", "Não": "P05_XRefuse"}),
        ("P05_N9", {"Sim": "P05_N10", "Não": "P05_XRefuse"}),
        ("P06_N4", {"Sim": "P06_N5", "Não": "P06_X4"}),
        ("P06_N8", {"Sim": "P06_N9", "Não": "P06_X4"}),
        ("P07_N6", {"Sim": "P07_N7", "Não": "P07_XInternal"}),
        ("P07_N8", {"Sim": "P07_N9", "Não": "P07_XInternal"}),
        ("P08_R", {"Sim": "P08_F", "Não": "P08_X"}),
        ("P09_N2", {"Sim": "P09_N3", "Não": "P09_X2"}),
        ("P09_Recorded", {"Sim": "P09_N4", "Não": "P09_XDoubt"}),
        ("P09_N5", {"Sim": "P09_N6", "Não": "P09_XDoubt"}),
        ("P09_N7", {"Sim": "P09_N8", "Não": "P09_XDoubt"}),
        ("P09_N9", {"Sim": "P09_N10", "Não": "P09_Read"}),
        ("P09_Confirm", {"Idêntico": "P09_N10", "Ausente ou ilegível": "P09_XDoubt", "Divergente": "P09_XDivergent"}),
        ("P10_N2", {"Sim": "P10_N8", "Integridade": "P10_Xerr", "Não": "P10_N3"}),
        ("P10_N4", {
            "Sucesso": "P10_N5", "TX1 incerta": "P10_ReadIntent",
            "Validação falhou": "P10_RereadCut", "Outro erro": "P10_X4",
        }),
        ("P10_IntentMatches", {
            "Pendente igual": "P10_N5", "Confirmado": "P10_N8", "Ilegível": "P10_Xk",
            "Ausente ou divergente": "P10_X4", "Integridade": "P10_Xerr",
        }),
        ("P10_Same", {"Sim": "P10_N8", "Integridade": "P10_Xerr", "Não": "P10_X4"}),
        ("P10_N7", {"Sim": "P10_N8", "Não": "P10_B"}),
        ("P10_K", {"Confirmado": "P10_N8", "Pendente ou ilegível": "P10_Xk", "Integridade": "P10_Xerr", "Abandonado ou ausente": "P10_XFail"}),
        ("P11_N2", {"Sim": "P11_N3", "Não": "P11_XGateway"}),
        ("P11_N3", {"Campanha": "P11_N4", "Achados": "P11_N5", "Resumo": "P11_N6", "Outro": "P11_XGateway"}),
        ("P11_N8", {"Sim": "P11_N9", "Não": "P11_XGateway"}),
        ("P13_Verified", {"Sim": "P13_Context", "Não": "P13_XRefuse"}),
        ("P13_N3", {"Sim": "P13_N4", "Não": "P13_XRefuse"}),
        ("P13_N8", {"Sim": "P13_N9", "Não": "P13_XRefuse"}),
        ("P14_Observed", {
            "Não aplicado": "P14_NotApplied", "Pendente": "P14_Pending",
            "Idêntico": "P14_Applied", "Divergente ou ilegível": "P14_Stop",
        }),
    ],
)
def test_decision_labels_lead_to_the_correct_destinations(source: str, branches: dict[str, str]) -> None:
    process = ROOT.find(f"{{*}}process[@id='{source.split('_')[0]}']")
    assert process is not None
    gateway = process.find(f"{{*}}exclusiveGateway[@id='{source}']")
    assert gateway is not None and gateway.get("gatewayDirection") == "Diverging"
    flows = process.findall(f"{{*}}sequenceFlow[@sourceRef='{source}']")
    assert sorted((f.attrib["name"], f.attrib["targetRef"]) for f in flows) == sorted(branches.items())
    assert sorted(e.text for e in gateway.findall("{*}outgoing")) == sorted(f.attrib["id"] for f in flows)


def test_gov1_requires_independent_pins_before_cas_and_final_verification_afterwards() -> None:
    g = graph("P01")
    paths = routes(g, "P01_Release")
    assert {path[-1] for path in paths} == {"P01_X4", "P01_X6", "P01_XReadback", "P01_X9", "P01_N10"}
    for path in paths:
        ordered(path, "P01_Release", "P01_CheckPins", "P01_Pinned")
        if path[-1] == "P01_X4":
            assert "P01_N5" not in path
            continue
        ordered(path, "P01_N2", "P01_N4", "P01_N5", "P01_N6")
        if path[-1] in {"P01_X9", "P01_N10"}:
            ordered(path, "P01_N6", "P01_N7", "P01_N9", path[-1])
        if path[-1] in {"P01_X6", "P01_XReadback"}:
            assert path[-2] == "P01_N6"
    assert "reler" in g.nodes["P01_XReadback"].attrib["name"].lower()
    for path in routes(g, "P01_N0"):
        assert "P01_CheckPins" not in path
    assert "sem autorização" in g.nodes["P01_N10"].attrib["name"].lower()


def test_credential_gate_cannot_be_bypassed() -> None:
    p2 = graph("P02")
    assert "preparo" in p2.nodes["P02_N9"].attrib["name"].lower()
    assert set(p2.incoming["P02_N10"]) == {"P02_N9"}
    assert set(p2.outgoing["P02_N9"]) == {"P02_N10", "P02_X9"}
    for route in ending(p2, "P02_N10") + ending(p2, "P02_X9"):
        ordered(route, "P02_N8", "P02_N9")
    assert set(p2.incoming["P02_X9"]) == {"P02_N9"}


def test_batch_recording_cannot_be_bypassed() -> None:
    p9 = graph("P09")
    assert set(p9.incoming["P09_N4"]) == {"P09_Recorded"}
    assert set(p9.incoming["P09_Recorded"]) == {"P09_N3"}
    assert set(p9.outgoing["P09_Recorded"]) == {"P09_N4", "P09_XDoubt"}
    assert p9.kind("P09_Read") == "callActivity" and p9.nodes["P09_Read"].attrib["calledElement"] == "P14"
    for route in ending(p9, "P09_N10"):
        ordered(route, "P09_N3", "P09_Recorded", "P09_N4", "P09_N8", "P09_N9")
    for route in ending(p9, "P09_XDoubt"):
        if "P09_N4" not in route:
            ordered(route, "P09_N3", "P09_Recorded", "P09_XDoubt")
            assert not {"P09_N4", "P09_N8", "P09_N10"} & set(route)
    for route in routes(p9):
        if "P09_Read" in route:
            ordered(route, "P09_N8", "P09_N9", "P09_Read", "P09_Confirm", route[-1])
            assert route[-1] in {"P09_N10", "P09_XDoubt", "P09_XDivergent"}
    assert "consumed" in p9.nodes["P09_XDivergent"].attrib["name"].lower()
    for route in ending(p9, "P09_X2"):
        assert not {"P09_N3", "P09_Recorded", "P09_N8"} & set(route)


def test_lost_pin_acknowledgement_is_terminal_and_never_reaches_ensure() -> None:
    g = graph("P03")
    assert {n for n in g.nodes if g.kind(n) == "startEvent"} == {"P03_Evidence", "P03_Resume"}
    assert "P03_Merge" not in g.nodes
    assert sorted(g.outgoing["P03_Pinned"]) == ["P03_Ensure", "P03_XPin", "P03_XUncertain"]
    assert set(g.incoming["P03_Ensure"]) == {"P03_Pinned", "P03_Valid"}
    for route in ending(g, "P03_XPin"):
        assert route[-2:] == ("P03_Pinned", "P03_XPin") and "P03_Pin" in route
        assert not {"P03_Ensure", "P03_Verified", "P03_Published"} & set(route)
        assert route.count("P03_Evidence") == 1 and "P03_Resume" not in route
    for route in ending(g, "P03_Published"):
        assert ("P03_Pinned" in route) != ("P03_Valid" in route)
        ordered(route, "P03_Pinned" if "P03_Pinned" in route else "P03_Valid", "P03_Ensure")
    for route in routes(g, "P03_Resume"):
        assert not {"P03_Pin", "P03_Pinned"} & set(route)
    assert set(g.incoming["P03_XUncertain"]) == {"P03_Pinned", "P03_Verified"}
    assert set(g.incoming["P03_XIntegrity"]) == {"P03_Valid", "P03_Verified"}


def test_invalid_snapshot_stops_both_publication_and_recovery() -> None:
    g = graph("P03")
    for end in ("P03_XIntegrity", "P03_XUncertain", "P03_Published"):
        paths = ending(g, end)
        assert {path[0] for path in paths} == {"P03_Evidence", "P03_Resume"}
        assert any(path[-3:] == ("P03_Ensure", "P03_Verified", end) for path in paths)
    assert all(
        path[-3:] == ("P03_Ensure", "P03_Verified", "P03_Published")
        for path in ending(g, "P03_Published")
    )
    assert all(
        path[-2:] == ("P03_Pinned", "P03_XUncertain") or path[-3:] == ("P03_Ensure", "P03_Verified", "P03_XUncertain")
        for path in ending(g, "P03_XUncertain")
    )
    assert all(
        path[-2:] == ("P03_Valid", "P03_XIntegrity") or path[-3:] == ("P03_Ensure", "P03_Verified", "P03_XIntegrity")
        for path in ending(g, "P03_XIntegrity")
    )
    assert "investigar" in g.nodes["P03_XIntegrity"].attrib["name"].lower()
    assert "observar" in g.nodes["P03_XUncertain"].attrib["name"].lower()


def test_uncertain_tx1_can_continue_only_with_a_matching_intent() -> None:
    g = graph("P10")
    assert g.kind("P10_ReadIntent") == "callActivity" and g.nodes["P10_ReadIntent"].attrib["calledElement"] == "P14"
    assert g.incoming["P10_ReadIntent"] == ["P10_N4"]
    assert g.outgoing["P10_ReadIntent"] == ["P10_IntentMatches"]
    assert g.incoming["P10_IntentMatches"] == ["P10_ReadIntent"]
    assert set(g.incoming["P10_N5"]) == {"P10_N4", "P10_IntentMatches"}
    for route in routes(g, "P10_ReadIntent"):
        if "P10_N5" in route:
            ordered(route, "P10_ReadIntent", "P10_IntentMatches", "P10_N5", "P10_N7")
        else:
            ordered(route, "P10_ReadIntent", "P10_IntentMatches", route[-1])
            assert route[-1] in {"P10_N8", "P10_Xk", "P10_X4", "P10_Xerr"}


def test_committed_cut_race_rereads_without_writes_or_cas() -> None:
    g = graph("P10")
    assert g.kind("P10_RereadCut") == "callActivity" and g.nodes["P10_RereadCut"].attrib["calledElement"] == "P14"
    assert g.kind("P10_B") == "callActivity" and g.nodes["P10_B"].attrib["calledElement"] == "P14"
    assert set(g.outgoing["P10_RereadCut"]) == {"P10_Same"}
    assert set(g.outgoing["P10_Same"]) == {"P10_N8", "P10_Xerr", "P10_X4"}
    assert set(g.incoming["P10_X4"]) == {"P10_N4", "P10_IntentMatches", "P10_Same"}
    assert set(g.incoming["P10_B"]) == {"P10_N7"}
    assert set(g.outgoing["P10_N7"]) == {"P10_N8", "P10_B"}
    assert set(g.incoming["P10_Xk"]) == {"P10_IntentMatches", "P10_K"}
    assert set(g.incoming["P10_Xerr"]) == {"P10_N2", "P10_IntentMatches", "P10_Same", "P10_K"}
    forbidden = {"P10_N5", "P10_B", "P10_K", "P10_Xk"}
    reread = [route for route in routes(g) if "P10_RereadCut" in route]
    assert {r[-1] for r in reread} == {"P10_N8", "P10_Xerr", "P10_X4"}
    for route in reread:
        ordered(route, "P10_N3", "P10_N4", "P10_RereadCut", "P10_Same", route[-1])
        assert not forbidden & set(route)
    for route in routes(g):
        if "P10_B" in route:
            assert "P10_RereadCut" not in route and "P10_N2" in route and "P10_N5" in route and "P10_N7" in route
            assert route.index("P10_N5") < route.index("P10_B")


def test_invalid_reduction_cannot_lead_to_findings() -> None:
    p5 = graph("P05")
    assert p5.outgoing["P05_N2"] == ["P05_Read"]
    assert set(p5.outgoing["P05_Read"]) == {"P05_N3", "P05_XRefuse"}
    for route in ending(p5, "P05_XRefuse"):
        if "P05_N3" not in route:
            assert not {"P05_N3", "P05_N6", "P05_N7"} & set(route)
    assert set(p5.incoming["P05_N6"]) == {"P05_N5"} and p5.outgoing["P05_N6"] == ["P05_Reduced"]
    assert set(p5.outgoing["P05_Reduced"]) == {"P05_XRefuse", "P05_N7"}
    for route in ending(p5, "P05_N10"):
        ordered(route, "P05_N2", "P05_Read", "P05_N5", "P05_N6", "P05_Reduced", "P05_N7")
    for route in ending(p5, "P05_XRefuse"):
        if route[-2] == "P05_Reduced":
            ordered(route, "P05_N5", "P05_N6", "P05_Reduced", "P05_XRefuse")
            assert "P05_N7" not in route


def test_snapshot_and_identity_checks_precede_row_loading() -> None:
    for pid, node in (("P05", "P05_N2"), ("P06", "P06_N3")):
        caller = graph(pid)
        assert caller.kind(node) == "callActivity" and caller.nodes[node].attrib["calledElement"] == "P13"
    p13 = graph("P13")
    assert p13.outgoing["P13_N1"] == ["P13_Verified"]
    assert set(p13.outgoing["P13_Verified"]) == {"P13_Context", "P13_XRefuse"}
    assert set(p13.incoming["P13_Context"]) == {"P13_Verified"}
    assert set(p13.incoming["P13_N3"]) == {"P13_Context"}
    assert set(p13.incoming["P13_N4"]) == {"P13_N3"}
    assert set(p13.outgoing["P13_N3"]) == {"P13_N4", "P13_XRefuse"}
    for route in ending(p13, "P13_N10"):
        ordered(route, "P13_N1", "P13_Verified", "P13_Context", "P13_N3", "P13_N4")
    for route in ending(p13, "P13_XRefuse"):
        if "P13_Context" not in route:
            assert not {"P13_Context", "P13_N4"} & set(route)
        elif "P13_N4" not in route:
            ordered(route, "P13_N1", "P13_Verified", "P13_Context", "P13_N3", "P13_XRefuse")


def test_hosted_ci_requires_the_full_matrix_and_duckdb() -> None:
    flow = graph("P08")
    branches = {"P08_A", "P08_D"}
    assert flow.kind("P08_G") == flow.kind("P08_J") == "parallelGateway"
    assert flow.nodes["P08_J"].get("gatewayDirection") == "Converging"
    assert set(flow.outgoing["P08_G"]) == set(flow.incoming["P08_J"]) == branches
    assert flow.incoming["P08_T"] == ["P08_J"]
    for route in routes(flow):
        ordered(route, "P08_G", "P08_J", "P08_T")
        assert len(branches.intersection(route)) == 1
    shards = flow.nodes["P08_A"].find("{*}multiInstanceLoopCharacteristics")
    assert shards is not None and shards.get("isSequential") == "false"
    cardinality = shards.find("{*}loopCardinality")
    assert cardinality is not None and (cardinality.text or "").strip() == "4"
    assert cardinality.get(XSI_TYPE) == "bpmn:tFormalExpression"
    assert shards.find("{*}completionCondition") is None
    assert flow.nodes["P08_D"].find("{*}multiInstanceLoopCharacteristics") is None
    assert "(12)" not in flow.nodes["P08_A"].attrib["name"]
    required = (
        ".github/workflows/pytest.yml", ".github/workflows/runtime-postgres.yml",
        ".github/workflows/gov1-etapa11-oci.yml", "tools/ci/run_parallel_pytest.py", "tools/ci/test_weights.json",
        "tools/ci/measure_test_weights.py", "tests/unit/test_parallel_pytest_runner.py",
    )
    assert [path for path in required if path not in code_references("P08")] == []
    assert "tests/unit/test_hosted_pytest.py" in node_documentation("P08_T")
    assert "tests/contract/test_packaging_boundary.py" in node_documentation("P08_D")


def test_ci_documentation_describes_the_measured_weights() -> None:
    text = " ".join(documentation("P08"))
    phrases = (
        "durações medidas em test_weights.json, regeneradas com measure_test_weights.py",
        "Arquivo novo ou sem medida recebe a mediana",
        "Pesos ausentes ou malformados falham fechado",
        "O check pytest exige os quatro shards e a integração",
        "a suíte OCI roda nos PRs do escopo e em todo push para a main",
    )
    assert [phrase for phrase in phrases if phrase not in text] == []


def test_suite_matrix_is_no_longer_a_separate_process() -> None:
    assert "P12" not in PROCESS_IDS
    assert ROOT.find("{*}collaboration/{*}participant[@processRef='P12']") is None
    leftovers = [e for e in ROOT.iter() if "P12_" in e.get("id", "") + e.get("bpmnElement", "")]
    assert leftovers == []


@pytest.mark.parametrize(
    ("end", "name", "sources"),
    [
        ("P03_XUncertain", "Publicação pendente: observar por cut_id (14)", {"P03_Pinned", "P03_Verified"}),
        ("P03_XIntegrity", "Parar e investigar", {"P03_Valid", "P03_Verified"}),
        ("P05_XRefuse", "Recusar análise", {"P05_Read", "P05_N5", "P05_Reduced", "P05_N9"}),
        ("P06_X4", "Recusar montagem", {"P06_N4", "P06_N8"}),
        ("P07_XInternal", "Erro −32603", {"P07_N6", "P07_N8"}),
        ("P11_XGateway", "Erro ao gateway (−32603)", {"P11_N2", "P11_N3", "P11_N8"}),
        ("P09_XDoubt", "Em dúvida (terminal): não reenviar", {"P09_Recorded", "P09_N5", "P09_N7", "P09_Confirm"}),
        ("P13_XRefuse", "Recusar leitura", {"P13_Verified", "P13_N3", "P13_N8"}),
    ],
)
def test_equivalent_ends_share_one_terminal(end: str, name: str, sources: set[str]) -> None:
    g = graph(end.split("_")[0])
    assert g.kind(end) == "endEvent" and g.nodes[end].attrib["name"] == name
    assert set(g.incoming[end]) == sources
    assert [n for n in g.nodes if g.nodes[n].get("name") == name] == [end]


@pytest.mark.parametrize(
    ("node", "removed", "words"),
    [
        ("P01_N2", {"P01_N3"}, ("relógio", "configuração", "inventário", "cadeia", "checkpoint", "artefato")),
        ("P01_N7", {"P01_N8"}, ("revalidar", "provas", "configuração", "observar head", "relógio")),
        ("P02_N1", {"P02_N2"}, ("admissão", "autorização", "vínculo", "frescor inicial")),
        (
            "P04_N1", {"P04_N2", "P04_N3"},
            ("ledger", "cadeia", "consumo de gênese", "recibos", "gerações", "objetos"),
        ),
        ("P04_N6", {"P04_N7"}, ("catálogo", "recibo", "pendentes", "identificador")),
        ("P05_N3", {"P05_N4"}, ("inventário", "política", "escopo", "execução", "resultados")),
        ("P05_N7", {"P05_N8"}, ("avaliar", "achados", "certificação")),
        ("P06_N1", {"P06_N2"}, ("leitor", "política", "assinaturas", "registro privado")),
        ("P06_N5", {"P06_N6", "P06_N7"}, ("inventários", "escopo", "achados", "grafo", "relatórios")),
        ("P10_N5", {"P10_N6"}, ("gravar", "reler objetos", "íntegros", "CAS (TX2)")),
        ("P13_N1", {"P13_N2"}, ("localizador", "snapshot", "Parquet", "histórico de gerações")),
        ("P13_N4", {"P13_N5", "P13_N6", "P13_N7"}, ("manifestos", "partição", "tamanho", "SHA-256", "datas", "digest lógico", "contagem")),
    ],
)
def test_linear_steps_merge_without_losing_their_checks(node: str, removed: set[str], words: tuple[str, ...]) -> None:
    g = graph(node.split("_")[0])
    assert g.kind(node) == "task" and not removed & set(g.nodes)
    name = g.nodes[node].attrib["name"].lower()
    assert [word for word in words if word.lower() not in name] == []
    assert len(g.outgoing[node]) == 1 and len(g.incoming[node]) >= 1


def test_row_bytes_are_rechecked_before_the_data_decision() -> None:
    p13 = graph("P13")
    assert p13.outgoing["P13_N4"] == ["P13_N8"]
    for route in ending(p13, "P13_N10"):
        ordered(route, "P13_N4", "P13_N8", "P13_N9")


def test_uncertain_confirmation_rereads_without_writing() -> None:
    participant = ROOT.find("{*}collaboration/{*}participant[@processRef='P14']")
    assert participant is not None and " ".join(participant.attrib["name"].split()) == "14 · Reler sem repetir"
    g = graph("P14")
    assert {n: (g.kind(n), g.nodes[n].attrib["name"]) for n in g.nodes} == {
        "P14_Start": ("startEvent", "Confirmação incerta"),
        "P14_Read": ("task", "Reler uma vez sem escrever (observe_once)"),
        "P14_Observed": ("exclusiveGateway", "Estado observado?"),
        "P14_NotApplied": ("endEvent", "Não aplicado"),
        "P14_Pending": ("endEvent", "Pendente: retomar pelo pedido"),
        "P14_Applied": ("endEvent", "Aplicado e idêntico"),
        "P14_Stop": ("endEvent", "Divergente ou ilegível: parar"),
    }
    assert sorted(routes(g)) == sorted(
        ("P14_Start", "P14_Read", "P14_Observed", end)
        for end in ("P14_NotApplied", "P14_Pending", "P14_Applied", "P14_Stop")
    )
    text = " ".join(documentation("P14"))
    phrases = (
        "Ele nunca escreve nem repete o efeito",
        "observe_once",
        "ReadbackOutcome: NOT_APPLIED",
        "Não aplicado nunca autoriza repetir no escuro",
        "D4 exige nova verificação",
        "03 retoma pelo cut_id",
        "09 trata consumed e in_doubt como terminais",
    )
    assert [phrase for phrase in phrases if phrase not in text] == []
    assert code_references("P14") == [
        "tools/runtime_readback.py",
        "tools/d4_runtime/readback.py",
        "tools/catalog_runtime/service.py",
        "tools/provider_runtime/executor.py",
    ]


REREAD_OUTCOMES = {
    "P14_NotApplied": (
        "ReadbackOutcome.NOT_APPLIED", "CasOutcome.NOT_APPLIED", "PublicationState.NOT_PINNED",
        "observe_cut", "observe_consumption",
    ),
    "P14_Pending": ("ReadbackOutcome.PENDING", "PublicationState.PINNED_OBJECT_ABSENT", "observe_cut"),
    "P14_Applied": (
        "ReadbackOutcome.APPLIED", "CasOutcome.APPLIED", "PublicationState.PUBLISHED_VERIFIED",
        "observe_cut", "observe_consumption",
    ),
    "P14_Stop": (
        "ReadbackOutcome.DIVERGENT", "CasOutcome.DIVERGENT", "LedgerTamperError",
        "observe_cut", "observe_consumption",
    ),
}


def test_reread_outcomes_name_each_callers_states_in_the_code() -> None:
    sources = "\n".join((REPO / path).read_text(encoding="utf-8") for path in code_references("P14"))
    readers = ("observe_once", "observe_cas_readback", "observe_cut", "observe_publication", "observe_consumption")
    assert node_documentation("P14_Read") == list(readers)
    assert [name for name in readers if not re.search(rf"\bdef {name}\(", sources)] == []
    for end, symbols in REREAD_OUTCOMES.items():
        assert tuple(node_documentation(end)) == symbols, end
        missing = [part for symbol in symbols for part in symbol.split(".") if not re.search(rf"\b{part}\b", sources)]
        assert missing == [], end


@pytest.mark.parametrize(
    ("end", "word"),
    [("P01_XReadback", "reler"), ("P03_XUncertain", "observar")],
)
def test_uncertain_ends_hand_over_to_the_reread_process(end: str, word: str) -> None:
    g = graph(end.split("_")[0])
    name = g.nodes[end].attrib["name"]
    assert g.kind(end) == "endEvent" and "(14)" in name and word in name.lower()


HANDOVERS = {
    "P01_XReadback": "P14", "P02_N10": "P09", "P03_XCut": "P04", "P03_XUncertain": "P14",
    "P09_N0": "P02", "P10_Xk": "P04", "P11_N9": "P07",
}


def test_cross_process_references_are_calls_or_handover_events() -> None:
    calls, handovers = {}, {}
    for process in ROOT.findall("{*}process"):
        for node in process:
            ident, kind, name = node.get("id"), node.tag.rsplit("}", 1)[-1], node.get("name", "")
            assert not re.search(r"\bfluxo\s+\d{2}\b", name, re.IGNORECASE), ident
            if kind == "callActivity":
                calls[ident] = node.attrib["calledElement"]
            refs = [f"P{ref}" for ref in re.findall(r"\((\d{2})\)", name)]
            assert len(refs) <= 1 and set(refs) <= set(PROCESS_IDS) - {process.attrib["id"]}, ident
            if refs and kind == "callActivity":
                assert node.attrib["calledElement"] == refs[0], ident
            elif refs:
                assert kind in {"startEvent", "endEvent"}, ident
                handovers[ident] = refs[0]
    assert calls == {
        "P03_Cut": "P10", "P05_N2": "P13", "P06_N3": "P13", "P07_N7": "P11",
        "P09_Read": "P14", "P10_ReadIntent": "P14", "P10_RereadCut": "P14", "P10_B": "P14",
    }
    assert handovers == HANDOVERS


def test_nodes_do_not_repeat_the_full_process_reference_list() -> None:
    for pid in PROCESS_IDS:
        refs = code_references(pid)
        assert refs, pid
        for nid in graph(pid).nodes:
            doc = node_documentation(nid)
            assert not all(path in doc for path in refs), (pid, nid)


def test_deferred_methods_still_reach_the_gateway_error() -> None:
    other = ROOT.find("{*}process[@id='P11']/{*}sequenceFlow[@sourceRef='P11_N3'][@name='Outro']")
    assert other is not None and other.attrib["targetRef"] == "P11_XGateway"
    text = " ".join(documentation("P11"))
    assert "Conjuntos e anúncios estão adiados na fase 1" in text
    assert "Método indisponível, entrada ausente ou escopo inválido produzem exceção para o gateway" in text


MAPS = ("docs/bpmn/smart-ads.bpmn", "docs/bpmn/campanhas.bpmn")


@pytest.mark.parametrize("bpmn", MAPS)
def test_every_cited_code_path_exists(bpmn: str) -> None:
    cited = set()
    for process in ElementTree.parse(REPO / bpmn).getroot().findall("{*}process"):
        lines = (process.findtext("{*}documentation") or "").splitlines()
        stamps = [i for i, line in enumerate(lines) if line.startswith("Código de referência · ")]
        assert len(stamps) == 1 and lines[stamps[0] + 1:], process.attrib["id"]
        cited.update(lines[stamps[0] + 1:])
        cited.update(line for node in process for line in (node.findtext("{*}documentation") or "").splitlines()
                     if "/" in line)
    assert [path for path in cited if Path(path).is_absolute() or ".." in Path(path).parts] == []
    assert sorted(path for path in cited if not (REPO / path).is_file()) == []


def test_every_element_has_exactly_one_diagram_entry() -> None:
    assert PLANE is not None and PLANE.attrib["bpmnElement"] == ROOT.find("{*}collaboration").attrib["id"]
    expected = {p.attrib["id"]: "BPMNShape" for p in ROOT.findall("{*}collaboration/{*}participant")}
    for process in ROOT.findall("{*}process"):
        for item in process:
            if "id" in item.attrib:
                expected[item.attrib["id"]] = "BPMNEdge" if item.tag.endswith("sequenceFlow") else "BPMNShape"
    found = [(e.attrib["bpmnElement"], e.tag.rsplit("}", 1)[-1]) for e in PLANE]
    assert sorted(found) == sorted(expected.items())


@pytest.mark.parametrize("pid", PROCESS_IDS)
def test_shapes_stay_inside_their_pool_without_overlapping(pid: str) -> None:
    shapes = {e.attrib["bpmnElement"]: e for e in PLANE.findall("{*}BPMNShape")}
    edges = {e.attrib["bpmnElement"]: e for e in PLANE.findall("{*}BPMNEdge")}
    pool = bounds(shapes[f"{pid}_Pool"])
    g = graph(pid)
    boxes = {n: bounds(shapes[n]) for n in g.nodes}
    labels = [bounds(label) for n in g.nodes for label in shapes[n].findall("{*}BPMNLabel")]
    assert [n for n, box in boxes.items() if not inside(box, pool)] == []
    assert [box for box in labels if not inside(box, pool)] == []
    names = sorted(boxes)
    assert [(a, b) for i, a in enumerate(names) for b in names[i + 1:] if overlap(boxes[a], boxes[b])] == []
    for flow in ROOT.find(f"{{*}}process[@id='{pid}']").findall("{*}sequenceFlow"):
        points = [(float(w.attrib["x"]), float(w.attrib["y"])) for w in edges[flow.attrib["id"]].findall("{*}waypoint")]
        assert len(points) >= 2 and all(inside((x, y, 0, 0), pool) for x, y in points), flow.attrib["id"]
