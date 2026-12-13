"""Behavioural BPMN contracts for the recovery paths of the editable Smart Ads map."""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

import pytest

ROOT = ElementTree.parse(Path(__file__).resolve().parents[2] / "docs/bpmn/smart-ads.bpmn")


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
        ("P03_Pinned", {"Sim": "P03_Merge", "Recusado": "P03_XPin", "Incerto": "P03_XPinUnknown"}),
        ("P03_Valid", {"Sim": "P03_Merge", "Não": "P03_XInvalid"}),
        ("P03_Verified", {"Íntegro": "P03_Published", "Incerto": "P03_XUncertain", "Inválido": "P03_XIntegrity"}),
        ("P05_Read", {"Sim": "P05_N3", "Não": "P05_XRead"}),
        ("P05_N5", {"Sim": "P05_N6", "Não": "P05_X5"}),
        ("P05_Reduced", {"Sim": "P05_N7", "Não": "P05_XReduce"}),
        ("P05_N9", {"Sim": "P05_N10", "Não": "P05_X9"}),
        ("P06_N4", {"Sim": "P06_N5", "Não": "P06_X4"}),
        ("P06_N8", {"Sim": "P06_N9", "Não": "P06_X8"}),
        ("P08_R", {"Sim": "P08_F", "Não": "P08_X"}),
        ("P09_N2", {"Sim": "P09_N3", "Não": "P09_X2"}),
        ("P09_Recorded", {"Sim": "P09_N4", "Não": "P09_XRecord"}),
        ("P09_N5", {"Sim": "P09_N6", "Não": "P09_X5"}),
        ("P09_N7", {"Sim": "P09_N8", "Não": "P09_X7"}),
        ("P09_N9", {"Sim": "P09_N10", "Não": "P09_X9"}),
        ("P10_N2", {"Sim": "P10_R", "Não": "P10_N3"}),
        ("P10_N4", {
            "Sucesso": "P10_N5", "TX1 incerta": "P10_ReadIntent",
            "Validação falhou": "P10_RereadCut", "Outro erro": "P10_XPlan",
        }),
        ("P10_IntentMatches", {"Sim": "P10_N5", "Não": "P10_RereadCut"}),
        ("P10_Same", {"Sim": "P10_R", "Não": "P10_X4"}),
        ("P10_V", {"Sim": "P10_E", "Não": "P10_Xerr"}),
        ("P10_N7", {"Sim": "P10_N8", "Não": "P10_B"}),
        ("P10_K", {"Sim": "P10_J", "Não": "P10_Xk"}),
        ("P13_Verified", {"Sim": "P13_Context", "Não": "P13_XSnapshot"}),
        ("P13_N3", {"Sim": "P13_N4", "Não": "P13_X3"}),
        ("P13_N8", {"Sim": "P13_N9", "Não": "P13_X8"}),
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
        ordered(path, "P01_N2", "P01_N3", "P01_N4", "P01_N5", "P01_N6")
        if path[-1] in {"P01_X9", "P01_N10"}:
            ordered(path, "P01_N6", "P01_N7", "P01_N8", "P01_N9", path[-1])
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
    assert set(p9.outgoing["P09_Recorded"]) == {"P09_N4", "P09_XRecord"}
    for route in ending(p9, "P09_N10"):
        ordered(route, "P09_N3", "P09_Recorded", "P09_N4", "P09_N8")
    for route in ending(p9, "P09_XRecord"):
        ordered(route, "P09_N3", "P09_Recorded", "P09_XRecord")
        assert not {"P09_N4", "P09_N8", "P09_N10"} & set(route)
    for route in ending(p9, "P09_X2"):
        assert not {"P09_N3", "P09_Recorded", "P09_N8"} & set(route)


def test_lost_pin_acknowledgement_is_terminal_and_never_reaches_ensure() -> None:
    g = graph("P03")
    assert {n for n in g.nodes if g.kind(n) == "startEvent"} == {"P03_Evidence", "P03_Resume"}
    assert sorted(g.outgoing["P03_Pinned"]) == ["P03_Merge", "P03_XPin", "P03_XPinUnknown"]
    assert set(g.incoming["P03_Merge"]) == {"P03_Pinned", "P03_Valid"}
    for end in ("P03_XPin", "P03_XPinUnknown"):
        for route in ending(g, end):
            assert route[-2:] == ("P03_Pinned", end) and "P03_Pin" in route
            assert not {"P03_Merge", "P03_Ensure", "P03_Verified", "P03_Published"} & set(route)
            assert route.count("P03_Evidence") == 1 and "P03_Resume" not in route
    for route in ending(g, "P03_Published"):
        assert ("P03_Pinned" in route) != ("P03_Valid" in route)
        ordered(route, "P03_Pinned" if "P03_Pinned" in route else "P03_Valid", "P03_Merge", "P03_Ensure")
    for route in routes(g, "P03_Resume"):
        assert not {"P03_Pin", "P03_Pinned", "P03_XPinUnknown"} & set(route)
    assert set(g.incoming["P03_XUncertain"]) == {"P03_Verified"}


def test_invalid_snapshot_stops_both_publication_and_recovery() -> None:
    g = graph("P03")
    for end in ("P03_XIntegrity", "P03_XUncertain", "P03_Published"):
        paths = ending(g, end)
        assert {path[0] for path in paths} == {"P03_Evidence", "P03_Resume"}
        for path in paths:
            assert path[-3:] == ("P03_Ensure", "P03_Verified", end)
    assert "investigar" in g.nodes["P03_XIntegrity"].attrib["name"].lower()
    assert "retomar" in g.nodes["P03_XUncertain"].attrib["name"].lower()


def test_uncertain_tx1_can_continue_only_with_a_matching_intent() -> None:
    g = graph("P10")
    assert g.incoming["P10_ReadIntent"] == ["P10_N4"]
    assert g.outgoing["P10_ReadIntent"] == ["P10_IntentMatches"]
    assert g.incoming["P10_IntentMatches"] == ["P10_ReadIntent"]
    assert set(g.incoming["P10_N5"]) == {"P10_N4", "P10_IntentMatches"}
    for route in routes(g, "P10_ReadIntent"):
        if "P10_N5" in route:
            ordered(route, "P10_ReadIntent", "P10_IntentMatches", "P10_N5", "P10_N6", "P10_N7")
        else:
            ordered(route, "P10_ReadIntent", "P10_IntentMatches", "P10_RereadCut", "P10_Same")


def test_committed_cut_race_rereads_without_writes_or_cas() -> None:
    g = graph("P10")
    for route in ending(g, "P10_XPlan"):
        assert route[-2] == "P10_N4" and "P10_RereadCut" not in route
    assert g.outgoing["P10_RereadCut"] == ["P10_Same"]
    assert set(g.outgoing["P10_Same"]) == {"P10_R", "P10_X4"}
    assert set(g.incoming["P10_X4"]) == {"P10_Same"}
    assert set(g.incoming["P10_R"]) == {"P10_N2", "P10_Same"}
    assert set(g.incoming["P10_B"]) == {"P10_N7"}
    assert set(g.outgoing["P10_N7"]) == {"P10_N8", "P10_B"}
    forbidden = {"P10_N5", "P10_N6", "P10_N7", "P10_N8", "P10_B", "P10_K", "P10_J"}
    reread = [route for route in routes(g) if "P10_RereadCut" in route]
    assert {r[-1] for r in reread} == {"P10_E", "P10_Xerr", "P10_X4"}
    for route in reread:
        ordered(route, "P10_N3", "P10_N4", "P10_RereadCut", "P10_Same")
        assert not forbidden & set(route)
        if route[-1] in {"P10_E", "P10_Xerr"}:
            ordered(route, "P10_Same", "P10_R", "P10_V", route[-1])
    for route in routes(g):
        if "P10_B" in route:
            assert "P10_RereadCut" not in route and "P10_N2" in route and "P10_N7" in route
        if route[-1] == "P10_N8":
            assert "P10_RereadCut" not in route


def test_invalid_reduction_cannot_lead_to_findings() -> None:
    p5 = graph("P05")
    assert p5.outgoing["P05_N2"] == ["P05_Read"]
    assert set(p5.outgoing["P05_Read"]) == {"P05_N3", "P05_XRead"}
    for route in ending(p5, "P05_XRead"):
        assert not {"P05_N3", "P05_N6", "P05_N7"} & set(route)
    assert set(p5.incoming["P05_N6"]) == {"P05_N5"} and p5.outgoing["P05_N6"] == ["P05_Reduced"]
    assert set(p5.outgoing["P05_Reduced"]) == {"P05_XReduce", "P05_N7"}
    for route in ending(p5, "P05_N10"):
        ordered(route, "P05_N2", "P05_Read", "P05_N5", "P05_N6", "P05_Reduced", "P05_N7")
    for route in ending(p5, "P05_XReduce"):
        ordered(route, "P05_N5", "P05_N6", "P05_Reduced", "P05_XReduce")
        assert "P05_N7" not in route


def test_snapshot_and_identity_checks_precede_row_loading() -> None:
    for pid, node in (("P05", "P05_N2"), ("P06", "P06_N3")):
        caller = graph(pid)
        assert caller.kind(node) == "callActivity" and caller.nodes[node].attrib["calledElement"] == "P13"
    p13 = graph("P13")
    assert p13.outgoing["P13_N2"] == ["P13_Verified"]
    assert set(p13.outgoing["P13_Verified"]) == {"P13_Context", "P13_XSnapshot"}
    for route in ending(p13, "P13_XSnapshot"):
        assert not {"P13_Context", "P13_N4"} & set(route)
    assert set(p13.incoming["P13_Context"]) == {"P13_Verified"}
    assert set(p13.incoming["P13_N3"]) == {"P13_Context"}
    assert set(p13.incoming["P13_N4"]) == {"P13_N3"}
    assert set(p13.outgoing["P13_N3"]) == {"P13_N4", "P13_X3"}
    for route in ending(p13, "P13_N10"):
        ordered(route, "P13_N2", "P13_Verified", "P13_Context", "P13_N3", "P13_N4")
    for route in ending(p13, "P13_X3"):
        ordered(route, "P13_N2", "P13_Verified", "P13_Context", "P13_N3")
        assert "P13_N4" not in route


@pytest.mark.parametrize(
    "pid,branches",
    [("P08", {"P08_A", "P08_D"}), ("P12", {f"P12_Shard{i}" for i in range(4)})],
)
def test_hosted_ci_requires_the_full_matrix_and_duckdb(pid: str, branches: set[str]) -> None:
    flow = graph(pid)
    split, join = f"{pid}_G", f"{pid}_J"
    assert flow.kind(split) == flow.kind(join) == "parallelGateway"
    assert set(flow.outgoing[split]) == set(flow.incoming[join]) == branches
    for route in routes(flow):
        ordered(route, split, join)
        assert len(branches.intersection(route)) == 1
