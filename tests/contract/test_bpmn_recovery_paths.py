"""Behavioural BPMN contracts for the recovery paths of the editable Smart Ads map."""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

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


def branch_label(source: str, target: str) -> str:
    flow = ROOT.find(f".//{{*}}sequenceFlow[@sourceRef='{source}'][@targetRef='{target}']")
    assert flow is not None
    return flow.attrib["name"]


def test_credential_gate_and_batch_recording_cannot_be_bypassed() -> None:
    p2 = graph("P02")
    assert "preparo" in p2.nodes["P02_N9"].attrib["name"].lower()
    assert set(p2.incoming["P02_N10"]) == {"P02_N9"}
    assert set(p2.outgoing["P02_N9"]) == {"P02_N10", "P02_X9"}
    for route in ending(p2, "P02_N10") + ending(p2, "P02_X9"):
        ordered(route, "P02_N8", "P02_N9")
    assert set(p2.incoming["P02_X9"]) == {"P02_N9"}

    p9 = graph("P09")
    assert set(p9.incoming["P09_N4"]) == {"P09_Recorded"}
    assert set(p9.incoming["P09_Recorded"]) == {"P09_N3"}
    assert set(p9.outgoing["P09_Recorded"]) == {"P09_N4", "P09_XRecord"}
    assert branch_label("P09_Recorded", "P09_XRecord") == "Não"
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
    assert branch_label("P03_Pinned", "P03_XPinUnknown") == "Incerto"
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


def test_committed_cut_race_rereads_without_writes_or_cas() -> None:
    g = graph("P10")
    assert set(g.outgoing["P10_N4"]) == {"P10_N5", "P10_RereadIntent", "P10_XPlan"}
    assert branch_label("P10_N4", "P10_RereadIntent") == "Validação falhou"
    assert branch_label("P10_Same", "P10_R") == "Sim"
    for route in ending(g, "P10_XPlan"):
        assert route[-2] == "P10_N4" and "P10_RereadIntent" not in route
    assert g.outgoing["P10_RereadIntent"] == ["P10_Same"]
    assert set(g.outgoing["P10_Same"]) == {"P10_R", "P10_X4"}
    assert set(g.incoming["P10_X4"]) == {"P10_Same"}
    assert set(g.incoming["P10_R"]) == {"P10_N2", "P10_Same"}
    assert set(g.incoming["P10_B"]) == {"P10_N7"}
    assert set(g.outgoing["P10_N7"]) == {"P10_N8", "P10_B"}
    forbidden = {"P10_N5", "P10_N6", "P10_N7", "P10_N8", "P10_B", "P10_K", "P10_J"}
    reread = [route for route in routes(g) if "P10_RereadIntent" in route]
    assert {r[-1] for r in reread} == {"P10_E", "P10_Xerr", "P10_X4"}
    for route in reread:
        ordered(route, "P10_N3", "P10_N4", "P10_RereadIntent", "P10_Same")
        assert not forbidden & set(route)
        if route[-1] in {"P10_E", "P10_Xerr"}:
            ordered(route, "P10_Same", "P10_R", "P10_V", route[-1])
    for route in routes(g):
        if "P10_B" in route:
            assert "P10_RereadIntent" not in route and "P10_N2" in route and "P10_N7" in route
        if route[-1] == "P10_N8":
            assert "P10_RereadIntent" not in route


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
