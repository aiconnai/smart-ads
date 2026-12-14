"""The editable map must distinguish a committed cut from a verified snapshot."""
from pathlib import Path
from xml.etree import ElementTree


def test_publication_paths_preserve_the_retry_boundary() -> None:
    document = ElementTree.parse(Path(__file__).resolve().parents[2] / "docs/bpmn/smart-ads.bpmn")
    process = document.find("{*}process[@id='P03']")
    assert process is not None
    steps = [*process.findall("{*}task"), *process.findall("{*}callActivity")]
    tasks = {step.attrib["id"]: step.attrib["name"] for step in steps}
    cut = process.find("{*}callActivity[@id='P03_Cut']")
    assert cut is not None and cut.attrib["calledElement"] == "P10"
    flows = process.findall("{*}sequenceFlow")
    ends = {end.attrib["id"] for end in process.findall("{*}endEvent")}

    def paths(node: str, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
        assert node not in prefix, "publication must not loop back to collection"
        path = (*prefix, node)
        if node in ends:
            return [path]
        following = [f.attrib["targetRef"] for f in flows if f.attrib["sourceRef"] == node]
        assert following
        return [route for target in following for route in paths(target, path)]

    initial = paths("P03_Evidence")
    recovery = paths("P03_Resume")
    for route in initial + recovery:
        for left, right in zip(route, route[1:]):
            if left in tasks and right in tasks:
                assert tasks[left] != tasks[right], "duplicated consecutive tasks"
    assert all("P03_Cut" not in route and "P03_Pin" not in route for route in recovery)
    assert any(route[-1] == "P03_XCut" and "P03_Ensure" not in route for route in initial)
    for routes, required in ((initial, "P03_Pin"), (recovery, "P03_Recover")):
        assert any(route[-1] == "P03_XUncertain" for route in routes)
        published = [route for route in routes if route[-1] == "P03_Published"]
        assert published
        for route in published:
            assert route.index(required) < route.index("P03_Ensure") < route.index("P03_Verified")
    for route in initial:
        if "P03_Pin" in route:
            assert route.index("P03_Cut") < route.index("P03_Committed") < route.index("P03_Pin")
