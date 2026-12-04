#!/usr/bin/env python3
"""Check the bundled Grafana dashboard against the server metric instruments."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILTERS = 'source=~"${source}",deployment_id=~"${deployment_id}"'


def emitted_names() -> set[str]:
    instruments = (ROOT / "crates/owlauth-server/src/telemetry/mod.rs").read_text(encoding="utf-8")
    # Read the actual declarations rather than maintaining a second catalog in the test.
    definitions = {
        r'\.u64_counter\("(owlauth_\w+)"\)': ("_total",),
        r'\.(?:u64_observable_gauge|i64_up_down_counter)\("(owlauth_\w+)"\)': ("",),
        r'histogram\(\s*"(owlauth_\w+)"': ("_bucket", "_sum", "_count"),
    }
    return {
        name + suffix
        for pattern, suffixes in definitions.items()
        for name in re.findall(pattern, instruments)
        for suffix in suffixes
    }


def check() -> None:
    path = ROOT / "deploy/grafana/owlauth-overview.json"
    dashboard = json.loads(path.read_text(encoding="utf-8"))
    assert dashboard["schemaVersion"] == 39 and dashboard["uid"] == "owlauth-overview"
    names = emitted_names()
    variables = {item["name"]: item for item in dashboard["templating"]["list"]}
    assert variables["datasource"]["type"] == "datasource"
    assert variables["datasource"]["query"] == "prometheus"
    for name in ("source", "deployment_id"):
        variable = variables[name]
        assert variable["definition"] == f"label_values(owlauth_info, {name})"
        assert "owlauth_info" in names
        assert variable["includeAll"] and variable["multi"] and variable["allValue"] == ".*"

    panels = dashboard["panels"]
    assert len({panel["id"] for panel in panels}) == len(panels)
    occupied = set()
    rows = []
    for panel in panels:
        pos = panel["gridPos"]
        x, y, width, height = (pos[key] for key in ("x", "y", "w", "h"))
        title = panel["title"]
        assert 0 <= x < x + width <= 24 and 0 <= y < y + height, title
        cells = {(col, row) for col in range(x, x + width) for row in range(y, y + height)}
        assert not occupied & cells, f"Overlapping panel: {title}"
        occupied |= cells
        if panel["type"] == "row":
            assert x == 0 and width == 24 and height == 1
            assert not panel["collapsed"] and not panel["panels"]
            rows.append([])
        else:
            assert panel["datasource"] == {"type": "prometheus", "uid": "${datasource}"}
            rows[-1].append((width, height))
        for query in panel.get("targets", []):
            expr = query["expr"]
            referenced = set(re.findall(r"\bowlauth_\w+", expr))
            assert referenced and referenced <= names, (title, referenced - names)
            assert ":regex" not in expr and FILTERS in expr, title
    assert rows == [
        [(4, 4)] * 6,
        [(12, 8)] * 2,
        [(16, 8), (8, 8)],
        [(12, 8)] * 2,
        [(12, 8)] * 2,
        [(8, 8)] * 3,
    ]
    assert len(occupied) == 24 * (1 + max(row for _, row in occupied)), "Empty grid cells"
    print(f"Validated {len(panels)} Grafana panels and their emitted metric names")


if __name__ == "__main__":
    check()
