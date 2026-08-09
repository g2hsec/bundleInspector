from __future__ import annotations

import sys
from typing import Any

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.sinks import DomSinkDetector


class _CountingBody(list[Any]):
    def __init__(self, values: list[Any]) -> None:
        super().__init__(values)
        self.index_calls = 0
        self.slice_calls = 0
        self.sliced_items = 0

    def index(
        self,
        value: Any,
        start: int = 0,
        stop: int = sys.maxsize,
    ) -> int:
        self.index_calls += 1
        return super().index(value, start, stop)

    def __getitem__(self, key: int | slice) -> Any:
        value = super().__getitem__(key)
        if isinstance(key, slice):
            self.slice_calls += 1
            self.sliced_items += len(value)
        return value


def test_typed_sink_reachability_does_not_rescan_program_prefixes() -> None:
    size = 32
    source = "\n".join(
        f"const v{index}=location.hash; document.body.innerHTML=v{index};" for index in range(size)
    )
    parsed = parse_js(source, language_hint="javascript")

    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.ast is not None
    body = parsed.ast.get("body")
    assert isinstance(body, list)
    counting_body = _CountingBody(body)
    parsed.ast["body"] = counting_body

    detector = DomSinkDetector()
    nodes = list(detector._iter_nodes(parsed.ast))
    context = AnalysisContext(
        file_url="file:///sink-reachability-performance.js",
        file_hash="sink-reachability-performance",
        source_content=source,
    )

    typed_sites, _constants = detector._typed_call_sites(
        parsed.ast,
        context,
        nodes,
        atob_values={},
    )

    assert len(counting_body) == 2 * size
    assert {
        (name, line) for name, line, _column in typed_sites if name == "__dom_assignment__"
    } == {("__dom_assignment__", line) for line in range(1, size + 1)}
    assert (
        counting_body.index_calls,
        counting_body.slice_calls,
        counting_body.sliced_items,
    ) == (0, 0, 0)
