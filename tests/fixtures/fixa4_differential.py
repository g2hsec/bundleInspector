"""FIX-A4 test-only differential hook: the provenance walk against its reference blocking.

FIX-A4 changed how the walk blocks proven-unreachable code, never what it blocks: a subtree already
blocked on the flow's current site and literal collections is not scanned again
(`_flow_blocked_subtrees`), and a switch blocks the later case tests of a suffix once
(`_flow_native_subtree_blocking`). `reference_walk()` swaps the pre-FIX-A4 behaviour back in: every
block performed in full and every path's original block calls. `trace_walk` records what must be
identical between the two: the clone-meter reading (relative to the start of the walk) at every
charge, the work, every field of every result, the `analysis_incomplete` events and the detector's
per-file walk publications.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, cast

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector

# Detector state a walk publishes for the lanes and `to_finding` (FIX-A3 `_PER_FILE_STATE`).
PUBLICATIONS = (
    "_dead_endpoint_literal_locations", "_graphql_client_calls", "_graphql_flow_documents",
    "_graphql_tag_locations", "_websocket_constructor_confidence_caps", "_websocket_constructor_locations",
    "_websocket_constructor_names", "_websocket_constructor_urls", "_last_http_flow_stats", "_flow_work",
    "_flow_has_static_arrays", "_flow_has_invalidated_static_atob_captures",
    "_flow_xhr_occurrence_counter", "_http_call_info", "_assumed_websocket_sites", "_resolved_site_urls",
)


@contextmanager
def reference_walk() -> Iterator[None]:
    """Run the walk with the pre-FIX-A4 blocking: nothing is ever skipped."""
    with pytest.MonkeyPatch.context() as patch:
        # A fresh record per block, and the switch and statement lists call every block.
        patch.setattr(EndpointDetector, "_flow_blocked_subtrees", lambda self, flow: {})
        patch.setattr(EndpointDetector, "_flow_native_subtree_blocking", lambda self: False)
        yield


def canonical(value: Any, depth: int = 0) -> Any:
    """A comparable rendering of results and publications (sets sorted, objects by fields)."""
    if depth > 40:
        return "<deep>"
    if isinstance(value, dict):
        return sorted(([canonical(k, depth + 1), canonical(v, depth + 1)] for k, v in value.items()), key=repr)
    if isinstance(value, (set, frozenset)):
        return sorted((canonical(v, depth + 1) for v in value), key=repr)
    if isinstance(value, (list, tuple)):
        return [canonical(v, depth + 1) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    fields = getattr(value, "__dict__", None)
    if isinstance(fields, dict) and not isinstance(value, type):
        return [type(value).__name__, canonical(fields, depth + 1)]
    slots = getattr(type(value), "__slots__", None)
    if slots:
        return [type(value).__name__, canonical({slot: getattr(value, slot, None) for slot in slots}, depth + 1)]
    return repr(value)


@dataclass(frozen=True)
class WalkTrace:
    meter: tuple[int, ...]
    work: int
    rows: Any
    events: Any
    publications: Any


def trace_walk(
    source: str,
    *,
    reference: bool = False,
    hinted: bool = False,
    detector: EndpointDetector | None = None,
) -> WalkTrace:
    """One `match` of `source` with the meter recorded at every walk charge."""
    parsed = parse_js(source, language_hint="javascript") if hinted else parse_js(source)
    assert parsed.success and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=source)
    ir = build_ir(parsed.ast, context.file_url, digest)
    active = detector or EndpointDetector()
    meter = endpoint_module._FLOW_CLONE_METER
    readings: list[int] = []
    base = [0]
    native_charge = EndpointDetector._flow_charge

    def recorded(self: EndpointDetector, flow: dict[str, Any]) -> None:
        readings.append(meter.containers - base[0])
        native_charge(self, flow)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(EndpointDetector, "_flow_charge", recorded)
        base[0] = meter.containers
        if reference:
            with reference_walk():
                results = list(active.match(ir, context))
        else:
            results = list(active.match(ir, context))
    rows = canonical([
        [r.rule_id, str(r.category), str(r.severity), str(r.confidence), r.title, r.description,
         r.extracted_value, r.value_type, r.line, r.column, r.ast_node_type, list(r.tags), r.metadata]
        for r in results
    ])
    events = canonical([e for e in context.metadata.get("analysis_incomplete", []) if isinstance(e, dict)])
    publications = canonical({name: getattr(active, name, "<absent>") for name in PUBLICATIONS})
    return WalkTrace(tuple(readings), cast(int, getattr(active, "_flow_work", 0)), rows, events, publications)
