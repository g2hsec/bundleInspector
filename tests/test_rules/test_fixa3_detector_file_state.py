"""FIX-A3: a reused EndpointDetector yields exactly what a fresh detector yields for every file.

One detector serves every file of its engine, of a worker process and of a validation run. Before FIX-A3
its per-file state survived into the next ``match``: when the next file's provenance walk was skipped,
the previous file's dead-literal locations hid live literals at the same line and column, and its
WebSocket constructor records turned an unrelated ``new X(...)`` at the same location into a
``websocket_url`` row. ``match`` now starts every file from a fresh detector's state
(``EndpointDetector._forget_previous_file``).
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import itertools
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector

_SKIPS = (
    "_http_provenance_can_skip_static_freeze",
    "_http_provenance_can_skip_static_const_arrays",
    "_http_provenance_has_no_request_syntax",
    "_http_provenance_cannot_reach_a_request",
)

# File 1: the walk proves the literal in the constant-false branch dead.
_DEAD = 'if (false) { var unreachable = "/api/stale/dead-literal-xx"; }\nfetch("/api/live/one");\n'
_L = _DEAD.index('"/api/stale/dead-literal-xx"')
# File 1: a WebSocket constructor at line 1, column 8.
_SOCKET = 'var s = new WebSocket("wss://stale.example.test/socket");\n'
# File 1: a GraphQL client the walk authenticates (client call, tag and flow documents).
_GRAPHQL = (
    'import { ApolloClient, gql } from "@apollo/client";\n'
    'const Q = gql`query StaleOp { stale { id } }`;\n'
    'const client = new ApolloClient({ uri: "/graphql" });\nclient.query({ query: Q });\n'
)


def _at_column(head: str, literal: str, tail: str, column: int = _L) -> str:
    """`head` + `literal` + `tail` with the literal starting at `column` of line 1."""
    padding = column - len(head)
    assert padding >= 1
    return head[:-1] + " " * padding + head[-1:] + literal + tail


# File 2 for each skip path. The static-freeze and const-array skips admit literals, so they carry a
# live endpoint literal at the dead literal's location; the no-request-syntax and string-free skips
# admit no string at all.
_SECOND = {
    "_http_provenance_can_skip_static_freeze": _at_column(
        "Object.freeze({path:", '"/api/fresh/literal-path"', "});\n",
    ),
    "_http_provenance_can_skip_static_const_arrays": _at_column(
        "const ROUTES = [", '"/api/fresh/literal-path"', "];\n",
    ),
    "_http_provenance_has_no_request_syntax": "var total = 0;\nfor (var i = 0; i < 3; i++) { total += i; }\n",
    "_http_provenance_cannot_reach_a_request": "var s = new Thing(x); var n = 1 + 2;\n",
}
_ENCODED = base64.b64encode(b"https://example.test/api?token=top-secret").decode()
_PROTECTED = f'fetch(atob("{_ENCODED}")); fetch("/api/public");'
_PLAIN = 'fetch("/api/plain/one", { method: "POST" });\nvar cfg = { url: "/api/plain/config" };\n'


def _prepare(source: str, *, replaced_source: str | None = None) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    digest = hashlib.sha256(source.encode()).hexdigest()
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=source)
    ir = build_ir(parsed.ast, context.file_url, digest)
    if replaced_source is not None:
        # A source that no longer matches its AST: `_match_endpoints` returns before its setup.
        context.source_content = replaced_source
    return ir, context


def _observe(detector: EndpointDetector, source: str, **kwargs: Any) -> tuple[list[Any], list[Any], list[Any]]:
    """Rows, analysis_incomplete notes and converted findings of one `match`."""
    ir, context = _prepare(source, **kwargs)
    results = list(detector.match(ir, context))
    rows = sorted(
        (r.value_type, r.extracted_value, r.confidence.value, str((r.metadata or {}).get("method")), r.line, r.column)
        for r in results
    )
    notes = sorted(
        repr(sorted((str(key), repr(value)) for key, value in event.items()))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )
    findings = sorted(
        (finding.value_type, finding.extracted_value, finding.evidence.snippet if finding.evidence else None)
        for finding in (detector.to_finding(result, context) for result in results)
    )
    return rows, notes, findings


def _skips_taken(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    taken: list[str] = []
    for name in _SKIPS:
        static = isinstance(inspect.getattr_static(EndpointDetector, name), staticmethod)
        native = getattr(EndpointDetector, name)

        def spy(*args: Any, _native: Any = native, _name: str = name, **kwargs: Any) -> bool:
            decided = bool(_native(*args, **kwargs))
            if decided:
                taken.append(_name)
            return decided

        monkeypatch.setattr(EndpointDetector, name, staticmethod(spy) if static else spy)
    return taken


# ----------------------------------------------------------------- a. dead literal through each skip


@pytest.mark.parametrize("skip", _SKIPS)
def test_a_previous_files_dead_literal_never_reaches_the_next_file(monkeypatch: pytest.MonkeyPatch, skip: str) -> None:
    taken = _skips_taken(monkeypatch)
    reused = EndpointDetector()
    _observe(reused, _DEAD)
    assert (1, _L) in reused._dead_endpoint_literal_locations
    taken.clear()

    second = _SECOND[skip]
    reused_view = _observe(reused, second)
    assert taken == [skip]
    assert (1, _L) not in getattr(reused, "_dead_endpoint_literal_locations", frozenset())
    assert reused_view == _observe(EndpointDetector(), second)
    if '"/api/fresh/literal-path"' in second:
        assert ("api_path", "/api/fresh/literal-path", "medium", "None", 1, _L) in reused_view[0]


# --------------------------------------------------------------------- b. WebSocket and GraphQL records


def test_a_previous_files_websocket_constructor_invents_no_row(monkeypatch: pytest.MonkeyPatch) -> None:
    taken = _skips_taken(monkeypatch)
    reused = EndpointDetector()
    assert _observe(reused, _SOCKET)[0] == [("websocket_url", "wss://stale.example.test/socket", "high", "None", 1, 8)]
    taken.clear()

    second = _SECOND["_http_provenance_cannot_reach_a_request"]
    assert second.index("new Thing") == 8
    reused_view = _observe(reused, second)
    assert taken == ["_http_provenance_cannot_reach_a_request"]
    assert reused_view == _observe(EndpointDetector(), second)
    assert reused_view[0] == []
    for name in ("_websocket_constructor_locations", "_websocket_constructor_urls", "_websocket_constructor_names",
                 "_websocket_constructor_confidence_caps"):
        assert not getattr(reused, name, None)


@pytest.mark.parametrize("skip", _SKIPS)
def test_a_previous_files_graphql_client_is_not_this_files_transport(
    monkeypatch: pytest.MonkeyPatch, skip: str,
) -> None:
    taken = _skips_taken(monkeypatch)
    reused = EndpointDetector()
    _observe(reused, _GRAPHQL)
    assert reused._graphql_client_calls and reused._graphql_flow_documents and reused._graphql_tag_locations
    taken.clear()

    second = _SECOND[skip]
    reused_view = _observe(reused, second)
    assert taken == [skip]
    assert reused_view == _observe(EndpointDetector(), second)
    assert reused._file_sends_graphql([]) is EndpointDetector()._file_sends_graphql([]) is False
    assert not getattr(reused, "_graphql_client_calls", None)
    assert not getattr(reused, "_graphql_flow_documents", None)
    assert not getattr(reused, "_graphql_tag_locations", None)


# ------------------------------------------------------------- c. fresh-vs-reused invariant, both orders

_FILES = {
    "dead_literal": {"source": _DEAD},
    "socket": {"source": _SOCKET},
    "graphql": {"source": _GRAPHQL},
    "protected": {"source": _PROTECTED},
    "plain": {"source": _PLAIN},
    "rejected_source": {"source": _PLAIN, "replaced_source": _PLAIN.replace("one", "two")},
    **{skip.removeprefix("_http_provenance_"): {"source": source} for skip, source in _SECOND.items()},
}


@pytest.mark.parametrize(("first", "second"), list(itertools.permutations(_FILES, 2)))
def test_a_reused_detector_yields_what_a_fresh_detector_yields(first: str, second: str) -> None:
    def view(detector: EndpointDetector, name: str) -> tuple[list[Any], list[Any], list[Any]]:
        spec = dict(_FILES[name])
        return _observe(detector, spec.pop("source"), **spec)

    reused = EndpointDetector()
    view(reused, first)
    assert view(reused, second) == view(EndpointDetector(), second)


def test_a_subclass_and_a_custom_instance_dictionary_start_each_file_fresh() -> None:
    class Custom(EndpointDetector):
        pass

    class CustomState(dict):
        pass

    plain = EndpointDetector()
    plain.__dict__ = CustomState(vars(plain))
    for reused in (Custom(), plain):
        _observe(reused, _DEAD)
        second = _SECOND["_http_provenance_can_skip_static_const_arrays"]
        assert _observe(reused, second)[0] == _observe(EndpointDetector(), second)[0]


# ------------------------------------------------------------------------- the reset is structural


def test_every_per_file_attribute_is_forgotten_at_the_next_match() -> None:
    constructor_names = set(vars(EndpointDetector()))

    class Custom(EndpointDetector):
        pass

    for detector in (EndpointDetector(), Custom()):
        for spec in _FILES.values():
            spec = dict(spec)
            _observe(detector, spec.pop("source"), **spec)
            per_file = set(vars(detector)) - constructor_names
            # Every attribute a file leaves behind is one the next `match` removes.
            assert per_file <= set(EndpointDetector._PER_FILE_STATE), per_file - set(EndpointDetector._PER_FILE_STATE)
        detector._forget_previous_file()
        assert set(vars(detector)) == constructor_names
    assert len(set(EndpointDetector._PER_FILE_STATE)) == len(EndpointDetector._PER_FILE_STATE)
    assert not set(EndpointDetector._PER_FILE_STATE) & constructor_names


def test_forgetting_a_file_never_mutates_what_its_results_hold() -> None:
    detector = EndpointDetector()
    _observe(detector, _GRAPHQL)
    documents = detector._graphql_flow_documents
    snapshot = {location: dict(entry) for location, entry in documents.items()}
    sockets = detector._websocket_constructor_urls
    _observe(detector, _SECOND["_http_provenance_cannot_reach_a_request"])
    assert documents == snapshot and documents
    assert sockets == {}


def test_a_files_own_state_stays_readable_after_its_match() -> None:
    detector = EndpointDetector()
    ir, context = _prepare(_PROTECTED)
    results = list(detector.match(ir, context))
    assert detector._accepted_static_atob_source_protection_ranges
    assert detector._last_http_flow_stats["function_index_size"] == 0
    public = next(result for result in results if result.extracted_value == "/api/public")
    assert detector.to_finding(public, context).evidence.snippet == _PROTECTED
