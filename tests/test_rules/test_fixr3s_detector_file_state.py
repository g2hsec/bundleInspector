"""FIX-R3S (reviewer R4 S-1): a reused RouteDetector / ContextFilter carries nothing from the previous file.

One detector serves every file of its engine, of a worker process and of a validation run. A partial,
empty or regex-fallback file returned from ``RouteDetector.match`` before the route graph was rebuilt,
so the previous file's AST graph (``_node_order``, ``_parent_node``, ``_named_nodes``, ...) stayed alive
through it; ``ContextFilter`` kept the last file's whole source and lines in its line caches. Results
never differed; the cost was peak worker memory. ``match`` / ``filter_findings`` now start from a fresh
state (the FIX-A3 pattern: an explicit per-file state list, names removed, containers never mutated).
The secret, flag and public-config detectors keep no per-file instance state; the engine-level
comparison below covers them as well.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity

_ROUTES = (
    'import { createBrowserRouter } from "react-router-dom";\n'
    "const AdminPanel = () => null;\n"
    "const router = createBrowserRouter([\n"
    '  { path: "/admin/users", element: AdminPanel },\n'
    '  { path: "/billing/invoices/:invoiceId", element: AdminPanel },\n'
    "]);\n"
    "export default router;\n"
)
_VUE = (
    'import { createRouter } from "vue-router";\n'
    'export default createRouter({ routes: [{ path: "/settings/security", component: {} }] });\n'
)
_SECRETS = (
    'const cfg = { github: { token: "gh" + "p_" + "R8xvT2mQ9pL4kZ7wY3nB6cF1hJ5sD0aG2eUi" } };\n'
    'if (window.ldClient.variation("enable-admin-export", false)) { console.log(cfg); }\n'
)
_FILES: dict[str, str] = {
    "routes": _ROUTES,
    "vue": _VUE,
    "secrets_flags": _SECRETS,
    "syntax_error": "var a = ;\nfunction (\n",
    "empty": "",
    "whitespace": "\n\n",
    "tiny": "var x = 1;\n",
}
_OWNED_RULES = {"route-detector", "flag-detector", "secret-detector", "public-config-detector"}


def _prepare(source: str, name: str) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    digest = hashlib.sha256(source.encode()).hexdigest()
    ir = build_ir(parsed.ast if parsed.ast is not None else {}, f"{name}.js", digest)
    context = AnalysisContext(
        file_url=f"{name}.js", file_hash=digest, source_content=source, is_first_party=True,
    )
    return ir, context


def _row(result: Any) -> tuple[Any, ...]:
    return (
        result.value_type,
        result.extracted_value,
        result.line,
        result.column,
        result.severity.value,
        result.confidence.value,
        json.dumps(result.metadata, sort_keys=True, default=str),
    )


def _route_view(detector: RouteDetector, name: str) -> tuple[list[Any], list[str]]:
    ir, context = _prepare(_FILES[name], name)
    rows = sorted(_row(result) for result in detector.match(ir, context))
    notes = sorted(
        json.dumps(event, sort_keys=True, default=str)
        for event in context.metadata.get("analysis_incomplete", [])
    )
    return rows, notes


@pytest.mark.parametrize(("first", "second"), list(itertools.permutations(_FILES, 2)))
def test_a_reused_route_detector_yields_what_a_fresh_detector_yields(first: str, second: str) -> None:
    reused = RouteDetector()
    _route_view(reused, first)

    assert _route_view(reused, second) == _route_view(RouteDetector(), second)


def _engine_view(engine: RuleEngine, name: str) -> tuple[list[Any], list[str]]:
    ir, context = _prepare(_FILES[name], name)
    rows = sorted(
        (finding.rule_id, *_row_finding(finding))
        for finding in engine.analyze(ir, context)
        if finding.rule_id in _OWNED_RULES
    )
    notes = sorted(
        json.dumps(event, sort_keys=True, default=str)
        for event in context.metadata.get("analysis_incomplete", [])
    )
    return rows, notes


def _row_finding(finding: Finding) -> tuple[Any, ...]:
    return (
        finding.value_type,
        finding.extracted_value,
        finding.evidence.line,
        finding.evidence.column,
        finding.severity.value,
        finding.confidence.value,
        tuple(sorted(finding.tags)),
    )


def _new_engine() -> RuleEngine:
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    return engine


@pytest.mark.parametrize(
    ("first", "second"),
    list(itertools.permutations(["routes", "secrets_flags", "syntax_error", "empty"], 2)),
)
def test_a_reused_engine_yields_what_a_fresh_engine_yields_for_owned_detectors(first: str, second: str) -> None:
    reused = _new_engine()
    _engine_view(reused, first)

    assert _engine_view(reused, second) == _engine_view(_new_engine(), second)


def test_route_detector_per_file_state_list_is_exact() -> None:
    names = RouteDetector._PER_FILE_STATE
    assert len(set(names)) == len(names)
    # The fresh detector's whole instance state is the per-file list (nothing else survives files).
    assert set(vars(RouteDetector())) == set(names)


def test_no_attribute_of_a_previous_file_is_retained_at_the_next_match() -> None:
    class Custom(RouteDetector):
        pass

    for detector in (RouteDetector(), Custom()):
        for name in _FILES:
            _route_view(detector, name)
            assert set(vars(detector)) <= set(RouteDetector._PER_FILE_STATE)
            after_file = dict(vars(detector))
            detector._forget_previous_file()
            fresh = vars(RouteDetector())
            for attribute, value in vars(detector).items():
                assert attribute in fresh
                if isinstance(value, (dict, list, set)):
                    assert value == fresh[attribute], attribute
                    # A new container, never the previous file's one.
                    assert value is not after_file[attribute] or not after_file[attribute], attribute


def test_a_partial_file_releases_the_previous_route_graph() -> None:
    detector = RouteDetector()
    _route_view(detector, "routes")
    assert detector._node_order and detector._parent_node and detector._named_nodes

    _route_view(detector, "syntax_error")

    assert not detector._node_order
    assert not detector._parent_node
    assert not detector._named_nodes


def test_forgetting_a_file_never_mutates_what_its_results_hold() -> None:
    detector = RouteDetector()
    _route_view(detector, "routes")
    graphs = {
        name: getattr(detector, name)
        for name in ("_node_order", "_parent_node", "_named_nodes", "_scopes", "_node_scope")
    }
    snapshots = {name: (dict(value) if isinstance(value, dict) else list(value)) for name, value in graphs.items()}

    _route_view(detector, "vue")
    _route_view(detector, "syntax_error")

    for name, value in graphs.items():
        assert value == snapshots[name] and value, name


def test_a_files_own_route_state_stays_readable_after_its_match() -> None:
    detector = RouteDetector()
    rows, _notes = _route_view(detector, "routes")

    assert rows
    assert detector._named_nodes and detector._context is not None


# ---------------------------------------------------------------------------------- ContextFilter


def _secret(value: str, line: int = 1) -> Finding:
    return Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Hardcoded Api Key",
        evidence=Evidence(file_url="a.js", file_hash="h", line=line, snippet=f'apiKey="{value}"'),
        extracted_value=value,
        value_type="api_key",
    )


def test_context_filter_keeps_no_source_after_filtering() -> None:
    source = '// apiKey="Zx81kQpT7mV3nB6cF1hJ5sD0aG2e"\nconst apiKey = "Qv7N10062Zx4P8mK2rT6wY9cH3s";\n'
    context_filter = ContextFilter()

    context_filter.filter_findings(
        [_secret("Zx81kQpT7mV3nB6cF1hJ5sD0aG2e"), _secret("Qv7N10062Zx4P8mK2rT6wY9cH3s", 2)],
        source_content=source,
        file_url="a.js",
    )

    assert not set(ContextFilter._PER_FILE_STATE) & set(vars(context_filter))
    assert set(vars(context_filter)) == set(vars(ContextFilter()))


@pytest.mark.parametrize(("first", "second"), list(itertools.permutations(["comment", "code"], 2)))
def test_a_reused_context_filter_decides_like_a_fresh_one(first: str, second: str) -> None:
    sources = {
        "comment": '// apiKey="Zx81kQpT7mV3nB6cF1hJ5sD0aG2e"\n',
        "code": 'const apiKey = "Zx81kQpT7mV3nB6cF1hJ5sD0aG2e";\n',
    }

    def view(context_filter: ContextFilter, name: str) -> list[tuple[str, str]]:
        kept = context_filter.filter_findings(
            [_secret("Zx81kQpT7mV3nB6cF1hJ5sD0aG2e")], source_content=sources[name], file_url="a.js",
        )
        return [(f.extracted_value, f.confidence.value) for f in kept]

    reused = ContextFilter()
    view(reused, first)
    assert view(reused, second) == view(ContextFilter(), second)


def test_context_filter_line_cache_still_serves_direct_callers() -> None:
    source = 'line0\n/* c1\n c2 */\nline4\n'
    context_filter = ContextFilter()

    assert context_filter._is_line_in_block_comment(source, 2) is True
    assert context_filter._is_line_in_block_comment(source, 0) is False
