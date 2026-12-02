"""WP-I I-09 / I-10: one finding per `path:` literal occurrence, never an erased literal.

I-09 (WP-E residual): a relative child route whose nesting only RouteDetector resolves (children bound
through an identifier or a spread) was reported twice: RouteDetector's joined ``client_route`` with
``raw_path`` and ChunkAnalyzer's raw ``route_path`` at the same record line. The engine now also keys
the collapse on that raw path literal at the same occurrence.

I-10 (WP-E Cross-WP 2): after WP-A's EP-06/EP-09, a `path:` key of a request-option object is reported
by the endpoint detector (``api_path`` clue or the target of a request) and again by ChunkAnalyzer's
``route_path``. The clue gives way to the endpoint lane at the same occurrence. WP-E's proposed
one-line ChunkAnalyzer skip would also erase `path:` literals that no other lane reports
(``sdk.call({path})``, plain config objects): those keep their clue (00_WORKPLAN 2.1 P4).
"""

from __future__ import annotations

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity


def _engine(source: str, *, min_confidence: str = "low", without: str | None = None) -> list[Finding]:
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()
    if without is not None:
        engine.rules = [rule for rule in engine.rules if rule.id != without]
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "bundle.js", "h")
    context = AnalysisContext(
        file_url="bundle.js", file_hash="h", source_content=source, is_first_party=True,
    )
    return engine.analyze(ir, context)


def _rows(findings: list[Finding], value_type: str) -> list[tuple[str, int]]:
    return sorted(
        (finding.extracted_value, finding.evidence.line)
        for finding in findings
        if finding.category == Category.ENDPOINT and finding.value_type == value_type
    )


_IDENTIFIER_CHILDREN = (
    "const adminChildren = [\n  {\n    path: 'audit',\n    element: Audit\n  }\n];\n"
    "const router = createBrowserRouter([\n  {\n    path: '/admin',\n    element: Admin,\n"
    "    children: adminChildren\n  }\n]);"
)
_SPREAD_CHILDREN = (
    "const extra = [{path: 'audit', element: Audit}];\n"
    "const router = createBrowserRouter([{path: '/admin', element: Admin, "
    "children: [...extra, {path: 'users', element: U}]}]);\n"
)


# --------------------------------------------------------------------------------------- I-09


@pytest.mark.parametrize("source", [_IDENTIFIER_CHILDREN, _SPREAD_CHILDREN], ids=["identifier", "spread"])
def test_resolved_relative_child_is_one_client_route(source: str) -> None:
    findings = _engine(source)

    assert ("/admin/audit", 2 if source is _IDENTIFIER_CHILDREN else 1) in _rows(findings, "client_route")
    assert _rows(findings, "route_path") == []


def test_the_raw_clue_survives_when_no_structural_route_names_it() -> None:
    findings = _engine(_IDENTIFIER_CHILDREN, without="route-detector")

    assert _rows(findings, "client_route") == []
    assert ("audit", 2) in _rows(findings, "route_path")


def test_the_same_raw_text_on_another_line_is_another_occurrence() -> None:
    source = _IDENTIFIER_CHILDREN + "\nconst settings = {\n  path: 'audit'\n};\n"
    findings = _engine(source)

    assert ("/admin/audit", 2) in _rows(findings, "client_route")
    assert [line for value, line in _rows(findings, "route_path") if value == "audit"] == [15]


def _finding(value_type: str, value: str, line: int, **metadata: object) -> Finding:
    return Finding(
        rule_id="route-detector" if value_type == "client_route" else "chunk-analyzer",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        title=value,
        evidence=Evidence(file_url="bundle.js", file_hash="h", line=line),
        extracted_value=value,
        value_type=value_type,
        metadata=dict(metadata),
    )


def test_collapse_keys_on_file_line_and_raw_literal_only() -> None:
    route = _finding("client_route", "/admin/audit", 2, raw_path="audit")
    same = _finding("route_path", "audit", 2)
    other_line = _finding("route_path", "audit", 3)
    other_file = _finding("route_path", "audit", 2)
    other_file.evidence.file_url = "other.js"
    projected = _finding("route_path", "/x/audit", 2, raw_path="audit")

    kept = RuleEngine._collapse_covered_path_clues([route, same, other_line, other_file, projected])

    assert kept == [route, other_line, other_file, projected]
    # Without a reported structural route nothing collapses (the threshold already ran).
    assert RuleEngine._collapse_covered_path_clues([same]) == [same]


# --------------------------------------------------------------------------------------- I-10


@pytest.mark.parametrize(
    "source,owner",
    [
        ('c.request({method:"GET",path:"/orders"});', ("api_endpoint", "/orders")),
        (
            'const http=require("http");'
            'http.request({hostname:"api.example.com",path:"/api/v1/items",method:"POST"});',
            ("api_path", "/api/v1/items"),
        ),
        ('const o={path:"/api/v2/report",method:"POST"};client.send(o);', ("api_path", "/api/v2/report")),
    ],
    ids=["request-target", "node-http-options", "request-settings-object"],
)
def test_request_option_path_is_reported_once(source: str, owner: tuple[str, str]) -> None:
    findings = _engine(source)

    value_type, value = owner
    assert (value, 1) in _rows(findings, value_type)
    assert _rows(findings, "route_path") == []


@pytest.mark.parametrize(
    "source,value",
    [
        ('sdk.call({path:"/internal/healthz"});', "/internal/healthz"),
        ('const cfg={path:"/admin/exports/full"};', "/admin/exports/full"),
    ],
    ids=["sdk-option", "config-object"],
)
def test_a_path_literal_no_endpoint_lane_reports_keeps_its_clue(source: str, value: str) -> None:
    findings = _engine(source)

    assert _rows(findings, "route_path") == [(value, 1)]
    assert not [
        finding for finding in findings
        if finding.category == Category.ENDPOINT
        and finding.value_type != "route_path"
        and finding.extracted_value == value
    ]


def test_a_request_target_on_another_line_is_not_guessed() -> None:
    # Beautified: the request is reported at its call line, the clue at the `path:` line. The two
    # are not proven to be the same occurrence, so the clue stays (a duplicate, never an erasure).
    findings = _engine('c.request({\n  method: "GET",\n  path: "/orders"\n});\n')

    assert ("/orders", 1) in _rows(findings, "api_endpoint")
    assert _rows(findings, "route_path") == [("/orders", 3)]


def test_only_a_reported_finding_can_cover_a_clue() -> None:
    clue = _finding("route_path", "/api/v1/items", 1)
    owner = _finding("api_path", "/api/v1/items", 1)
    owner.rule_id = "endpoint-detector"
    foreign = _finding("api_path", "/api/v1/items", 1)
    foreign.rule_id = "custom-rule"

    assert RuleEngine._collapse_covered_path_clues([owner, clue]) == [owner]
    # An api_path of another rule is not the endpoint detector's occurrence evidence.
    assert RuleEngine._collapse_covered_path_clues([foreign, clue]) == [foreign, clue]
    # A covering finding removed by the confidence threshold is absent here: the clue stays.
    assert RuleEngine._collapse_covered_path_clues([clue]) == [clue]


def test_threshold_runs_before_the_collapse() -> None:
    findings = _engine(
        'const http=require("http");'
        'http.request({hostname:"api.example.com",path:"/api/v1/items",method:"POST"});',
        min_confidence="high",
    )

    # Both the MEDIUM api_path and the MEDIUM clue are below the threshold: nothing is collapsed
    # into a finding that is not reported.
    assert _rows(findings, "api_path") == []
    assert _rows(findings, "route_path") == []
