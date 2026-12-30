"""Test-first authority for bounded degraded Route inventory and source recovery."""

from __future__ import annotations

import json
from collections import Counter, OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any, Literal

import pytest

import bundleInspector.parser.js_parser as js_parser_module
import bundleInspector.rules.detectors.public_config as public_config_module
import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.config import Config
from bundleInspector.parser import ast_identity
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Finding,
    IntermediateRepresentation,
    Severity,
)

_FILE_HASH = "route-degraded-authority-hash"
_MISMATCHED_HASH = "route-degraded-authority-mismatch"
_FORGED_ROUTE = "/forged-route-private"
_FORGED_PREFIX = "/forged-prefix-private"
_MAX_EVENT_BYTES = 256
_MAX_EVENT_BATCH_BYTES = 512

_Tier = Literal[
    "hash_mismatch",
    "raw_partial",
    "mutated_value",
    "mutated_coordinate",
]


@pytest.fixture(autouse=True)
def _trees_of_another_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """No tree counts as one this process parsed, so every verdict here comes from a re-parse."""
    monkeypatch.setattr(ast_identity, "_MAX_PARSED_TREES", 0)
    monkeypatch.setattr(ast_identity, "_parsed", OrderedDict())


@dataclass(frozen=True)
class _RouteRow:
    value: str
    line: int
    column: int
    node_type: str
    raw_path: str
    confidence: Confidence
    severity: Severity
    category: Category
    framework: str
    kind: str
    declaration_name: str
    member_name: str
    catalog_size: int
    resolution_status: str
    tags: tuple[str, ...]
    title: str
    description: str
    metadata_json: str


@dataclass(frozen=True)
class _Case:
    case_id: str
    family: str
    source: str
    tier: _Tier
    expected_rows: tuple[_RouteRow, ...]
    forbidden_routes: tuple[str, ...]
    expected_reason: str
    expected_source_binding: bool
    expected_authority_hints: tuple[str | None, ...]
    expected_route_hints: tuple[str | None, ...]
    mutation: tuple[str, str] | None = None

    @property
    def expected_routes(self) -> tuple[str, ...]:
        return tuple(row.value for row in self.expected_rows)


@dataclass(frozen=True)
class _Prepared:
    ir: IntermediateRepresentation
    context: AnalysisContext
    event_protected_values: tuple[str, ...]
    result_forbidden_values: tuple[str, ...]


@dataclass(frozen=True)
class _Observation:
    source_binding_valid: bool
    authority_valid: bool
    routes: tuple[str, ...]
    rows: tuple[_RouteRow, ...]
    events: tuple[dict[str, Any], ...]
    authority_parse_trace: tuple[tuple[str, str | None], ...]
    route_parse_trace: tuple[tuple[str, str | None], ...]
    result_payload_json: str
    static_work: int
    catalog_items: int
    catalog_findings: int
    catalog_paths: int


@dataclass
class _ParseProbe:
    calls: list[tuple[str, str | None]]


@dataclass(frozen=True)
class _EngineObservation:
    source_binding_valid: bool
    authority_valid: bool
    rows: tuple[_RouteRow, ...]
    events: tuple[dict[str, Any], ...]


def _compact_json(value: Any) -> str:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def _route_row(
    value: str,
    *,
    column: int,
    node_type: str,
    member_name: str,
    catalog_size: int,
    sensitive: bool,
) -> _RouteRow:
    framework = "static-catalog"
    kind = "route_catalog"
    tags = ["route", "client-route", framework, kind]
    if sensitive:
        tags.extend(("sensitive-route", "sensitive"))
    metadata = {
        "framework": framework,
        "raw_path": value,
        "parent_path": "",
        "component": None,
        "chunk": None,
        "redirect_to": None,
        "kind": kind,
        "declaration_name": "ROUTES",
        "member_name": member_name,
        "resolution_status": "static",
        "catalog_size": catalog_size,
        "sensitive": sensitive,
        "reachability": "unknown",
    }
    return _RouteRow(
        value=value,
        line=1,
        column=column,
        node_type=node_type,
        raw_path=value,
        confidence=Confidence.MEDIUM,
        severity=Severity.INFO,
        category=Category.ENDPOINT,
        framework=framework,
        kind=kind,
        declaration_name="ROUTES",
        member_name=member_name,
        catalog_size=catalog_size,
        resolution_status="static",
        tags=tuple(tags),
        title=f"Client Route: {value}",
        description=f"{framework} declared client route {value}",
        metadata_json=_compact_json(metadata),
    )


def _finding_expected_rows(rows: tuple[_RouteRow, ...]) -> tuple[_RouteRow, ...]:
    expected: list[_RouteRow] = []
    for row in rows:
        metadata = json.loads(row.metadata_json)
        assert isinstance(metadata, dict)
        metadata["is_first_party"] = True
        expected.append(replace(row, metadata_json=_compact_json(metadata)))
    return tuple(expected)


_DIRECT_OBJECT = 'const ROUTES={Settings:"/settings",Admin:"/admin"};'
_DIRECT_ARRAY = 'const ROUTES=["/settings","/admin"];'
_COMPOSE_OBJECT = (
    'let prefix="/catalog/v1";prefix="/catalog/v2";const ROUTES={Settings:prefix+"/settings"};'
)
_COMPOSE_ARRAY = 'let prefix="/catalog/v1";prefix="/catalog/v2";const ROUTES=[prefix+"/settings"];'
_CONDITIONAL_OBJECT = (
    'const ROUTES={Safe:"/safe",Hidden:(flag?"/conditional-private":"/other-private")};'
)
_CONDITIONAL_ARRAY = 'const ROUTES=["/safe",flag?"/conditional-private":"/other-private"];'

_DIRECT_OBJECT_ROWS = (
    _route_row(
        "/settings",
        column=23,
        node_type="Literal",
        member_name="Settings",
        catalog_size=2,
        sensitive=True,
    ),
    _route_row(
        "/admin",
        column=41,
        node_type="Literal",
        member_name="Admin",
        catalog_size=2,
        sensitive=True,
    ),
)
_DIRECT_ARRAY_ROWS = (
    _route_row(
        "/settings",
        column=14,
        node_type="Literal",
        member_name="0",
        catalog_size=2,
        sensitive=True,
    ),
    _route_row(
        "/admin",
        column=26,
        node_type="Literal",
        member_name="1",
        catalog_size=2,
        sensitive=True,
    ),
)
_COMPOSE_OBJECT_ROWS = (
    _route_row(
        "/catalog/v2/settings",
        column=69,
        node_type="BinaryExpression",
        member_name="Settings",
        catalog_size=1,
        sensitive=True,
    ),
)
_COMPOSE_ARRAY_ROWS = (
    _route_row(
        "/catalog/v2/settings",
        column=60,
        node_type="BinaryExpression",
        member_name="0",
        catalog_size=1,
        sensitive=True,
    ),
)


_ValidBindingSpec = tuple[
    str,
    str,
    str,
    tuple[_RouteRow, ...],
    tuple[str, ...],
]

_VALID_BINDING_SPECS: tuple[_ValidBindingSpec, ...] = (
    (
        "direct-object",
        "direct",
        _DIRECT_OBJECT,
        _DIRECT_OBJECT_ROWS,
        (),
    ),
    (
        "direct-array",
        "direct",
        _DIRECT_ARRAY,
        _DIRECT_ARRAY_ROWS,
        (),
    ),
    (
        "composition-object",
        "composition",
        _COMPOSE_OBJECT,
        _COMPOSE_OBJECT_ROWS,
        ("/catalog/v1/settings",),
    ),
    (
        "composition-array",
        "composition",
        _COMPOSE_ARRAY,
        _COMPOSE_ARRAY_ROWS,
        ("/catalog/v1/settings",),
    ),
    (
        "hole-array",
        "hole-negative",
        'const ROUTES=["/safe",,];',
        (
            _route_row(
                "/safe",
                column=14,
                node_type="Literal",
                member_name="0",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        (),
    ),
    (
        "spread-object",
        "spread-negative",
        'const hidden={Private:"/spread-private"};const ROUTES={Safe:"/safe",...hidden};',
        (
            _route_row(
                "/safe",
                column=60,
                node_type="Literal",
                member_name="Safe",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/spread-private",),
    ),
    (
        "spread-array",
        "spread-negative",
        'const hidden=["/spread-private"];const ROUTES=["/safe",...hidden];',
        (
            _route_row(
                "/safe",
                column=47,
                node_type="Literal",
                member_name="0",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/spread-private",),
    ),
    (
        "dynamic-object",
        "dynamic-negative",
        'const ROUTES={Safe:"/safe",Hidden:loadRoute("/dynamic-private")};',
        (
            _route_row(
                "/safe",
                column=19,
                node_type="Literal",
                member_name="Safe",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/dynamic-private",),
    ),
    (
        "dynamic-array",
        "dynamic-negative",
        'const ROUTES=["/safe",loadRoute("/dynamic-private")];',
        (
            _route_row(
                "/safe",
                column=14,
                node_type="Literal",
                member_name="0",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/dynamic-private",),
    ),
    (
        "accessor-object",
        "accessor-negative",
        'const ROUTES={Safe:"/safe",get Hidden(){return "/accessor-private"}};',
        (
            _route_row(
                "/safe",
                column=19,
                node_type="Literal",
                member_name="Safe",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/accessor-private",),
    ),
    (
        "side-effect-object",
        "side-effect-negative",
        'const ROUTES={Safe:"/safe",Hidden:(fetch("/side-private"),"/result-private")};',
        (
            _route_row(
                "/safe",
                column=19,
                node_type="Literal",
                member_name="Safe",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/side-private", "/result-private"),
    ),
    (
        "side-effect-array",
        "side-effect-negative",
        'const ROUTES=["/safe",(fetch("/side-private"),"/result-private")];',
        (
            _route_row(
                "/safe",
                column=14,
                node_type="Literal",
                member_name="0",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/side-private", "/result-private"),
    ),
    (
        "conditional-object",
        "conditional-negative",
        _CONDITIONAL_OBJECT,
        (
            _route_row(
                "/safe",
                column=19,
                node_type="Literal",
                member_name="Safe",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/conditional-private", "/other-private"),
    ),
    (
        "conditional-array",
        "conditional-negative",
        _CONDITIONAL_ARRAY,
        (
            _route_row(
                "/safe",
                column=14,
                node_type="Literal",
                member_name="0",
                catalog_size=1,
                sensitive=False,
            ),
        ),
        ("/conditional-private", "/other-private"),
    ),
)


def _valid_binding_cases() -> Iterator[_Case]:
    tiers: tuple[tuple[_Tier, str], ...] = (
        ("hash_mismatch", "file_hash_mismatch"),
        ("raw_partial", "partial_ast_authority"),
    )
    for tier, reason in tiers:
        for case_id, family, source, expected_rows, forbidden in _VALID_BINDING_SPECS:
            yield _Case(
                case_id=f"{tier}-{case_id}",
                family=family,
                source=source,
                tier=tier,
                expected_rows=expected_rows,
                forbidden_routes=forbidden,
                expected_reason=reason,
                expected_source_binding=True,
                expected_authority_hints=(None,),
                expected_route_hints=(),
            )


_RECOVERY_CASES = (
    _Case(
        case_id="mutated-value-direct-object",
        family="authenticated-recovery",
        source=_DIRECT_OBJECT,
        tier="mutated_value",
        expected_rows=_DIRECT_OBJECT_ROWS,
        forbidden_routes=(_FORGED_ROUTE,),
        expected_reason="coordinate_ast_structure_invalid",
        expected_source_binding=False,
        expected_authority_hints=(None, "javascript"),
        expected_route_hints=(),
        mutation=("/settings", _FORGED_ROUTE),
    ),
    _Case(
        case_id="mutated-value-direct-array",
        family="authenticated-recovery",
        source=_DIRECT_ARRAY,
        tier="mutated_value",
        expected_rows=_DIRECT_ARRAY_ROWS,
        forbidden_routes=(_FORGED_ROUTE,),
        expected_reason="coordinate_ast_structure_invalid",
        expected_source_binding=False,
        expected_authority_hints=(None, "javascript"),
        expected_route_hints=(),
        mutation=("/settings", _FORGED_ROUTE),
    ),
    _Case(
        case_id="mutated-value-composition-object",
        family="authenticated-recovery",
        source=_COMPOSE_OBJECT,
        tier="mutated_value",
        expected_rows=_COMPOSE_OBJECT_ROWS,
        forbidden_routes=(_FORGED_PREFIX, f"{_FORGED_PREFIX}/settings"),
        expected_reason="coordinate_ast_structure_invalid",
        expected_source_binding=False,
        expected_authority_hints=(None, "javascript"),
        expected_route_hints=(),
        mutation=("/catalog/v2", _FORGED_PREFIX),
    ),
    _Case(
        case_id="mutated-value-composition-array",
        family="authenticated-recovery",
        source=_COMPOSE_ARRAY,
        tier="mutated_value",
        expected_rows=_COMPOSE_ARRAY_ROWS,
        forbidden_routes=(_FORGED_PREFIX, f"{_FORGED_PREFIX}/settings"),
        expected_reason="coordinate_ast_structure_invalid",
        expected_source_binding=False,
        expected_authority_hints=(None, "javascript"),
        expected_route_hints=(),
        mutation=("/catalog/v2", _FORGED_PREFIX),
    ),
    _Case(
        case_id="mutated-coordinate-direct-object",
        family="authenticated-recovery",
        source=_DIRECT_OBJECT,
        tier="mutated_coordinate",
        expected_rows=_DIRECT_OBJECT_ROWS,
        forbidden_routes=(_FORGED_ROUTE,),
        expected_reason="coordinate_source_mismatch",
        expected_source_binding=False,
        expected_authority_hints=(),
        expected_route_hints=(None,),
        mutation=("/settings", _FORGED_ROUTE),
    ),
    _Case(
        case_id="mutated-coordinate-direct-array",
        family="authenticated-recovery",
        source=_DIRECT_ARRAY,
        tier="mutated_coordinate",
        expected_rows=_DIRECT_ARRAY_ROWS,
        forbidden_routes=(_FORGED_ROUTE,),
        expected_reason="coordinate_source_mismatch",
        expected_source_binding=False,
        expected_authority_hints=(),
        expected_route_hints=(None,),
        mutation=("/settings", _FORGED_ROUTE),
    ),
)

_CASES = tuple(_valid_binding_cases()) + _RECOVERY_CASES


def _walk_nodes(root: Any) -> Iterator[dict[str, Any]]:
    pending: list[Any] = [root]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        for value in current.values():
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))


def _literal(root: dict[str, Any], value: str) -> dict[str, Any]:
    for node in _walk_nodes(root):
        if node.get("type") in {"Literal", "StringLiteral"} and node.get("value") == value:
            return node
    raise AssertionError(f"missing literal {value!r}")


def _prepare(case: _Case) -> _Prepared:
    parsed = parse_js(case.source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if case.tier == "raw_partial":
        parsed.ast["partial"] = True
        attach_ast_source_coordinate_metadata(
            parsed.ast,
            case.source,
            "unicode_code_point",
        )
    ir = build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH)
    if case.mutation is not None:
        original, forged = case.mutation
        raw_ast = ir.raw_ast
        assert isinstance(raw_ast, dict)
        node = _literal(raw_ast, original)
        node["value"] = forged
        if case.tier == "mutated_coordinate":
            node_range = node.get("range")
            assert (
                isinstance(node_range, list)
                and len(node_range) == 2
                and all(type(item) is int for item in node_range)
            )
            node["range"] = [node_range[1], node_range[0]]
    context = AnalysisContext(
        file_url="route-degraded-authority.js",
        file_hash=_MISMATCHED_HASH if case.tier == "hash_mismatch" else _FILE_HASH,
        source_content=case.source,
    )
    event_protected = tuple(
        dict.fromkeys((case.source, *case.expected_routes, *case.forbidden_routes))
    )
    return _Prepared(
        ir=ir,
        context=context,
        event_protected_values=event_protected,
        result_forbidden_values=case.forbidden_routes,
    )


def _install_parse_probe(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_message: str | None = None,
) -> _ParseProbe:
    original = public_config_module.parse_js
    probe = _ParseProbe(calls=[])

    def counted_parse(source: str, *args: Any, **kwargs: Any) -> Any:
        hint = kwargs.get("language_hint")
        assert hint is None or isinstance(hint, str)
        probe.calls.append((source, hint))
        if fail_message is not None:
            raise RuntimeError(fail_message)
        return original(source, *args, **kwargs)

    def forbidden_route_parse(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise AssertionError("Route must reuse the bounded public authenticated-source parser")

    monkeypatch.setattr(public_config_module, "parse_js", counted_parse)
    monkeypatch.setattr(js_parser_module, "parse_js", forbidden_route_parse)
    if hasattr(route_module, "parse_js"):
        monkeypatch.setattr(route_module, "parse_js", forbidden_route_parse)
    return probe


def _route_rows(results: list[RuleResult]) -> tuple[_RouteRow, ...]:
    rows: list[_RouteRow] = []
    for result in results:
        if result.value_type != "client_route":
            continue
        metadata = result.metadata
        raw_path = metadata.get("raw_path")
        framework = metadata.get("framework")
        kind = metadata.get("kind")
        declaration_name = metadata.get("declaration_name")
        member_name = metadata.get("member_name")
        catalog_size = metadata.get("catalog_size")
        resolution_status = metadata.get("resolution_status")
        assert isinstance(raw_path, str)
        assert isinstance(framework, str)
        assert isinstance(kind, str)
        assert isinstance(declaration_name, str)
        assert isinstance(member_name, str)
        assert type(catalog_size) is int
        assert isinstance(resolution_status, str)
        rows.append(
            _RouteRow(
                value=result.extracted_value,
                line=result.line,
                column=result.column,
                node_type=result.ast_node_type,
                raw_path=raw_path,
                confidence=result.confidence,
                severity=result.severity,
                category=result.category,
                framework=framework,
                kind=kind,
                declaration_name=declaration_name,
                member_name=member_name,
                catalog_size=catalog_size,
                resolution_status=resolution_status,
                tags=tuple(result.tags),
                title=result.title,
                description=result.description,
                metadata_json=_compact_json(metadata),
            )
        )
    return tuple(rows)


def _observe_with_probe(
    prepared: _Prepared,
    probe: _ParseProbe,
) -> _Observation:
    authority_start = len(probe.calls)
    analysis = public_static_analysis(prepared.ir, prepared.context)
    authority_end = len(probe.calls)
    authority_parse_trace = tuple(probe.calls[authority_start:authority_end])
    detector = RouteDetector()
    results = list(detector.match(prepared.ir, prepared.context))
    route_parse_trace = tuple(probe.calls[authority_end:])
    rows = _route_rows(results)
    events = tuple(
        event
        for event in prepared.context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )
    return _Observation(
        source_binding_valid=analysis.source_binding_valid,
        authority_valid=analysis.authority_valid,
        routes=tuple(row.value for row in rows),
        rows=rows,
        events=events,
        authority_parse_trace=authority_parse_trace,
        route_parse_trace=route_parse_trace,
        result_payload_json=_compact_json(
            [
                {
                    "title": result.title,
                    "description": result.description,
                    "metadata": result.metadata,
                }
                for result in results
            ]
        ),
        static_work=detector._static_work,
        catalog_items=detector._catalog_items,
        catalog_findings=detector._catalog_findings,
        catalog_paths=len(detector._catalog_paths_seen),
    )


def _observe_prepared(
    prepared: _Prepared,
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_parse: str | None = None,
) -> _Observation:
    probe = _install_parse_probe(monkeypatch, fail_message=fail_parse)
    return _observe_with_probe(prepared, probe)


def _observe_case(
    case: _Case,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[_Observation, _Prepared]:
    prepared = _prepare(case)
    with monkeypatch.context() as scoped:
        observation = _observe_prepared(prepared, scoped)
    return observation, prepared


def _public_event(
    reason: str,
    *,
    limit: int | None = None,
    work: int | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": "static_atob_authority",
        "reason": reason,
        "partial_results": True,
    }
    if limit is not None:
        event["limit"] = limit
    if work is not None:
        event["work"] = work
    return event


def _route_event(reason: str, **details: Any) -> dict[str, Any]:
    return {
        "component": "route_detector",
        "reason": reason,
        "partial_results": True,
        **details,
    }


def _assert_event_sequence(
    events: tuple[dict[str, Any], ...],
    expected_events: tuple[dict[str, Any], ...],
    protected_values: tuple[str, ...],
) -> None:
    assert events == expected_events
    serialized_events = tuple(_compact_json(event) for event in events)
    assert all(len(payload.encode("utf-8")) <= _MAX_EVENT_BYTES for payload in serialized_events)
    serialized = _compact_json(events)
    assert len(serialized.encode("utf-8")) <= _MAX_EVENT_BATCH_BYTES
    assert '"raw"' not in serialized
    assert "source_content" not in serialized
    for protected in protected_values:
        assert protected not in serialized


def _assert_events(
    observation: _Observation,
    expected_events: tuple[dict[str, Any], ...],
    protected_values: tuple[str, ...],
) -> None:
    _assert_event_sequence(observation.events, expected_events, protected_values)


def _assert_result_privacy(observation: _Observation, forbidden_values: tuple[str, ...]) -> None:
    for forbidden in forbidden_values:
        assert forbidden not in observation.result_payload_json


def _expected_trace(
    source: str,
    hints: tuple[str | None, ...],
) -> tuple[tuple[str, str | None], ...]:
    return tuple((source, hint) for hint in hints)


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_degraded_authority_route_matrix(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
) -> None:
    observation, prepared = _observe_case(case, monkeypatch)

    assert observation.source_binding_valid is case.expected_source_binding
    assert observation.authority_valid is False
    _assert_events(
        observation,
        (_public_event(case.expected_reason),),
        prepared.event_protected_values,
    )
    _assert_result_privacy(observation, prepared.result_forbidden_values)
    assert (
        observation.routes,
        observation.rows,
        observation.authority_parse_trace,
        observation.route_parse_trace,
    ) == (
        case.expected_routes,
        case.expected_rows,
        _expected_trace(case.source, case.expected_authority_hints),
        _expected_trace(case.source, case.expected_route_hints),
    )


def test_unauthenticated_current_source_mismatch_is_atomic_and_unparsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = 'const ROUTES={Current:"/current"};'
    current = 'const ROUTES={Changed:"/changed"};'
    assert len(original) == len(current)
    parsed = parse_js(original)
    assert parsed.success and parsed.ast is not None
    prepared = _Prepared(
        ir=build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH),
        context=AnalysisContext(
            file_url="route-degraded-authority.js",
            file_hash=_FILE_HASH,
            source_content=current,
        ),
        event_protected_values=(original, current, "/current", "/changed"),
        result_forbidden_values=("/current", "/changed"),
    )

    with monkeypatch.context() as scoped:
        observation = _observe_prepared(prepared, scoped)

    assert observation.source_binding_valid is False
    assert observation.authority_valid is False
    _assert_events(
        observation,
        (_public_event("coordinate_source_mismatch"),),
        prepared.event_protected_values,
    )
    _assert_result_privacy(observation, prepared.result_forbidden_values)
    assert (
        observation.routes,
        observation.rows,
        observation.authority_parse_trace,
        observation.route_parse_trace,
        observation.catalog_items,
        observation.catalog_findings,
    ) == (
        (),
        (),
        (),
        (),
        0,
        0,
    )


_ONE_TWO_SOURCE = 'const ROUTES={One:"/one",Two:"/two"};'
_ONE_TWO_ROWS = (
    _route_row(
        "/one",
        column=18,
        node_type="Literal",
        member_name="One",
        catalog_size=2,
        sensitive=False,
    ),
    _route_row(
        "/two",
        column=29,
        node_type="Literal",
        member_name="Two",
        catalog_size=2,
        sensitive=False,
    ),
)


@pytest.mark.parametrize(
    ("extra", "expected_rows", "expected_reason", "expected_binding", "expected_hints"),
    (
        ("", _ONE_TWO_ROWS, "file_hash_mismatch", True, (None,)),
        (";", (), "authenticated_reparse_source_cap", False, ()),
    ),
    ids=("exact-source-byte-cap", "source-byte-cap-plus-one"),
)
def test_degraded_route_source_byte_cap_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
    extra: str,
    expected_rows: tuple[_RouteRow, ...],
    expected_reason: str,
    expected_binding: bool,
    expected_hints: tuple[str | None, ...],
) -> None:
    source = _ONE_TWO_SOURCE + extra
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    prepared = _Prepared(
        ir=build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH),
        context=AnalysisContext(
            file_url="route-degraded-authority.js",
            file_hash=_MISMATCHED_HASH,
            source_content=source,
        ),
        event_protected_values=(source, "/one", "/two"),
        result_forbidden_values=() if expected_rows else ("/one", "/two"),
    )

    source_limit = len(_ONE_TWO_SOURCE.encode("utf-8"))
    with monkeypatch.context() as scoped:
        scoped.setattr(
            public_config_module,
            "_MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES",
            source_limit,
        )
        observation = _observe_prepared(prepared, scoped)

    assert observation.source_binding_valid is expected_binding
    assert observation.authority_valid is False
    expected_limit = source_limit if expected_reason == "authenticated_reparse_source_cap" else None
    _assert_events(
        observation,
        (_public_event(expected_reason, limit=expected_limit),),
        prepared.event_protected_values,
    )
    _assert_result_privacy(observation, prepared.result_forbidden_values)
    assert (
        observation.routes,
        observation.rows,
        observation.authority_parse_trace,
        observation.route_parse_trace,
    ) == (
        tuple(row.value for row in expected_rows),
        expected_rows,
        _expected_trace(source, expected_hints),
        (),
    )


@pytest.mark.parametrize(
    ("work_delta", "expected_rows", "expected_reason", "expected_binding"),
    (
        (0, _ONE_TWO_ROWS, "file_hash_mismatch", True),
        (-1, (), "authenticated_reparse_graph_work_cap", False),
    ),
    ids=("exact-graph-work-cap", "graph-work-cap-minus-one"),
)
def test_degraded_route_graph_work_cap_is_exact_and_atomic(
    monkeypatch: pytest.MonkeyPatch,
    work_delta: int,
    expected_rows: tuple[_RouteRow, ...],
    expected_reason: str,
    expected_binding: bool,
) -> None:
    source = _ONE_TWO_SOURCE
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    digest = public_config_module._authenticated_ast_semantic_digest(
        parsed.ast,
        source=source,
        max_work=1_000_000,
        exclude_root_authority_markers=True,
    )
    assert digest.reason is None and digest.work > 0
    prepared = _Prepared(
        ir=build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH),
        context=AnalysisContext(
            file_url="route-degraded-authority.js",
            file_hash=_MISMATCHED_HASH,
            source_content=source,
        ),
        event_protected_values=(source, "/one", "/two"),
        result_forbidden_values=() if expected_rows else ("/one", "/two"),
    )

    graph_limit = digest.work * 2 + work_delta
    with monkeypatch.context() as scoped:
        scoped.setattr(
            public_config_module,
            "_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK",
            graph_limit,
        )
        observation = _observe_prepared(prepared, scoped)

    assert observation.source_binding_valid is expected_binding
    assert observation.authority_valid is False
    expected_limit = (
        graph_limit if expected_reason == "authenticated_reparse_graph_work_cap" else None
    )
    _assert_events(
        observation,
        (_public_event(expected_reason, limit=expected_limit),),
        prepared.event_protected_values,
    )
    _assert_result_privacy(observation, prepared.result_forbidden_values)
    assert (
        observation.routes,
        observation.rows,
        observation.authority_parse_trace,
        observation.route_parse_trace,
    ) == (
        tuple(row.value for row in expected_rows),
        expected_rows,
        _expected_trace(source, (None,)),
        (),
    )


def test_degraded_route_parser_failure_is_atomic_and_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = 'const ROUTES={One:"/one",Two:"/two"};'
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    private_error = "private parser failure with /parser-private"
    prepared = _Prepared(
        ir=build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH),
        context=AnalysisContext(
            file_url="route-degraded-authority.js",
            file_hash=_MISMATCHED_HASH,
            source_content=source,
        ),
        event_protected_values=(
            source,
            "/one",
            "/two",
            private_error,
            "/parser-private",
        ),
        result_forbidden_values=("/one", "/two", private_error, "/parser-private"),
    )

    with monkeypatch.context() as scoped:
        observation = _observe_prepared(prepared, scoped, fail_parse=private_error)

    assert observation.source_binding_valid is False
    assert observation.authority_valid is False
    _assert_events(
        observation,
        (_public_event("authenticated_reparse_failed"),),
        prepared.event_protected_values,
    )
    _assert_result_privacy(observation, prepared.result_forbidden_values)
    assert (
        observation.routes,
        observation.rows,
        observation.authority_parse_trace,
        observation.route_parse_trace,
        observation.catalog_items,
        observation.catalog_findings,
    ) == (
        (),
        (),
        _expected_trace(source, (None, "javascript")),
        (),
        0,
        0,
    )


@pytest.mark.parametrize("shape", ("object", "array"))
@pytest.mark.parametrize("count", (2, 3), ids=("at-item-cap", "item-cap-plus-one"))
def test_degraded_route_item_cap_is_exact_atomic_and_parse_bounded(
    monkeypatch: pytest.MonkeyPatch,
    shape: str,
    count: int,
) -> None:
    values = tuple(f"/route-{index}" for index in range(count))
    if shape == "object":
        body = ",".join(f'R{index}:"{value}"' for index, value in enumerate(values))
        source = f"const ROUTES={{{body}}};"
    else:
        body = ",".join(f'"{value}"' for value in values)
        source = f"const ROUTES=[{body}];"
    expected_rows = tuple(
        _route_row(
            value,
            column=(17 + 14 * index) if shape == "object" else (14 + 11 * index),
            node_type="Literal",
            member_name=f"R{index}" if shape == "object" else str(index),
            catalog_size=2,
            sensitive=False,
        )
        for index, value in enumerate(values[:2])
    )
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    prepared = _Prepared(
        ir=build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH),
        context=AnalysisContext(
            file_url="route-degraded-authority.js",
            file_hash=_MISMATCHED_HASH,
            source_content=source,
        ),
        event_protected_values=(source, *values),
        result_forbidden_values=values if count == 3 else (),
    )

    with monkeypatch.context() as scoped:
        scoped.setattr(route_module, "_MAX_ROUTE_CATALOG_ITEMS", 2)
        observation = _observe_prepared(prepared, scoped)

    over_cap = count == 3
    expected_events = (
        (
            _public_event("file_hash_mismatch"),
            _route_event(
                "route_catalog_item_budget_exhausted",
                processed=3,
                limit=2,
            ),
        )
        if over_cap
        else (_public_event("file_hash_mismatch"),)
    )
    _assert_events(observation, expected_events, prepared.event_protected_values)
    _assert_result_privacy(observation, prepared.result_forbidden_values)
    assert observation.source_binding_valid is True
    assert observation.authority_valid is False
    assert (
        observation.routes,
        observation.rows,
        observation.authority_parse_trace,
        observation.route_parse_trace,
        observation.catalog_items,
        observation.catalog_findings,
    ) == (
        () if over_cap else values,
        () if over_cap else expected_rows,
        _expected_trace(source, (None,)),
        (),
        0 if over_cap else 2,
        0 if over_cap else 2,
    )


@pytest.mark.parametrize("shape", ("object", "array"))
@pytest.mark.parametrize("count", (2, 3), ids=("at-finding-cap", "finding-cap-plus-one"))
def test_degraded_authenticated_route_finding_cap_is_atomic_cached_and_parse_bounded(
    monkeypatch: pytest.MonkeyPatch,
    shape: str,
    count: int,
) -> None:
    values = tuple(f"/route-{index}" for index in range(count))
    if shape == "object":
        body = ",".join(f'R{index}:"{value}"' for index, value in enumerate(values))
        source = f"const ROUTES={{{body}}};"
    else:
        body = ",".join(f'"{value}"' for value in values)
        source = f"const ROUTES=[{body}];"
    expected_rows = tuple(
        _route_row(
            value,
            column=(17 + 14 * index) if shape == "object" else (14 + 11 * index),
            node_type="Literal",
            member_name=f"R{index}" if shape == "object" else str(index),
            catalog_size=2,
            sensitive=False,
        )
        for index, value in enumerate(values)
    )
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "route-degraded-authority.js", _FILE_HASH)
    raw_ast = ir.raw_ast
    assert isinstance(raw_ast, dict)
    _literal(raw_ast, values[0])["value"] = _FORGED_ROUTE
    over_cap = count == 3
    prepared = _Prepared(
        ir=ir,
        context=AnalysisContext(
            file_url="route-degraded-authority.js",
            file_hash=_FILE_HASH,
            source_content=source,
        ),
        event_protected_values=(source, *values, _FORGED_ROUTE),
        result_forbidden_values=(*values, _FORGED_ROUTE) if over_cap else (_FORGED_ROUTE,),
    )

    with monkeypatch.context() as scoped:
        scoped.setattr(route_module, "_MAX_ROUTE_FINDINGS", 2)
        probe = _install_parse_probe(scoped)
        first = _observe_with_probe(prepared, probe)
        repeated = _observe_with_probe(prepared, probe)

    expected_events = (
        _public_event("coordinate_ast_structure_invalid"),
        *(
            (
                _route_event(
                    "route_finding_budget_exhausted",
                    produced=2,
                    limit=2,
                ),
            )
            if over_cap
            else ()
        ),
    )
    expected_state = ((), (), 0, 0, 0) if over_cap else (values, expected_rows, 2, 2, 2)
    for observation in (first, repeated):
        assert observation.source_binding_valid is False
        assert observation.authority_valid is False
        _assert_events(
            observation,
            expected_events,
            prepared.event_protected_values,
        )
        _assert_result_privacy(observation, prepared.result_forbidden_values)
        assert (
            observation.routes,
            observation.rows,
            observation.catalog_items,
            observation.catalog_findings,
            observation.catalog_paths,
        ) == expected_state
    assert (
        first.authority_parse_trace,
        first.route_parse_trace,
        repeated.authority_parse_trace,
        repeated.route_parse_trace,
    ) == (
        _expected_trace(source, (None, "javascript")),
        (),
        (),
        (),
    )


def _observe_composition_with_work_limit(
    monkeypatch: pytest.MonkeyPatch,
    limit: int,
) -> tuple[_Observation, _Prepared]:
    case = _Case(
        case_id="work-cap-composition-array",
        family="work-cap",
        source=_COMPOSE_ARRAY,
        tier="hash_mismatch",
        expected_rows=_COMPOSE_ARRAY_ROWS,
        forbidden_routes=("/catalog/v1/settings",),
        expected_reason="file_hash_mismatch",
        expected_source_binding=True,
        expected_authority_hints=(None,),
        expected_route_hints=(),
    )
    prepared = _prepare(case)
    with monkeypatch.context() as scoped:
        scoped.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", limit)
        observation = _observe_prepared(prepared, scoped)
    return observation, prepared


def test_degraded_route_static_work_cap_is_exact_atomic_and_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_work = 16
    baseline, prepared = _observe_composition_with_work_limit(monkeypatch, 1_000_000)
    at_limit, _ = _observe_composition_with_work_limit(monkeypatch, expected_work)
    over_limit, _ = _observe_composition_with_work_limit(monkeypatch, expected_work - 1)

    _assert_events(
        baseline,
        (_public_event("file_hash_mismatch"),),
        prepared.event_protected_values,
    )
    _assert_events(
        at_limit,
        (_public_event("file_hash_mismatch"),),
        prepared.event_protected_values,
    )
    _assert_events(
        over_limit,
        (
            _public_event("file_hash_mismatch"),
            _route_event(
                "route_static_resolution_budget_exhausted",
                work=expected_work,
                max_work=expected_work - 1,
            ),
        ),
        prepared.event_protected_values,
    )
    for observation in (baseline, at_limit, over_limit):
        _assert_result_privacy(observation, prepared.result_forbidden_values)
        assert observation.source_binding_valid is True
        assert observation.authority_valid is False
        assert observation.authority_parse_trace == _expected_trace(
            _COMPOSE_ARRAY,
            (None,),
        )
        assert observation.route_parse_trace == ()
    assert baseline.static_work == expected_work
    assert at_limit.static_work == expected_work
    assert over_limit.static_work == expected_work
    assert (
        baseline.rows,
        baseline.catalog_items,
        baseline.catalog_findings,
        at_limit.rows,
        at_limit.catalog_items,
        at_limit.catalog_findings,
        over_limit.rows,
        over_limit.catalog_items,
        over_limit.catalog_findings,
    ) == (
        _COMPOSE_ARRAY_ROWS,
        1,
        1,
        _COMPOSE_ARRAY_ROWS,
        1,
        1,
        (),
        0,
        0,
    )


def _finding_rows(findings: list[Finding]) -> tuple[_RouteRow, ...]:
    rows: list[_RouteRow] = []
    for finding in findings:
        if finding.value_type != "client_route":
            continue
        metadata = finding.metadata
        raw_path = metadata.get("raw_path")
        framework = metadata.get("framework")
        kind = metadata.get("kind")
        declaration_name = metadata.get("declaration_name")
        member_name = metadata.get("member_name")
        catalog_size = metadata.get("catalog_size")
        resolution_status = metadata.get("resolution_status")
        assert isinstance(raw_path, str)
        assert isinstance(framework, str)
        assert isinstance(kind, str)
        assert isinstance(declaration_name, str)
        assert isinstance(member_name, str)
        assert type(catalog_size) is int
        assert isinstance(resolution_status, str)
        rows.append(
            _RouteRow(
                value=finding.extracted_value,
                line=finding.evidence.line,
                column=finding.evidence.column,
                node_type=finding.evidence.ast_node_type,
                raw_path=raw_path,
                confidence=finding.confidence,
                severity=finding.severity,
                category=finding.category,
                framework=framework,
                kind=kind,
                declaration_name=declaration_name,
                member_name=member_name,
                catalog_size=catalog_size,
                resolution_status=resolution_status,
                tags=tuple(finding.tags),
                title=finding.title,
                description=finding.description,
                metadata_json=_compact_json(metadata),
            )
        )
    return tuple(rows)


def _engine_projection(case: _Case, *, reverse_rules: bool) -> _EngineObservation:
    prepared = _prepare(case)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rules:
        engine.rules.reverse()
    findings = engine.analyze(prepared.ir, prepared.context)
    analysis = public_static_analysis(prepared.ir, prepared.context)
    relevant_events = tuple(
        event
        for event in prepared.context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
        and event.get("component") in {"public_config_detector", "route_detector"}
    )
    return _EngineObservation(
        source_binding_valid=analysis.source_binding_valid,
        authority_valid=analysis.authority_valid,
        rows=_finding_rows(findings),
        events=relevant_events,
    )


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.case_id)
def test_default_and_reversed_registration_match_case_oracle(case: _Case) -> None:
    expected_rows = _finding_expected_rows(case.expected_rows)
    expected_events = (_public_event(case.expected_reason),)
    for reverse_rules in (False, True):
        observation = _engine_projection(case, reverse_rules=reverse_rules)
        assert observation.source_binding_valid is case.expected_source_binding
        assert observation.authority_valid is False
        assert observation.rows == expected_rows
        _assert_event_sequence(
            observation.events,
            expected_events,
            (case.source, *case.expected_routes, *case.forbidden_routes),
        )
        serialized_rows = repr(observation.rows)
        for forbidden in case.forbidden_routes:
            assert forbidden not in serialized_rows


def _matrix_projection(
    cases: tuple[_Case, ...],
    *,
    reverse_rules: bool,
) -> dict[str, _EngineObservation]:
    return {case.case_id: _engine_projection(case, reverse_rules=reverse_rules) for case in cases}


def test_degraded_route_matrix_is_repeat_reverse_and_registration_order_deterministic() -> None:
    forward = _matrix_projection(_CASES, reverse_rules=False)
    repeated = _matrix_projection(_CASES, reverse_rules=False)
    reversed_cases = _matrix_projection(tuple(reversed(_CASES)), reverse_rules=False)
    reversed_rules = _matrix_projection(_CASES, reverse_rules=True)

    assert forward == repeated == reversed_cases == reversed_rules


def test_degraded_route_matrix_manifest_is_complete() -> None:
    ids = [case.case_id for case in _CASES]
    tier_counts = Counter(case.tier for case in _CASES)
    family_counts = Counter(case.family for case in _CASES)

    assert len(ids) == len(set(ids)) == 34
    assert tier_counts == {
        "hash_mismatch": 14,
        "raw_partial": 14,
        "mutated_value": 4,
        "mutated_coordinate": 2,
    }
    assert family_counts == {
        "direct": 4,
        "composition": 4,
        "hole-negative": 2,
        "spread-negative": 4,
        "dynamic-negative": 4,
        "accessor-negative": 2,
        "side-effect-negative": 4,
        "conditional-negative": 4,
        "authenticated-recovery": 6,
    }
    assert all(case.expected_routes for case in _CASES)
    assert all(case.expected_reason for case in _CASES)
