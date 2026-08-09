"""Route speculative-resolution telemetry intent authority."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

_FILE_URL = "route-speculative-telemetry.js"
_PRIVATE_EVENT_KEYS = {
    "extracted_value",
    "matched_text",
    "payload",
    "raw_path",
    "source",
    "text",
    "value",
}


def _source(*lines: str) -> str:
    return "\n".join(lines)


def _dynamic_event(
    declaration_name: str,
    mutation_kind: str,
    line: int,
) -> dict[str, object]:
    return {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": declaration_name,
        "mutation_kind": mutation_kind,
        "line": line,
    }


def _work_event(work: int, max_work: int) -> dict[str, object]:
    return {
        "component": "route_detector",
        "reason": "route_static_resolution_budget_exhausted",
        "partial_results": True,
        "work": work,
        "max_work": max_work,
    }


@dataclass(frozen=True, slots=True)
class _Variant:
    source: str
    expected_events: tuple[dict[str, object], ...]
    reverse_engine: bool = False


@dataclass(frozen=True, slots=True)
class _Case:
    case_id: str
    variants: tuple[_Variant, ...]


@dataclass(frozen=True, slots=True)
class _WorkCase:
    case_id: str
    source: str
    exact_limit: int
    exact_events: tuple[dict[str, object], ...]
    over_limit: int
    over_events: tuple[dict[str, object], ...]


@dataclass(frozen=True, slots=True)
class _RouteSnapshot:
    results: tuple[RuleResult, ...]
    events: tuple[dict[str, object], ...]
    static_work: int


def _single_case(
    case_id: str,
    source: str,
    expected_events: tuple[dict[str, object], ...] = (),
    *,
    reverse_engine: bool = False,
) -> _Case:
    return _Case(
        case_id,
        (_Variant(source, expected_events, reverse_engine),),
    )


_NEGATIVE_CASES = (
    _single_case(
        "N1-alias",
        _source(
            'let value = "/private-n1-initial";',
            'if (probeFlag) value = "/private-n1-conditional";',
            "const alias = value;",
        ),
    ),
    _single_case(
        "N2-call",
        _source(
            'let value = "/private-n2-initial";',
            'if (probeFlag) value = "/private-n2-conditional";',
            "consume(value);",
        ),
    ),
    _single_case(
        "N3-object-property",
        _source(
            'let value = "/private-n3-initial";',
            'if (probeFlag) value = "/private-n3-conditional";',
            "const box = {value};",
        ),
    ),
    _single_case(
        "N4-object-values",
        _source(
            'let value = "/private-n4-initial";',
            'if (probeFlag) value = "/private-n4-conditional";',
            "Object.values(value);",
        ),
    ),
    _single_case(
        "N5-object-keys",
        _source(
            'let value = "/private-n5-initial";',
            'if (probeFlag) value = "/private-n5-conditional";',
            "Object.keys(value);",
        ),
    ),
    _single_case(
        "N6-spread",
        _source(
            'let value = "/private-n6-initial";',
            'if (probeFlag) value = "/private-n6-conditional";',
            "const box = {...value};",
        ),
    ),
    _single_case(
        "N7-string-call",
        _source(
            'let value = "/private-n7-initial";',
            'if (probeFlag) value = "/private-n7-conditional";',
            "String(value);",
        ),
    ),
    _single_case(
        "N8-member-sink",
        _source(
            'let value = "/private-n8-initial";',
            'if (probeFlag) value = "/private-n8-conditional";',
            "target.innerHTML = value;",
        ),
        reverse_engine=True,
    ),
    _single_case(
        "N9-proxy-target",
        _source(
            'let target = {value: "/private-n9-initial"};',
            'if (probeFlag) target = {value: "/private-n9-conditional"};',
            "const probe = new Proxy(target, {});",
        ),
    ),
    _single_case(
        "N10-proxy-handler",
        _source(
            "let handler = {};",
            'if (probeFlag) handler = {get() { return "/private-n10-handler"; }};',
            'const probe = new Proxy({value: "/private-n10-target"}, handler);',
        ),
    ),
    _single_case(
        "N11-descriptor-binding",
        _source(
            'let descriptor = {value: "/private-n11-initial"};',
            'if (probeFlag) descriptor = {value: "/private-n11-conditional"};',
            'Object.defineProperty({}, "value", descriptor);',
        ),
    ),
    _single_case(
        "N12-callable-capture",
        _source(
            'let callable = () => "/private-n12-initial";',
            'if (probeFlag) callable = () => "/private-n12-conditional";',
            "const captured = callable;",
        ),
    ),
    _single_case(
        "N13-object-capture",
        _source(
            'let value = {entry: "/private-n13-initial"};',
            'if (probeFlag) value = {entry: "/private-n13-conditional"};',
            "const captured = value;",
        ),
    ),
    _single_case(
        "N14-array-capture",
        _source(
            'let value = ["/private-n14-initial"];',
            'if (probeFlag) value = ["/private-n14-conditional"];',
            "const captured = value;",
        ),
    ),
)

_CONTROL_CASES = (
    _single_case(
        "C1-proxy-trap-member",
        _source(
            "const handler = {};",
            'if (probeFlag) handler.get = () => "/private-c1-handler";',
            'const probe = new Proxy({value: "/private-c1-target"}, handler);',
        ),
    ),
    _single_case(
        "C2-inline-descriptor-value",
        _source(
            'let value = "/private-c2-initial";',
            'if (probeFlag) value = "/private-c2-conditional";',
            'Object.defineProperty({}, "value", {value});',
        ),
        reverse_engine=True,
    ),
    _single_case(
        "C3-descriptor-member",
        _source(
            'const descriptor = {value: "/private-c3-initial"};',
            'if (probeFlag) descriptor.value = "/private-c3-conditional";',
            'Object.defineProperty({}, "value", descriptor);',
        ),
    ),
    _single_case(
        "C4-member-read",
        _source(
            'const source = {value: "/private-c4-initial"};',
            'if (probeFlag) source.value = "/private-c4-conditional";',
            "const captured = source.value;",
        ),
    ),
)

_POSITIVE_CASES = (
    _single_case(
        "P1-scalar-route-dependency",
        _source(
            'let PREFIX = "/private-p1-initial";',
            'if (routeFlag) PREFIX = "/private-p1-conditional";',
            'const ROUTES = {Admin: PREFIX + "/admin"};',
        ),
        (_dynamic_event("PREFIX", "conditional_scalar_assignment", 2),),
        reverse_engine=True,
    ),
    _single_case(
        "P2-member-route-dependency",
        _source(
            'const SOURCE = {Admin: "/private-p2-initial"};',
            'if (routeFlag) SOURCE.Admin = "/private-p2-conditional";',
            "const ROUTES = {Admin: SOURCE.Admin};",
        ),
        (_dynamic_event("SOURCE", "conditional_member_assignment", 2),),
    ),
    _single_case(
        "P3-callable-route-dependency",
        _source(
            'let make = () => ({Admin: "/private-p3-initial"});',
            "if (routeFlag) make = runtimeFactory;",
            "const ROUTES = make();",
        ),
        (_dynamic_event("make", "conditional_scalar_assignment", 2),),
    ),
    _single_case(
        "P4-proxy-target-route-dependency",
        _source(
            'let SOURCE = {Admin: "/private-p4-initial"};',
            'if (routeFlag) SOURCE = {Admin: "/private-p4-conditional"};',
            "const ROUTES = new Proxy(SOURCE, {});",
        ),
        (_dynamic_event("SOURCE", "conditional_scalar_assignment", 2),),
    ),
    _single_case(
        "P5-proxy-handler-route-dependency",
        _source(
            "let handler = {};",
            'if (routeFlag) handler = {get() { return "/private-p5-handler"; }};',
            (
                'const ROUTES = new Proxy({Admin: "/private-p5-admin", '
                'Settings: "/private-p5-settings"}, handler);'
            ),
        ),
        (_dynamic_event("handler", "conditional_scalar_assignment", 2),),
    ),
    _single_case(
        "P6-descriptor-route-dependency",
        _source(
            'let value = "/private-p6-initial";',
            'if (routeFlag) value = "/private-p6-conditional";',
            "const ROUTES = {};",
            'Object.defineProperty(ROUTES, "Admin", {value});',
        ),
        (_dynamic_event("value", "conditional_scalar_assignment", 2),),
    ),
    _single_case(
        "P7-captured-route-dependency",
        _source(
            'let PREFIX = "/private-p7-initial";',
            'if (routeFlag) PREFIX = "/private-p7-conditional";',
            "const captured = PREFIX;",
            "const ROUTES = {Admin: captured};",
        ),
        (_dynamic_event("PREFIX", "conditional_scalar_assignment", 2),),
    ),
)

_ORDER_CASES = (
    _Case(
        "O1-unrelated-probe-order",
        (
            _Variant(
                _source(
                    'let noise = "/private-o1-noise-initial";',
                    'if (probeFlag) noise = "/private-o1-noise-conditional";',
                    "consume(noise);",
                    'let PREFIX = "/private-o1-route-initial";',
                    'if (routeFlag) PREFIX = "/private-o1-route-conditional";',
                    'const ROUTES = {Admin: PREFIX + "/admin"};',
                ),
                (_dynamic_event("PREFIX", "conditional_scalar_assignment", 5),),
                True,
            ),
            _Variant(
                _source(
                    'let PREFIX = "/private-o1-route-initial";',
                    'if (routeFlag) PREFIX = "/private-o1-route-conditional";',
                    'const ROUTES = {Admin: PREFIX + "/admin"};',
                    'let noise = "/private-o1-noise-initial";',
                    'if (probeFlag) noise = "/private-o1-noise-conditional";',
                    "consume(noise);",
                ),
                (_dynamic_event("PREFIX", "conditional_scalar_assignment", 2),),
                True,
            ),
        ),
    ),
    _single_case(
        "O2-scalar-probe-before-route",
        _source(
            'let PREFIX = "/private-o2-initial";',
            'if (probeFlag) PREFIX = "/private-o2-probe";',
            "consume(PREFIX);",
            'PREFIX = "/private-o2-reset";',
            'if (routeFlag) PREFIX = "/private-o2-route";',
            'const ROUTES = {Admin: PREFIX + "/admin"};',
        ),
        (_dynamic_event("PREFIX", "conditional_scalar_assignment", 5),),
    ),
    _single_case(
        "O3-proxy-probe-before-route",
        _source(
            "let handler = {};",
            'if (probeFlag) handler = {get() { return "/private-o3-probe"; }};',
            'const probe = new Proxy({value: "/private-o3-target"}, handler);',
            "handler = {};",
            "if (routeFlag) handler = {set() { return true; }};",
            (
                'const ROUTES = new Proxy({Admin: "/private-o3-admin", '
                'Settings: "/private-o3-settings"}, handler);'
            ),
        ),
        (_dynamic_event("handler", "conditional_scalar_assignment", 5),),
    ),
    _single_case(
        "O4-descriptor-cache-before-route",
        _source(
            'let descriptor = {value: "/private-o4-initial"};',
            'if (probeFlag) descriptor = {value: "/private-o4-probe"};',
            'Object.defineProperty({}, "value", descriptor);',
            'descriptor = {value: "/private-o4-reset"};',
            'if (routeFlag) descriptor = {value: "/private-o4-route"};',
            "const ROUTES = {};",
            'Object.defineProperty(ROUTES, "Admin", descriptor);',
        ),
        (_dynamic_event("descriptor", "conditional_scalar_assignment", 5),),
    ),
    _single_case(
        "O5-capture-probe-before-route",
        _source(
            'let value = "/private-o5-initial";',
            'if (probeFlag) value = "/private-o5-probe";',
            "const captured = value;",
            'value = "/private-o5-reset";',
            'if (routeFlag) value = "/private-o5-route";',
            "const ROUTES = {Admin: value};",
        ),
        (_dynamic_event("value", "conditional_scalar_assignment", 5),),
    ),
    _single_case(
        "O6-member-probe-before-route",
        _source(
            'const SOURCE = {Admin: "/private-o6-initial"};',
            'if (probeFlag) SOURCE.Admin = "/private-o6-probe";',
            "target.innerHTML = SOURCE.Admin;",
            'SOURCE.Admin = "/private-o6-reset";',
            'if (routeFlag) SOURCE.Admin = "/private-o6-route";',
            "const ROUTES = {Admin: SOURCE.Admin};",
        ),
        (_dynamic_event("SOURCE", "conditional_member_assignment", 5),),
    ),
)

_WORK_CASES = (
    _WorkCase(
        "W1-pure-work-boundary",
        _source(
            'let bounded = "/private-w1-initial";',
            'if (workFlag) bounded = "/private-w1-conditional";',
            "const alias = bounded;",
        ),
        1,
        (),
        0,
        (_work_event(1, 0),),
    ),
    _WorkCase(
        "W2-route-work-boundary",
        _source(
            'let PREFIX = "/private-w2-initial";',
            'if (workFlag) PREFIX = "/private-w2-conditional";',
            'const ROUTES = {Admin: PREFIX + "/admin"};',
        ),
        9,
        (_dynamic_event("PREFIX", "conditional_scalar_assignment", 2),),
        8,
        (
            _dynamic_event("PREFIX", "conditional_scalar_assignment", 2),
            _work_event(9, 8),
        ),
    ),
)


def _analysis_events(context: AnalysisContext) -> tuple[dict[str, object], ...]:
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    events: list[dict[str, object]] = []
    for raw_event in raw_events:
        assert isinstance(raw_event, dict)
        events.append({str(key): value for key, value in raw_event.items()})
    return tuple(events)


def _analyze_route(source: str) -> _RouteSnapshot:
    file_hash = sha256(source.encode("utf-8")).hexdigest()
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _FILE_URL, file_hash)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    detector = RouteDetector()
    results = tuple(detector.match(ir, context))
    events = _analysis_events(context)
    assert all(event.get("component") == "route_detector" for event in events)
    return _RouteSnapshot(results, events, detector._static_work)


def _nested_keys(value: object) -> set[str]:
    if isinstance(value, dict):
        dict_keys = {str(key) for key in value}
        for child in value.values():
            dict_keys.update(_nested_keys(child))
        return dict_keys
    if isinstance(value, (list, tuple)):
        sequence_keys: set[str] = set()
        for child in value:
            sequence_keys.update(_nested_keys(child))
        return sequence_keys
    return set()


def _assert_event_privacy(
    events: tuple[dict[str, object], ...],
    source: str,
) -> None:
    assert _nested_keys(events) & _PRIVATE_EVENT_KEYS == set()
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert "/private-" not in serialized
    assert source not in serialized


def _canonical_findings(findings: list[Finding]) -> tuple[str, ...]:
    return tuple(
        sorted(
            json.dumps(
                finding.model_dump(
                    mode="json",
                    exclude={"created_at", "id"},
                ),
                allow_nan=False,
                sort_keys=True,
            )
            for finding in findings
        )
    )


def _engine_snapshot(
    source: str,
    *,
    reverse_rule_order: bool,
) -> tuple[tuple[str, ...], tuple[dict[str, object], ...]]:
    file_hash = sha256(source.encode("utf-8")).hexdigest()
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _FILE_URL, file_hash)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    return _canonical_findings(findings), _analysis_events(context)


def _assert_reverse_engine_invariant(source: str) -> None:
    assert _engine_snapshot(source, reverse_rule_order=False) == _engine_snapshot(
        source,
        reverse_rule_order=True,
    )


def _assert_case(case: _Case) -> None:
    for variant in case.variants:
        first = _analyze_route(variant.source)
        repeated = _analyze_route(variant.source)

        assert first == repeated
        assert first.results == ()
        _assert_event_privacy(first.events, variant.source)
        if variant.reverse_engine:
            _assert_reverse_engine_invariant(variant.source)
        assert first.events == variant.expected_events


def _assert_matrix_identity() -> None:
    cases = (*_NEGATIVE_CASES, *_CONTROL_CASES, *_POSITIVE_CASES, *_ORDER_CASES)
    case_ids = [case.case_id for case in cases]
    case_ids.extend(case.case_id for case in _WORK_CASES)
    variants = [variant.source for case in cases for variant in case.variants]
    variants.extend(case.source for case in _WORK_CASES)
    source_hashes = [sha256(source.encode("utf-8")).hexdigest() for source in variants]

    assert Counter(case_id[0] for case_id in case_ids) == {
        "N": 14,
        "C": 4,
        "P": 7,
        "O": 6,
        "W": 2,
    }
    assert len(case_ids) == len(set(case_ids)) == 33
    assert len(variants) == len(set(variants)) == 34
    assert len(source_hashes) == len(set(source_hashes)) == 34


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CASES,
    ids=[case.case_id for case in _NEGATIVE_CASES],
)
def test_n_speculative_queries_are_route_telemetry_free(case: _Case) -> None:
    _assert_case(case)


@pytest.mark.parametrize(
    "case",
    _CONTROL_CASES,
    ids=[case.case_id for case in _CONTROL_CASES],
)
def test_c_existing_event_free_controls_remain_exact(case: _Case) -> None:
    _assert_case(case)


@pytest.mark.parametrize(
    "case",
    _POSITIVE_CASES,
    ids=[case.case_id for case in _POSITIVE_CASES],
)
def test_p_route_dependencies_retain_exact_dynamic_attribution(case: _Case) -> None:
    _assert_case(case)


@pytest.mark.parametrize(
    "case",
    _ORDER_CASES,
    ids=[case.case_id for case in _ORDER_CASES],
)
def test_o_pure_probes_cannot_mask_later_route_dependencies(case: _Case) -> None:
    _assert_case(case)


@pytest.mark.parametrize(
    "case",
    _WORK_CASES,
    ids=[case.case_id for case in _WORK_CASES],
)
def test_w_static_work_boundaries_remain_exact_and_private(
    monkeypatch: pytest.MonkeyPatch,
    case: _WorkCase,
) -> None:
    _assert_matrix_identity()
    observed: list[tuple[int, tuple[dict[str, object], ...]]] = []
    for limit in (case.exact_limit, case.over_limit):
        monkeypatch.setattr(route_module, "_MAX_ROUTE_STATIC_WORK", limit)
        first = _analyze_route(case.source)
        repeated = _analyze_route(case.source)
        assert first == repeated
        assert first.results == ()
        _assert_event_privacy(first.events, case.source)
        observed.append((first.static_work, first.events))

    assert observed == [
        (case.exact_limit, case.exact_events),
        (case.exact_limit, case.over_events),
    ]
