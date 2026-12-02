"""Route dependency-fact cache transitivity and rollback authority."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Literal, NoReturn, cast

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from tests.fixtures.wpa_lane_support import authenticated

_FILE_URL = "route-dependency-fact-cache-transitivity.js"
_PRIVATE_EVENT_KEYS = {
    "extracted_value",
    "matched_text",
    "payload",
    "raw_path",
    "source",
    "text",
    "value",
}
_PRIVATE_SENTINEL = "/private-"
_EXPECTED_FACT = (("X", "conditional_scalar_assignment", 2),)
_CACHE_STRESS_PROBES = 31
_MAX_COLD_FACT_OBSERVATIONS = 8
_GENERIC_MASK_KINDS = {
    "object_assign",
    "object_define_properties",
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


def _canonical_events(events: tuple[dict[str, object], ...]) -> tuple[str, ...]:
    return tuple(
        json.dumps(event, allow_nan=False, separators=(",", ":"), sort_keys=True)
        # Rule order may change component order; preserve each component's
        # diagnostic sequence and every event, including repeated events.
        for event in sorted(events, key=lambda event: str(event.get("component", "")))
    )


_EXACT_DYNAMIC_EVENT = _canonical_events((_dynamic_event("X", "conditional_scalar_assignment", 2),))


def _http_events(*reasons: str) -> tuple[dict[str, object], ...]:
    return tuple(
        {
            "component": "endpoint_detector", "rule_id": "endpoint-detector",
            "phase": "http_provenance", "reason": reason,
            "partial_results": True, "limit": 0,
            "coverage_preserved": True,
        }
        for reason in reasons
    )


@dataclass(frozen=True, slots=True)
class _MatchCase:
    case_id: str
    source: str
    expected_events: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _CacheCase:
    case_id: str
    family: Literal["accessor", "assign", "define_properties"]
    source: str


@dataclass(frozen=True, slots=True)
class _RouteSnapshot:
    result_count: int
    events: tuple[str, ...]
    generic_masks: tuple[str, ...]
    static_work: int


_ACCESSOR_OVER_ASSIGN = _source(
    'let X="/private-transitivity-accessor-initial";',
    'if(flag) X="/private-transitivity-accessor-conditional";',
    "const Inner={value:X};",
    "const Source={get Admin(){return Object.assign({},Inner).value}};",
    'const ROUTES={Home:"/home"};',
    "Object.assign(ROUTES,Source);",
)
_ASSIGN_OVER_DEFINE_PROPERTIES = _source(
    'let X="/private-transitivity-assign-initial";',
    'if(flag) X="/private-transitivity-assign-conditional";',
    ("const Source={Admin:Object.defineProperties({},{value:{value:X,enumerable:true}}).value};"),
    'const ROUTES={Home:"/home"};',
    "Object.assign(ROUTES,Source);",
)
_DEFINE_PROPERTIES_OVER_ASSIGN = _source(
    'let X="/private-transitivity-define-initial";',
    'if(flag) X="/private-transitivity-define-conditional";',
    "const Inner={value:X};",
    "const Desc={Admin:{value:Object.assign({},Inner).value,enumerable:true}};",
    'const ROUTES={Home:"/home"};',
    "Object.defineProperties(ROUTES,Desc);",
)

_NESTED_POSITIVES = (
    _MatchCase("P1-accessor-over-assign", _ACCESSOR_OVER_ASSIGN, _EXACT_DYNAMIC_EVENT),
    _MatchCase(
        "P2-assign-over-define-properties",
        _ASSIGN_OVER_DEFINE_PROPERTIES,
        _EXACT_DYNAMIC_EVENT,
    ),
    _MatchCase(
        "P3-define-properties-over-assign",
        _DEFINE_PROPERTIES_OVER_ASSIGN,
        _EXACT_DYNAMIC_EVENT,
    ),
)


def _non_route_control(source: str) -> str:
    assert source.count("ROUTES") == 2
    return source.replace("ROUTES", "Sink")


_NON_ROUTE_CONTROLS = (
    _MatchCase("C1-accessor-over-assign-sink", _non_route_control(_ACCESSOR_OVER_ASSIGN), ()),
    _MatchCase(
        "C2-assign-over-define-properties-sink",
        _non_route_control(_ASSIGN_OVER_DEFINE_PROPERTIES),
        (),
    ),
    _MatchCase(
        "C3-define-properties-over-assign-sink",
        _non_route_control(_DEFINE_PROPERTIES_OVER_ASSIGN),
        (),
    ),
)

_CACHE_CASES = (
    _CacheCase(
        "K1-accessor",
        "accessor",
        _source(
            'let X="/private-cache-accessor-initial";',
            'if(flag) X="/private-cache-accessor-conditional";',
            "const Source={get Admin(){return X}};",
        ),
    ),
    _CacheCase(
        "K2-assign",
        "assign",
        _source(
            'let X="/private-cache-assign-initial";',
            'if(flag) X="/private-cache-assign-conditional";',
            "const Source={Admin:X};",
        ),
    ),
    _CacheCase(
        "K3-define-properties",
        "define_properties",
        _source(
            'let X="/private-cache-define-initial";',
            'if(flag) X="/private-cache-define-conditional";',
            "const Desc={Admin:{value:X,enumerable:true}};",
        ),
    ),
)

_ROLLBACK_SOURCE = 'const ROUTES={Home:"/home"};'
_RESET_DYNAMIC_SOURCE = _source(
    'let X="/private-reset-initial";',
    'if(flag) X="/private-reset-conditional";',
    "const ROUTES={Admin:X};",
)
_RESET_CLEAN_SOURCE = 'const ROUTES={Home:"/home",Admin:"/admin"};'
_MONKEYPATCH_SOURCE = _source(
    'const BASE={Admin:"/private-compat-admin",Home:"/home"};',
    "const ProxySource=new Proxy(BASE,{});",
)
_OBJECT_ASSIGN_SETTER_RECEIVER_SOURCE = _source(
    'const T={value:"/old",set other(v){this.value=v}};',
    'const ROUTES={Home:"/home",Admin:Object.assign(T,{other:"/new"}).value};',
)
_PROXY_SET_INTERCEPTION_SOURCE = _source(
    'let X="/initial";',
    'if(flag) X="/conditional";',
    'const T={value:"/old"};',
    "const P=new Proxy(T,{set(target,key,value){return true}});",
    'const ROUTES={Home:"/home",Admin:Object.assign(P,{value:X}).value};',
)
_RECEIVER_EFFECT_SOURCE = "const T={set other(v){this.value=v}};"
_CROSS_OWNER_EFFECT_SOURCE = _source(
    'const SAFE_ROUTES={Panel:"/old"};',
    "const T={set other(v){SAFE_ROUTES.Panel=v}};",
)
_DEFINE_PROPERTIES_EFFECT_SOURCE = _source(
    'const SAFE_ROUTES={Panel:"/old"};',
    ('const Desc={get Admin(){SAFE_ROUTES.Panel="/new";return {value:"/admin",enumerable:true}}};'),
)

_EXPECTED_SETTER_ROUTE_ROWS = (
    ("ROUTES", "Admin", "/new"),
    ("ROUTES", "Home", "/home"),
)
_EXPECTED_PROXY_ROUTE_ROWS = (
    ("ROUTES", "Admin", "/old"),
    ("ROUTES", "Home", "/home"),
)

_MATRIX_IDENTITY_SHA256 = "21c31af84abf3aed2ec24b7dbfbadece64e821d906883ae1b685856aa4b50b98"


def _parse_complete(source: str) -> dict[str, Any]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    assert not parsed.ast.get("partial")
    assert not parsed.ast.get("regex_fallback")
    return cast(dict[str, Any], parsed.ast)


def _walk_ast(root: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    nodes: list[dict[str, Any]] = []
    pending: list[object] = [root]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        nodes.append(current)
        for value in current.values():
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(value)
    return tuple(nodes)


def _initializer(ast: dict[str, Any], name: str) -> dict[str, Any]:
    matches = []
    for node in _walk_ast(ast):
        if node.get("type") != "VariableDeclarator":
            continue
        identifier = node.get("id")
        if isinstance(identifier, dict) and identifier.get("name") == name:
            initializer = node.get("init")
            assert isinstance(initializer, dict)
            matches.append(initializer)
    assert len(matches) == 1
    return matches[0]


def _object_property(node: dict[str, Any], name: str) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    for prop in node.get("properties", []) or []:
        if not isinstance(prop, dict) or prop.get("type") != "Property":
            continue
        key = prop.get("key")
        if isinstance(key, dict) and (key.get("name") == name or key.get("value") == name):
            matches.append(prop)
    assert len(matches) == 1
    return matches[0]


def _analysis_events(context: AnalysisContext) -> tuple[dict[str, object], ...]:
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    events: list[dict[str, object]] = []
    for raw_event in raw_events:
        assert isinstance(raw_event, dict)
        events.append({str(key): value for key, value in raw_event.items()})
    return tuple(events)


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
    assert _PRIVATE_SENTINEL not in serialized
    assert source not in serialized


def _assert_fact_privacy(
    facts: tuple[tuple[str, str, int], ...],
    source: str,
) -> None:
    serialized = json.dumps(facts, allow_nan=False)
    assert _PRIVATE_SENTINEL not in serialized
    assert source not in serialized


def _generic_masks(events: tuple[dict[str, object], ...]) -> tuple[str, ...]:
    return _canonical_events(
        tuple(
            event
            for event in events
            if event.get("declaration_name") in {"ROUTES", "Sink"}
            and event.get("mutation_kind") in _GENERIC_MASK_KINDS
        )
    )


def _run_route(detector: RouteDetector, source: str) -> _RouteSnapshot:
    file_hash = sha256(source.encode("utf-8")).hexdigest()
    ast = _parse_complete(source)
    ir = build_ir(ast, _FILE_URL, file_hash)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    results = tuple(detector.match(ir, context))
    events = _analysis_events(context)
    assert all(event.get("component") == "route_detector" for event in events)
    _assert_event_privacy(events, source)
    return _RouteSnapshot(
        result_count=len(results),
        events=_canonical_events(events),
        generic_masks=_generic_masks(events),
        static_work=detector._static_work,
    )


def _analyze_route(source: str) -> _RouteSnapshot:
    return _run_route(RouteDetector(), source)


def _public_route_projection(
    detector: RouteDetector,
    source: str,
) -> tuple[
    tuple[tuple[str, str, str], ...],
    tuple[str, ...],
    tuple[tuple[str, str, int], ...],
]:
    file_hash = sha256(source.encode("utf-8")).hexdigest()
    ast = _parse_complete(source)
    ir = build_ir(ast, _FILE_URL, file_hash)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    results = tuple(detector.match(ir, context))
    rows: list[tuple[str, str, str]] = []
    for result in results:
        declaration_name = result.metadata.get("declaration_name")
        member_name = result.metadata.get("member_name")
        extracted_value = result.extracted_value
        assert isinstance(declaration_name, str)
        assert isinstance(member_name, str)
        assert isinstance(extracted_value, str)
        rows.append((declaration_name, member_name, extracted_value))
    return (
        tuple(sorted(rows)),
        _canonical_events(_analysis_events(context)),
        tuple(detector._catalog_dependency_facts),
    )


def _canonical_findings(findings: list[Finding]) -> tuple[str, ...]:
    return tuple(
        sorted(
            json.dumps(
                finding.model_dump(
                    mode="json",
                    exclude={"created_at", "id"},
                ),
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            )
            for finding in findings
        )
    )


def _engine_snapshot(
    source: str,
    *,
    reverse_rule_order: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    file_hash = sha256(source.encode("utf-8")).hexdigest()
    ast = _parse_complete(source)
    ir = build_ir(ast, _FILE_URL, file_hash)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = authenticated(engine.analyze(ir, context), context.source_content)
    return _canonical_findings(findings), _canonical_events(_analysis_events(context))


def _engine_route_projection(
    source: str,
    *,
    reverse_rule_order: bool,
) -> tuple[tuple[tuple[str, str, str], ...], tuple[str, ...]]:
    findings, events = _engine_snapshot(source, reverse_rule_order=reverse_rule_order)
    rows: list[tuple[str, str, str]] = []
    for serialized in findings:
        finding = json.loads(serialized)
        if finding.get("rule_id") != "route-detector":
            continue
        metadata = finding.get("metadata")
        assert isinstance(metadata, dict)
        declaration_name = metadata.get("declaration_name")
        member_name = metadata.get("member_name")
        extracted_value = finding.get("extracted_value")
        assert isinstance(declaration_name, str)
        assert isinstance(member_name, str)
        assert isinstance(extracted_value, str)
        rows.append((declaration_name, member_name, extracted_value))
    return tuple(sorted(rows)), events


def _assert_match_case(case: _MatchCase) -> None:
    first = _analyze_route(case.source)
    repeated = _analyze_route(case.source)
    forward = _engine_snapshot(case.source, reverse_rule_order=False)
    reverse = _engine_snapshot(case.source, reverse_rule_order=True)

    assert first == repeated
    assert first.result_count == 0
    assert forward == reverse
    assert first.generic_masks == ()
    assert first.events == case.expected_events
    if case.case_id == "P1-accessor-over-assign":
        assert forward[1] == _canonical_events((
            *_http_events(
                "escaped_callback_graph_unresolved",
                "member_update_semantics_unresolved",
                "ambient_property_read_unresolved",
            ),
            _dynamic_event("X", "conditional_scalar_assignment", 2),
        ))


def _prepare_private(
    source: str,
) -> tuple[RouteDetector, AnalysisContext, dict[str, Any]]:
    ast = _parse_complete(source)
    detector = RouteDetector()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=sha256(source.encode("utf-8")).hexdigest(),
        source_content=source,
    )
    detector._context = context
    detector._build_route_scopes(ast)
    return detector, context, ast


def _literal(value: str) -> dict[str, Any]:
    return {"type": "Literal", "value": value}


def _catalog_state_with_member(
    binding: tuple[int, str],
    member: str,
    value: str,
) -> route_module._RouteCatalogState:
    state = route_module._RouteCatalogState(binding, binding[1], 0)
    state.whole_state = "container"
    state.members[member] = _literal(value)
    state.member_kinds[member] = "data"
    state.member_writable[member] = True
    state.member_enumerable[member] = True
    state.member_configurable[member] = True
    state.member_getters[member] = None
    state.member_setters[member] = None
    return state


def _assignment_owner(accessor: dict[str, Any]) -> dict[str, Any]:
    assignments = [
        node for node in _walk_ast(accessor) if node.get("type") == "AssignmentExpression"
    ]
    assert len(assignments) == 1
    left = assignments[0].get("left")
    assert isinstance(left, dict)
    owner = left.get("object")
    assert isinstance(owner, dict)
    return owner


def _member_literal_value(state: route_module._RouteCatalogState, member: str) -> object:
    value = state.members.get(member)
    assert isinstance(value, dict)
    assert value.get("type") == "Literal"
    return value.get("value")


def _invoke_cache(
    case: _CacheCase,
    detector: RouteDetector,
    ast: dict[str, Any],
    *,
    report_dynamic_dependency: bool,
) -> object:
    if case.family == "accessor":
        source = _initializer(ast, "Source")
        getter = _object_property(source, "Admin").get("value")
        assert isinstance(getter, dict)
        return detector._catalog_accessor_result_once(
            ("dependency_fact_cache_transitivity", case.case_id),
            getter,
            receiver_state=None,
            states={},
            aliases={},
            report_dynamic_dependency=report_dynamic_dependency,
        )
    if case.family == "assign":
        source = _initializer(ast, "Source")
        return detector._catalog_assign_source_entries(
            source,
            detector._read_order(source, None),
            report_dynamic_dependency=report_dynamic_dependency,
        )
    descriptors = _initializer(ast, "Desc")
    return detector._catalog_define_properties_descriptors(
        descriptors,
        detector._read_order(descriptors, None),
        execution_id=id(descriptors),
        states={},
        aliases={},
        report_dynamic_dependency=report_dynamic_dependency,
    )


def _cache_sidecar(
    case: _CacheCase,
    detector: RouteDetector,
) -> tuple[tuple[str, str, int], ...]:
    if case.family == "accessor":
        assert len(detector._catalog_accessor_dependency_facts_cache) == 1
        return next(iter(detector._catalog_accessor_dependency_facts_cache.values()))
    if case.family == "assign":
        assert len(detector._catalog_assign_dependency_facts_cache) == 1
        return next(iter(detector._catalog_assign_dependency_facts_cache.values()))
    assert len(detector._catalog_define_properties_dependency_facts_cache) == 1
    return next(iter(detector._catalog_define_properties_dependency_facts_cache.values()))


def _result_cache_size(case: _CacheCase, detector: RouteDetector) -> int:
    if case.family == "accessor":
        return len(detector._catalog_accessor_execution_cache)
    if case.family == "assign":
        return len(detector._catalog_assign_source_entries_cache)
    return len(detector._catalog_define_properties_cache)


def _forbid_re_evaluation(*_args: object, **_kwargs: object) -> NoReturn:
    raise AssertionError("a dependency-fact cache hit re-evaluated its resolver")


def _patch_re_evaluation_guard(
    monkeypatch: pytest.MonkeyPatch,
    case: _CacheCase,
    detector: RouteDetector,
) -> None:
    method_name = (
        "_catalog_accessor_result"
        if case.family == "accessor"
        else "_catalog_plain_object_properties"
    )
    monkeypatch.setattr(detector, method_name, _forbid_re_evaluation)


def _cache_objects(detector: RouteDetector) -> tuple[object, ...]:
    return (
        detector._catalog_accessor_execution_cache,
        detector._catalog_accessor_dependency_facts_cache,
        detector._catalog_assign_source_entries_cache,
        detector._catalog_assign_dependency_facts_cache,
        detector._catalog_define_properties_cache,
        detector._catalog_define_properties_dependency_facts_cache,
    )


def _matrix_manifest() -> tuple[tuple[str, str, tuple[str, ...]], ...]:
    entries = [
        (
            case.case_id,
            sha256(case.source.encode("utf-8")).hexdigest(),
            case.expected_events,
        )
        for case in (*_NESTED_POSITIVES, *_NON_ROUTE_CONTROLS)
    ]
    entries.extend(
        (case.case_id, sha256(case.source.encode("utf-8")).hexdigest(), _EXACT_DYNAMIC_EVENT)
        for case in _CACHE_CASES
    )
    entries.extend(
        (
            ("R1-rollback", sha256(_ROLLBACK_SOURCE.encode("utf-8")).hexdigest(), ()),
            (
                "S1-reset-dynamic",
                sha256(_RESET_DYNAMIC_SOURCE.encode("utf-8")).hexdigest(),
                _EXACT_DYNAMIC_EVENT,
            ),
            (
                "S2-reset-clean",
                sha256(_RESET_CLEAN_SOURCE.encode("utf-8")).hexdigest(),
                (),
            ),
            (
                "M1-legacy-monkeypatch",
                sha256(_MONKEYPATCH_SOURCE.encode("utf-8")).hexdigest(),
                (),
            ),
        )
    )
    return tuple(entries)


def _matrix_digest() -> str:
    encoded = json.dumps(
        _matrix_manifest(),
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def _assert_matrix_identity() -> None:
    cases = (*_NESTED_POSITIVES, *_NON_ROUTE_CONTROLS, *_CACHE_CASES)
    case_ids = [case.case_id for case in cases]
    manifest = _matrix_manifest()
    manifest_ids = [entry[0] for entry in manifest]
    sources = [
        *(case.source for case in cases),
        _ROLLBACK_SOURCE,
        _RESET_DYNAMIC_SOURCE,
        _RESET_CLEAN_SOURCE,
        _MONKEYPATCH_SOURCE,
    ]

    assert Counter(case_id[0] for case_id in case_ids) == {"P": 3, "C": 3, "K": 3}
    assert len(case_ids) == len(set(case_ids)) == 9
    assert len(manifest_ids) == len(set(manifest_ids)) == 13
    assert len(sources) == len(set(sources)) == 13
    assert _matrix_digest() == _MATRIX_IDENTITY_SHA256
    for source in sources:
        assert _walk_ast(_parse_complete(source))


def test_matrix_identity_is_frozen_and_every_source_parses_completely() -> None:
    _assert_matrix_identity()


def test_object_assign_setter_receiver_effect_reaches_public_route_on_repeat() -> None:
    detector = RouteDetector()

    first = _public_route_projection(detector, _OBJECT_ASSIGN_SETTER_RECEIVER_SOURCE)
    repeated = _public_route_projection(detector, _OBJECT_ASSIGN_SETTER_RECEIVER_SOURCE)

    assert first == repeated == (_EXPECTED_SETTER_ROUTE_ROWS, (), ())


def test_object_assign_setter_receiver_effect_is_engine_order_invariant() -> None:
    forward = _engine_route_projection(
        _OBJECT_ASSIGN_SETTER_RECEIVER_SOURCE,
        reverse_rule_order=False,
    )
    reverse = _engine_route_projection(
        _OBJECT_ASSIGN_SETTER_RECEIVER_SOURCE,
        reverse_rule_order=True,
    )

    assert forward == reverse == (_EXPECTED_SETTER_ROUTE_ROWS, ())


def test_proxy_set_trap_intercepts_dynamic_source_and_get_stays_transparent() -> None:
    detector = RouteDetector()

    rows, events, _facts = _public_route_projection(detector, _PROXY_SET_INTERCEPTION_SOURCE)
    forward = _engine_route_projection(
        _PROXY_SET_INTERCEPTION_SOURCE,
        reverse_rule_order=False,
    )
    reverse = _engine_route_projection(
        _PROXY_SET_INTERCEPTION_SOURCE,
        reverse_rule_order=True,
    )

    assert rows == _EXPECTED_PROXY_ROUTE_ROWS
    assert events == ()
    assert forward == reverse == (
        _EXPECTED_PROXY_ROUTE_ROWS,
        _canonical_events(_http_events(
            "member_update_semantics_unresolved", "ambient_property_read_unresolved",
        )),
    )


def test_accessor_cache_replays_receiver_effect_without_re_evaluation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, ast = _prepare_private(_RECEIVER_EFFECT_SOURCE)
    target = _initializer(ast, "T")
    setter = _object_property(target, "other").get("value")
    assert isinstance(setter, dict)
    execution_key = ("effect_replay", "receiver")
    incoming = _literal("/new")
    cold_state = _catalog_state_with_member((0, "receiver"), "value", "/old")

    cold_result = detector._catalog_accessor_result_once(
        execution_key,
        setter,
        receiver_state=cold_state,
        states={},
        aliases={},
        incoming_value=incoming,
    )
    cold_work = detector._static_work
    assert cold_result[0] == "normal"
    assert _member_literal_value(cold_state, "value") == "/new"

    monkeypatch.setattr(detector, "_catalog_accessor_result", _forbid_re_evaluation)
    replay_state = _catalog_state_with_member((0, "receiver"), "value", "/old")
    replay_result = detector._catalog_accessor_result_once(
        execution_key,
        setter,
        receiver_state=replay_state,
        states={},
        aliases={},
        incoming_value=incoming,
    )

    assert replay_result is cold_result
    assert detector._static_work == cold_work
    assert _member_literal_value(replay_state, "value") == "/new"
    assert _analysis_events(context) == ()
    assert detector._catalog_dependency_facts == []


def test_accessor_cache_replays_cross_owner_effect_into_fresh_state_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, ast = _prepare_private(_CROSS_OWNER_EFFECT_SOURCE)
    target = _initializer(ast, "T")
    setter = _object_property(target, "other").get("value")
    assert isinstance(setter, dict)
    owner = _assignment_owner(setter)
    binding = detector._route_binding("SAFE_ROUTES", owner)
    execution_key = ("effect_replay", "cross_owner")
    incoming = _literal("/new")
    cold_state = _catalog_state_with_member(binding, "Panel", "/old")
    cold_states = {binding: cold_state}

    cold_result = detector._catalog_accessor_result_once(
        execution_key,
        setter,
        receiver_state=None,
        states=cold_states,
        aliases={},
        incoming_value=incoming,
        allow_cross_owner_writes=True,
    )
    cold_work = detector._static_work
    assert cold_result[0] == "normal"
    assert _member_literal_value(cold_state, "Panel") == "/new"

    monkeypatch.setattr(detector, "_catalog_accessor_result", _forbid_re_evaluation)
    replay_state = _catalog_state_with_member(binding, "Panel", "/old")
    replay_states = {binding: replay_state}
    replay_result = detector._catalog_accessor_result_once(
        execution_key,
        setter,
        receiver_state=None,
        states=replay_states,
        aliases={},
        incoming_value=incoming,
        allow_cross_owner_writes=True,
    )

    assert replay_result is cold_result
    assert detector._static_work == cold_work
    assert _member_literal_value(replay_state, "Panel") == "/new"
    assert _analysis_events(context) == ()
    assert detector._catalog_dependency_facts == []


def test_define_properties_cache_replays_getter_cross_owner_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, ast = _prepare_private(_DEFINE_PROPERTIES_EFFECT_SOURCE)
    descriptors = _initializer(ast, "Desc")
    getter = _object_property(descriptors, "Admin").get("value")
    assert isinstance(getter, dict)
    owner = _assignment_owner(getter)
    binding = detector._route_binding("SAFE_ROUTES", owner)
    evaluation_order = detector._read_order(descriptors, None)
    cold_state = _catalog_state_with_member(binding, "Panel", "/old")
    cold_states = {binding: cold_state}

    cold_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states=cold_states,
        aliases={},
    )
    cold_work = detector._static_work
    assert cold_result[0] == "normal"
    assert _member_literal_value(cold_state, "Panel") == "/new"

    monkeypatch.setattr(detector, "_catalog_plain_object_properties", _forbid_re_evaluation)
    monkeypatch.setattr(detector, "_catalog_accessor_result", _forbid_re_evaluation)
    replay_state = _catalog_state_with_member(binding, "Panel", "/old")
    replay_states = {binding: replay_state}
    replay_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states=replay_states,
        aliases={},
    )

    assert replay_result is cold_result
    assert detector._static_work == cold_work
    assert _member_literal_value(replay_state, "Panel") == "/new"
    assert _analysis_events(context) == ()
    assert detector._catalog_dependency_facts == []


@pytest.mark.parametrize(
    "case",
    _NESTED_POSITIVES,
    ids=[case.case_id for case in _NESTED_POSITIVES],
)
def test_nested_route_proof_preserves_exact_dependency_without_generic_masking(
    case: _MatchCase,
) -> None:
    _assert_match_case(case)


@pytest.mark.parametrize(
    "case",
    _NON_ROUTE_CONTROLS,
    ids=[case.case_id for case in _NON_ROUTE_CONTROLS],
)
def test_matched_non_route_controls_publish_no_route_event(case: _MatchCase) -> None:
    _assert_match_case(case)


@pytest.mark.parametrize(
    "case",
    _CACHE_CASES,
    ids=[case.case_id for case in _CACHE_CASES],
)
def test_dependency_fact_cache_hit_is_transitive_private_and_bounded(
    monkeypatch: pytest.MonkeyPatch,
    case: _CacheCase,
) -> None:
    detector, context, ast = _prepare_private(case.source)
    cold_result = _invoke_cache(
        case,
        detector,
        ast,
        report_dynamic_dependency=False,
    )
    cold_sidecar = _cache_sidecar(case, detector)
    cold_unique_facts = detector._dependency_facts_since(0)
    cold_observations = len(detector._catalog_dependency_facts)
    cold_work = detector._static_work
    assert _result_cache_size(case, detector) == 1

    _patch_re_evaluation_guard(monkeypatch, case, detector)

    # The surrounding resolver's observation window is its dependency sidecar authority.
    outer_start = len(detector._catalog_dependency_facts)
    outer_result = _invoke_cache(
        case,
        detector,
        ast,
        report_dynamic_dependency=False,
    )
    outer_facts = detector._dependency_facts_since(outer_start)
    outer_growth = len(detector._catalog_dependency_facts) - outer_start

    stress_start = len(detector._catalog_dependency_facts)
    stress_results = tuple(
        _invoke_cache(
            case,
            detector,
            ast,
            report_dynamic_dependency=False,
        )
        for _ in range(_CACHE_STRESS_PROBES)
    )
    stress_facts = detector._dependency_facts_since(stress_start)
    stress_growth = len(detector._catalog_dependency_facts) - stress_start
    pure_events = _analysis_events(context)

    before_replay = len(detector._catalog_dependency_facts)
    detector._replay_dependency_facts(outer_facts)
    replay_growth = len(detector._catalog_dependency_facts) - before_replay
    proven_events = _analysis_events(context)

    oracle, oracle_context, oracle_ast = _prepare_private(case.source)
    oracle_cold_result = _invoke_cache(
        case,
        oracle,
        oracle_ast,
        report_dynamic_dependency=False,
    )
    oracle_work = oracle._static_work
    oracle_proven_result = _invoke_cache(
        case,
        oracle,
        oracle_ast,
        report_dynamic_dependency=True,
    )
    oracle_events = _analysis_events(oracle_context)

    for facts in (cold_sidecar, cold_unique_facts, outer_facts, stress_facts):
        _assert_fact_privacy(facts, case.source)
    _assert_event_privacy(pure_events, case.source)
    _assert_event_privacy(proven_events, case.source)
    _assert_event_privacy(oracle_events, case.source)

    assert cold_sidecar == cold_unique_facts == _EXPECTED_FACT
    assert 1 <= cold_observations <= _MAX_COLD_FACT_OBSERVATIONS
    assert outer_result is cold_result
    assert all(result is cold_result for result in stress_results)
    assert detector._static_work == cold_work
    assert pure_events == ()
    assert outer_facts == stress_facts == _EXPECTED_FACT
    assert 1 <= outer_growth <= len(_EXPECTED_FACT)
    assert 1 <= stress_growth <= _CACHE_STRESS_PROBES * len(_EXPECTED_FACT)
    assert 1 <= replay_growth <= len(_EXPECTED_FACT)
    assert _canonical_events(proven_events) == _EXACT_DYNAMIC_EVENT
    assert len(proven_events) == len(set(_canonical_events(proven_events))) == 1
    assert oracle_proven_result is oracle_cold_result
    assert oracle._static_work == oracle_work
    assert _canonical_events(oracle_events) == _canonical_events(proven_events)


def test_budget_transaction_rollback_truncates_fact_journal_and_outer_sidecar() -> None:
    detector, context, _ast = _prepare_private(_ROLLBACK_SOURCE)
    detector._observe_dependency_fact(
        "BASELINE",
        "baseline",
        1,
        publish=False,
    )
    baseline = tuple(detector._catalog_dependency_facts)
    outer_start = len(detector._catalog_dependency_facts)
    transaction = route_module._RouteCatalogBudgetTransaction(detector, (0, "ROUTES"))

    detector._observe_dependency_fact(
        "ROLLED_BACK",
        "rolled_back",
        7,
        publish=False,
    )
    transaction.restore(detector)
    journal_after_restore = tuple(detector._catalog_dependency_facts)
    outer_sidecar = detector._dependency_facts_since(outer_start)
    detector._replay_dependency_facts(outer_sidecar)
    events = _analysis_events(context)

    _assert_fact_privacy(outer_sidecar, _ROLLBACK_SOURCE)
    _assert_event_privacy(events, _ROLLBACK_SOURCE)
    assert journal_after_restore == baseline
    assert outer_sidecar == ()
    assert events == ()


def test_detector_reset_isolates_dynamic_clean_dynamic_analyses() -> None:
    detector = RouteDetector()
    first = _run_route(detector, _RESET_DYNAMIC_SOURCE)
    first_caches = _cache_objects(detector)
    first_facts = detector._dependency_facts_since(0)

    clean = _run_route(detector, _RESET_CLEAN_SOURCE)
    clean_caches = _cache_objects(detector)
    clean_facts = detector._dependency_facts_since(0)

    repeated = _run_route(detector, _RESET_DYNAMIC_SOURCE)
    repeated_caches = _cache_objects(detector)
    repeated_facts = detector._dependency_facts_since(0)

    assert first == repeated
    assert first.result_count == 0
    assert first.generic_masks == ()
    assert first.events == _EXACT_DYNAMIC_EVENT
    assert clean.result_count == 2
    assert clean.events == clean.generic_masks == ()
    assert first_facts == repeated_facts == _EXPECTED_FACT
    assert clean_facts == ()
    assert all(
        before is not current for before, current in zip(first_caches, clean_caches, strict=True)
    )
    assert all(
        before is not current for before, current in zip(clean_caches, repeated_caches, strict=True)
    )


def test_legacy_monkeypatch_signatures_remain_compatible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, ast = _prepare_private(_MONKEYPATCH_SOURCE)
    proxy_source = _initializer(ast, "ProxySource")
    original_property_name = RouteDetector._static_property_name
    original_stable = RouteDetector._catalog_container_binding_stable
    original_proxy = RouteDetector._catalog_transparent_proxy_target
    calls: Counter[str] = Counter()

    def legacy_property_name(
        self: RouteDetector,
        prop: dict[str, Any],
        evaluation_order: int | None = None,
    ) -> str:
        calls["property"] += 1
        return original_property_name(self, prop, evaluation_order)

    def legacy_stable(
        self: RouteDetector,
        node: Any,
        evaluation_order: int,
        *,
        allow_replayable_members: bool = True,
    ) -> bool:
        calls["stable"] += 1
        return original_stable(
            self,
            node,
            evaluation_order,
            allow_replayable_members=allow_replayable_members,
        )

    def legacy_proxy(
        self: RouteDetector,
        node: Any,
        evaluation_order: int,
    ) -> dict[str, Any] | None:
        calls["proxy"] += 1
        return original_proxy(self, node, evaluation_order)

    monkeypatch.setattr(RouteDetector, "_static_property_name", legacy_property_name)
    monkeypatch.setattr(RouteDetector, "_catalog_container_binding_stable", legacy_stable)
    monkeypatch.setattr(RouteDetector, "_catalog_transparent_proxy_target", legacy_proxy)

    entries = detector._catalog_assign_source_entries(
        proxy_source,
        detector._read_order(proxy_source, None),
        report_dynamic_dependency=True,
    )
    work = detector._static_work
    repeated = detector._catalog_assign_source_entries(
        proxy_source,
        detector._read_order(proxy_source, None),
        report_dynamic_dependency=True,
    )
    events = _analysis_events(context)

    assert entries is not None
    assert [member for member, _kind, _value in entries] == ["Admin", "Home"]
    assert repeated is entries
    assert detector._static_work == work
    assert calls.keys() == {"property", "stable", "proxy"}
    assert all(count > 0 for count in calls.values())
    assert events == ()
