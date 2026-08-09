"""Chronological and atomic Route accessor-effect cache replay authority."""

from __future__ import annotations

import json
from copy import deepcopy
from hashlib import sha256
from typing import Any, NoReturn, cast

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine

_FILE_URL = "route-dependency-fact-effect-replay-order.js"
_PUBLIC_ORDER_SOURCE = (
    "const SAFE_ROUTES={Home:'/home',Panel:'/old'};"
    "const Desc={get First(){SAFE_ROUTES.Panel='/one';"
    "return {value:'/first',enumerable:true}},"
    "get Second(){SAFE_ROUTES.Panel='/two';"
    "return {value:'/second',enumerable:true}}};"
    "const Pages={};Object.defineProperties(Pages,Desc);"
)
_DUPLICATE_OCCURRENCE_SOURCE = (
    "const R={};const T={set one(v){R.value=v},set two(v){R.value=v}};const D={};"
)
_TWO_TARGET_SOURCE = "const A={};const B={};const T={set other(v){A.X=v;B.Y=v}};"
_NESTED_OCCURRENCE_SOURCE = (
    "const Inner={get Path(){return '/a'}};"
    "const Later={get Path(){return '/b'}};"
    "const Desc={get Admin(){return "
    "{value:[Inner.Path,Inner.Path,Later.Path],enumerable:true}}};"
    "const Pages={};Object.defineProperties(Pages,Desc);"
)
_DESCRIPTOR_FIELD_EFFECT_SOURCE = (
    "const SAFE_ROUTES={Panel:'/old'};"
    "const Desc={get Admin(){SAFE_ROUTES.Panel='/outer';"
    "return {get value(){SAFE_ROUTES.Panel='/inner';return '/admin'},enumerable:true}}};"
    "const Pages={};Object.defineProperties(Pages,Desc);"
)
_RECEIVER_CONTEXT_SOURCE = (
    "const T={_v:'/old',get value(){this._v='/one';"
    "return {value:'/first',enumerable:true}}};"
    "const Desc={get First(){return Object.assign(T,{}).value}};"
    "const Pages={};Object.defineProperties(Pages,Desc);"
)
_SOURCE_SHA256 = {
    _PUBLIC_ORDER_SOURCE: "7e50b8ea2d88ed3d894014500535b1e39726c7b8c18194aa83ec8807cd126a9d",
    _DUPLICATE_OCCURRENCE_SOURCE: (
        "9a5cb9f932c6ff3dfd45bf42b30ba9e834b5cd043d7c306cbacac0deb18a61e0"
    ),
    _TWO_TARGET_SOURCE: "a70553e0f627e0b0e30720fae16fdff6560b1bb9afe777cbdfa45c1c38f593a7",
    _NESTED_OCCURRENCE_SOURCE: ("154efe2f7787c9000a3c5ca1c4d2c3de442e4b445476e522cf664c26b0f2c5c7"),
    _DESCRIPTOR_FIELD_EFFECT_SOURCE: (
        "c9d5a4aab74b6fb401dd483d77d628c4f9c4a3c4e78f1e3fb3a297b718def89c"
    ),
    _RECEIVER_CONTEXT_SOURCE: ("30b3b06b7fdb8cac21916463c2a6e5fd67e54ae40385210bb7dc81bfb3219d02"),
}
_EXPECTED_PUBLIC_ROWS = (
    ("SAFE_ROUTES", "Home", "/home"),
    ("SAFE_ROUTES", "Panel", "/two"),
)
_STATE_MAP_NAMES = (
    "member_configurable",
    "member_enumerable",
    "member_getters",
    "member_kinds",
    "member_setters",
    "member_writable",
    "members",
)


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
    matches: list[dict[str, Any]] = []
    for node in _walk_ast(ast):
        if node.get("type") != "VariableDeclarator":
            continue
        identifier = node.get("id")
        initializer = node.get("init")
        if (
            isinstance(identifier, dict)
            and identifier.get("name") == name
            and isinstance(initializer, dict)
        ):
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


def _returned_object(accessor: dict[str, Any]) -> dict[str, Any]:
    body = accessor.get("body")
    assert isinstance(body, dict)
    assert body.get("type") == "BlockStatement"
    returns = [
        statement
        for statement in body.get("body", []) or []
        if isinstance(statement, dict) and statement.get("type") == "ReturnStatement"
    ]
    assert len(returns) == 1
    returned = returns[0].get("argument")
    assert isinstance(returned, dict)
    assert returned.get("type") == "ObjectExpression"
    return returned


def _assignment_owners(
    detector: RouteDetector,
    accessor: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    assignments = sorted(
        (node for node in _walk_ast(accessor) if node.get("type") == "AssignmentExpression"),
        key=lambda node: detector._read_order(node, None),
    )
    owners: list[dict[str, Any]] = []
    for assignment in assignments:
        left = assignment.get("left")
        assert isinstance(left, dict)
        owner = left.get("object")
        assert isinstance(owner, dict)
        owners.append(owner)
    return tuple(owners)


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


def _state_signature(state: route_module._RouteCatalogState) -> tuple[object, ...]:
    return (
        *(deepcopy(getattr(state, name)) for name in _STATE_MAP_NAMES),
        state.whole_state,
    )


def _state_map_identities(state: route_module._RouteCatalogState) -> tuple[int, ...]:
    return tuple(id(getattr(state, name)) for name in _STATE_MAP_NAMES)


def _member_literal_value(state: route_module._RouteCatalogState, member: str) -> object:
    value = state.members.get(member)
    assert isinstance(value, dict)
    assert value.get("type") == "Literal"
    return value.get("value")


def _projection_literal_value(
    projection: route_module._RouteCatalogStateProjection,
    member: str,
) -> object:
    value = dict(projection.members).get(member)
    assert isinstance(value, dict)
    assert value.get("type") == "Literal"
    return value.get("value")


def _analysis_events(context: AnalysisContext) -> tuple[str, ...]:
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    return tuple(
        json.dumps(event, allow_nan=False, separators=(",", ":"), sort_keys=True)
        for event in raw_events
    )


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


def _route_rows(results: object) -> tuple[tuple[str, str, str], ...]:
    rows: list[tuple[str, str, str]] = []
    assert isinstance(results, (list, tuple))
    for result in results:
        declaration_name = result.metadata.get("declaration_name")
        member_name = result.metadata.get("member_name")
        extracted_value = result.extracted_value
        assert isinstance(declaration_name, str)
        assert isinstance(member_name, str)
        assert isinstance(extracted_value, str)
        rows.append((declaration_name, member_name, extracted_value))
    return tuple(sorted(rows))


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
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    ir = build_ir(ast, _FILE_URL, file_hash)
    results = tuple(detector.match(ir, context))
    return (
        _route_rows(results),
        _analysis_events(context),
        tuple(detector._catalog_dependency_facts),
    )


def _engine_route_projection(
    source: str,
    *,
    reverse_rule_order: bool,
) -> tuple[tuple[tuple[str, str, str], ...], tuple[str, ...]]:
    file_hash = sha256(source.encode("utf-8")).hexdigest()
    ast = _parse_complete(source)
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = [
        finding
        for finding in engine.analyze(build_ir(ast, _FILE_URL, file_hash), context)
        if finding.rule_id == "route-detector"
    ]
    return _route_rows(findings), _analysis_events(context)


def _forbid_re_evaluation(*_args: object, **_kwargs: object) -> NoReturn:
    raise AssertionError("an outer effect cache hit re-evaluated its descriptor source")


def _accessor_record(
    detector: RouteDetector,
    cache_key: tuple[object, ...],
) -> route_module._RouteAccessorExecution:
    record = detector._catalog_accessor_execution_cache[cache_key]
    assert isinstance(record, route_module._RouteAccessorExecution)
    return record


def _owned_accessor_effect_keys(
    record: route_module._RouteAccessorExecution,
) -> tuple[tuple[object, ...], ...] | None:
    owned = getattr(record, "accessor_effect_keys", None)
    if owned is None:
        return None
    assert isinstance(owned, tuple)
    assert all(isinstance(key, tuple) for key in owned)
    return cast(tuple[tuple[object, ...], ...], owned)


def _two_target_fixture() -> tuple[
    RouteDetector,
    AnalysisContext,
    dict[str, Any],
    tuple[int, str],
    tuple[int, str],
    tuple[object, ...],
    tuple[str, dict[str, Any] | None],
    route_module._RouteAccessorExecution,
]:
    detector, context, ast = _prepare_private(_TWO_TARGET_SOURCE)
    target = _initializer(ast, "T")
    setter = _object_property(target, "other").get("value")
    assert isinstance(setter, dict)
    owners = _assignment_owners(detector, setter)
    assert len(owners) == 2
    binding_a = detector._route_binding("A", owners[0])
    binding_b = detector._route_binding("B", owners[1])
    cold_a = _catalog_state_with_member(binding_a, "X", "/old-a")
    cold_b = _catalog_state_with_member(binding_b, "Y", "/old-b")
    execution_key = ("atomic_effect_replay", "two-target")
    cold_result = detector._catalog_accessor_result_once(
        execution_key,
        setter,
        receiver_state=None,
        states={binding_a: cold_a, binding_b: cold_b},
        aliases={},
        incoming_value=_literal("/new"),
        allow_cross_owner_writes=True,
    )
    cache_key = (id(setter), True, *execution_key)
    record = _accessor_record(detector, cache_key)

    assert cold_result[0] == "normal"
    assert _member_literal_value(cold_a, "X") == "/new"
    assert _member_literal_value(cold_b, "Y") == "/new"
    assert tuple(effect.binding for effect in record.effects) == (binding_a, binding_b)
    assert tuple(
        _projection_literal_value(effect.before, member)
        for effect, member in zip(record.effects, ("X", "Y"), strict=True)
    ) == ("/old-a", "/old-b")
    assert tuple(
        _projection_literal_value(effect.after, member)
        for effect, member in zip(record.effects, ("X", "Y"), strict=True)
    ) == ("/new", "/new")
    return (
        detector,
        context,
        setter,
        binding_a,
        binding_b,
        cache_key,
        cold_result,
        record,
    )


def test_effect_replay_order_sources_are_frozen_and_parse_completely() -> None:
    assert len(_SOURCE_SHA256) == 6
    for source, expected_sha256 in _SOURCE_SHA256.items():
        assert sha256(source.encode("utf-8")).hexdigest() == expected_sha256
        assert _walk_ast(_parse_complete(source))


def test_ordered_descriptor_getter_effects_are_repeat_and_engine_invariant() -> None:
    detector = RouteDetector()

    first = _public_route_projection(detector, _PUBLIC_ORDER_SOURCE)
    first_work = detector._static_work
    repeated = _public_route_projection(detector, _PUBLIC_ORDER_SOURCE)
    repeated_work = detector._static_work
    forward = _engine_route_projection(_PUBLIC_ORDER_SOURCE, reverse_rule_order=False)
    reverse = _engine_route_projection(_PUBLIC_ORDER_SOURCE, reverse_rule_order=True)

    assert first == repeated == (_EXPECTED_PUBLIC_ROWS, (), ())
    assert first_work == repeated_work == 42
    assert forward == reverse == (_EXPECTED_PUBLIC_ROWS, ())


def test_nested_accessor_occurrences_are_owned_once_with_exact_multiplicity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, ast = _prepare_private(_NESTED_OCCURRENCE_SOURCE)
    inner = _initializer(ast, "Inner")
    later = _initializer(ast, "Later")
    descriptors = _initializer(ast, "Desc")
    accessor_a = _object_property(inner, "Path").get("value")
    accessor_b = _object_property(later, "Path").get("value")
    outer_accessor = _object_property(descriptors, "Admin").get("value")
    assert isinstance(accessor_a, dict)
    assert isinstance(accessor_b, dict)
    assert isinstance(outer_accessor, dict)
    evaluation_order = detector._read_order(descriptors, None)
    key_a = (id(accessor_a), False, "member_projection", id(inner), "Path")
    key_b = (id(accessor_b), False, "member_projection", id(later), "Path")
    outer_key = (
        id(outer_accessor),
        True,
        "define_properties_get",
        id(descriptors),
        "Admin",
    )
    expected_owned = (key_a, key_a, key_b)
    raw_key_trace: list[tuple[object, ...]] = []
    original_record = detector._record_catalog_accessor_effect_keys

    def trace_record(keys: tuple[tuple[object, ...], ...]) -> None:
        raw_key_trace.extend(keys)
        original_record(keys)

    monkeypatch.setattr(detector, "_record_catalog_accessor_effect_keys", trace_record)
    cold_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states={},
        aliases={},
    )
    cold_work = detector._static_work
    define_key = (id(descriptors), evaluation_order)
    define_record = detector._catalog_define_properties_cache[define_key]
    assert isinstance(define_record, route_module._RouteDefinePropertiesExecution)
    record_a = _accessor_record(detector, key_a)
    record_b = _accessor_record(detector, key_b)
    outer_record = _accessor_record(detector, outer_key)

    assert cold_result is define_record.result
    assert cold_result[0] == "normal"
    assert [member for member, _descriptor in cold_result[1]] == ["Admin"]
    assert cold_work == 25
    assert len(detector._catalog_accessor_execution_cache) == 3
    assert record_a.effects == record_b.effects == outer_record.effects == ()
    assert raw_key_trace == [*expected_owned, outer_key, *expected_owned]
    assert _owned_accessor_effect_keys(record_a) == ()
    assert _owned_accessor_effect_keys(record_b) == ()
    assert _owned_accessor_effect_keys(outer_record) == expected_owned
    assert define_record.accessor_effect_keys == (outer_key,)

    # Either legacy set-like mutation loses the second runtime occurrence.
    assert tuple(dict.fromkeys(expected_owned)) == (key_a, key_b)
    assert tuple(dict.fromkeys(expected_owned)) != _owned_accessor_effect_keys(outer_record)

    repeated_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states={},
        aliases={},
    )

    assert repeated_result is cold_result
    assert detector._static_work == cold_work
    assert raw_key_trace == [*expected_owned, outer_key, *expected_owned, outer_key]
    assert detector._catalog_accessor_execution_cache[key_a] is record_a
    assert detector._catalog_accessor_execution_cache[key_b] is record_b
    assert detector._catalog_accessor_execution_cache[outer_key] is outer_record
    assert detector._catalog_define_properties_cache[define_key] is define_record
    assert _analysis_events(context) == ()


def test_descriptor_field_effects_remain_ordered_define_owned_siblings() -> None:
    detector, context, ast = _prepare_private(_DESCRIPTOR_FIELD_EFFECT_SOURCE)
    descriptors = _initializer(ast, "Desc")
    outer_accessor = _object_property(descriptors, "Admin").get("value")
    assert isinstance(outer_accessor, dict)
    descriptor_object = _returned_object(outer_accessor)
    field_accessor = _object_property(descriptor_object, "value").get("value")
    assert isinstance(field_accessor, dict)
    owners = _assignment_owners(detector, outer_accessor)
    assert len(owners) == 2
    binding = detector._route_binding("SAFE_ROUTES", owners[0])
    assert detector._route_binding("SAFE_ROUTES", owners[1]) == binding
    state = _catalog_state_with_member(binding, "Panel", "/old")
    evaluation_order = detector._read_order(descriptors, None)
    outer_key = (
        id(outer_accessor),
        True,
        "define_properties_get",
        id(descriptors),
        "Admin",
    )
    field_key = (
        id(field_accessor),
        False,
        "descriptor_field_get",
        id(descriptor_object),
        "define_properties_descriptor",
        id(descriptors),
        "Admin",
        "value",
    )

    cold_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states={binding: state},
        aliases={},
    )
    cold_work = detector._static_work
    outer_record = _accessor_record(detector, outer_key)
    field_record = _accessor_record(detector, field_key)
    define_key = (id(descriptors), evaluation_order)
    define_record = detector._catalog_define_properties_cache[define_key]
    assert isinstance(define_record, route_module._RouteDefinePropertiesExecution)

    assert cold_result is define_record.result
    assert cold_result[0] == "normal"
    assert [member for member, _descriptor in cold_result[1]] == ["Admin"]
    assert _member_literal_value(state, "Panel") == "/inner"
    assert cold_work == 17
    assert len(outer_record.effects) == len(field_record.effects) == 1
    assert _projection_literal_value(outer_record.effects[0].before, "Panel") == "/old"
    assert _projection_literal_value(outer_record.effects[0].after, "Panel") == "/outer"
    assert _projection_literal_value(field_record.effects[0].before, "Panel") == "/outer"
    assert _projection_literal_value(field_record.effects[0].after, "Panel") == "/inner"
    assert _owned_accessor_effect_keys(outer_record) == ()
    assert _owned_accessor_effect_keys(field_record) == ()
    assert define_record.accessor_effect_keys == (outer_key, field_key)

    fresh_state = _catalog_state_with_member(binding, "Panel", "/old")
    fresh_states = {binding: fresh_state}
    replay_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states=fresh_states,
        aliases={},
    )
    replayed_outer = _accessor_record(detector, outer_key)
    replayed_field = _accessor_record(detector, field_key)

    assert replay_result is cold_result
    assert _member_literal_value(fresh_state, "Panel") == "/inner"
    assert replayed_outer is not outer_record
    assert replayed_field is not field_record
    assert sum(target is fresh_state for target in replayed_outer.effects[0].applied_targets) == 1
    assert sum(target is fresh_state for target in replayed_field.effects[0].applied_targets) == 1
    replayed_signature = _state_signature(fresh_state)

    repeated_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states=fresh_states,
        aliases={},
    )

    assert repeated_result is cold_result
    assert detector._static_work == cold_work
    assert _state_signature(fresh_state) == replayed_signature
    assert detector._catalog_accessor_execution_cache[outer_key] is replayed_outer
    assert detector._catalog_accessor_execution_cache[field_key] is replayed_field
    assert detector._catalog_define_properties_cache[define_key] is define_record
    assert _analysis_events(context) == ()


def test_receiver_bound_nested_effect_is_not_exported_as_key_only_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detector, context, ast = _prepare_private(_RECEIVER_CONTEXT_SOURCE)
    target = _initializer(ast, "T")
    descriptors = _initializer(ast, "Desc")
    receiver_accessor = _object_property(target, "value").get("value")
    outer_accessor = _object_property(descriptors, "First").get("value")
    assert isinstance(receiver_accessor, dict)
    assert isinstance(outer_accessor, dict)
    calls = [node for node in _walk_ast(outer_accessor) if node.get("type") == "CallExpression"]
    assert len(calls) == 1
    assign_call = calls[0]
    evaluation_order = detector._read_order(descriptors, None)
    preflight_key = (
        id(receiver_accessor),
        False,
        "member_projection",
        id(target),
        "value",
    )
    receiver_key = (
        id(receiver_accessor),
        False,
        "object_assign_final_get",
        id(assign_call),
        "value",
    )
    outer_key = (
        id(outer_accessor),
        True,
        "define_properties_get",
        id(descriptors),
        "First",
    )
    raw_key_trace: list[tuple[object, ...]] = []
    original_record = detector._record_catalog_accessor_effect_keys

    def trace_record(keys: tuple[tuple[object, ...], ...]) -> None:
        raw_key_trace.extend(keys)
        original_record(keys)

    monkeypatch.setattr(detector, "_record_catalog_accessor_effect_keys", trace_record)
    cold_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states={},
        aliases={},
    )
    cold_work = detector._static_work
    preflight_record = _accessor_record(detector, preflight_key)
    receiver_record = _accessor_record(detector, receiver_key)
    outer_record = _accessor_record(detector, outer_key)
    define_key = (id(descriptors), evaluation_order)
    define_record = detector._catalog_define_properties_cache[define_key]
    assert isinstance(define_record, route_module._RouteDefinePropertiesExecution)

    assert cold_result is define_record.result
    assert cold_result[0] == "normal"
    assert [member for member, _descriptor in cold_result[1]] == ["First"]
    assert cold_work == 16
    assert raw_key_trace == [preflight_key, receiver_key, outer_key]
    assert preflight_record.effects == outer_record.effects == ()
    assert len(receiver_record.effects) == 1
    assert receiver_record.effects[0].target_kind == "receiver"
    assert _owned_accessor_effect_keys(preflight_record) == ()
    assert _owned_accessor_effect_keys(receiver_record) == ()
    assert _owned_accessor_effect_keys(outer_record) == ()
    assert receiver_key not in (_owned_accessor_effect_keys(outer_record) or ())
    assert define_record.accessor_effect_keys == (outer_key,)

    repeated_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states={},
        aliases={},
    )

    assert repeated_result is cold_result
    assert detector._static_work == cold_work
    assert raw_key_trace == [preflight_key, receiver_key, outer_key, outer_key]
    assert detector._catalog_accessor_execution_cache[preflight_key] is preflight_record
    assert detector._catalog_accessor_execution_cache[receiver_key] is receiver_record
    assert detector._catalog_accessor_execution_cache[outer_key] is outer_record
    assert detector._catalog_define_properties_cache[define_key] is define_record
    assert _analysis_events(context) == ()


def test_recursive_effect_ownership_cycles_and_missing_children_fail_closed() -> None:
    detector = RouteDetector()
    result = ("normal", _literal("/cached"))
    base = route_module._RouteAccessorExecution(result, ())
    assert _owned_accessor_effect_keys(base) == ()
    key_a = ("recursive_effect", "a")
    key_b = ("recursive_effect", "b")
    missing_key = ("recursive_effect", "missing")
    cycle_a = cast(
        route_module._RouteAccessorExecution,
        cast(Any, base)._replace(accessor_effect_keys=(key_b,)),
    )
    cycle_b = cast(
        route_module._RouteAccessorExecution,
        cast(Any, base)._replace(accessor_effect_keys=(key_a,)),
    )
    detector._catalog_accessor_execution_cache[key_a] = cycle_a
    detector._catalog_accessor_execution_cache[key_b] = cycle_b
    binding = (0, "R")
    state = _catalog_state_with_member(binding, "value", "/old")
    states = {binding: state}
    state_signature = _state_signature(state)
    work = detector._static_work

    cycle_result = detector._catalog_replay_accessor_effects(
        (key_a,),
        receiver_state=None,
        states=states,
        aliases={},
    )

    assert cycle_result is False
    assert _state_signature(state) == state_signature
    assert detector._catalog_accessor_execution_cache[key_a] is cycle_a
    assert detector._catalog_accessor_execution_cache[key_b] is cycle_b
    assert detector._static_work == work

    missing_root = cast(
        route_module._RouteAccessorExecution,
        cast(Any, base)._replace(accessor_effect_keys=(missing_key,)),
    )
    detector._catalog_accessor_execution_cache.clear()
    detector._catalog_accessor_execution_cache[key_a] = missing_root
    missing_result = detector._catalog_replay_accessor_effects(
        (key_a,),
        receiver_state=None,
        states=states,
        aliases={},
    )

    assert missing_result is False
    assert _state_signature(state) == state_signature
    assert detector._catalog_accessor_execution_cache == {key_a: missing_root}
    assert detector._catalog_accessor_execution_cache[key_a] is missing_root
    assert detector._static_work == work


@pytest.mark.parametrize(
    ("effect_order", "expected_success"),
    (
        pytest.param(("a", "b"), True, id="ordered-A-B"),
        pytest.param(("a", "a", "b"), True, id="duplicate-propagation-A-A-B"),
        pytest.param(("b", "a"), False, id="reversed-B-A-fail-closed"),
    ),
)
def test_outer_cache_replays_real_effect_occurrences_in_chronological_order(
    monkeypatch: pytest.MonkeyPatch,
    effect_order: tuple[str, ...],
    expected_success: bool,
) -> None:
    detector, context, ast = _prepare_private(_DUPLICATE_OCCURRENCE_SOURCE)
    target = _initializer(ast, "T")
    descriptors = _initializer(ast, "D")
    setter_a = _object_property(target, "one").get("value")
    setter_b = _object_property(target, "two").get("value")
    assert isinstance(setter_a, dict)
    assert isinstance(setter_b, dict)
    owners = _assignment_owners(detector, setter_a)
    assert len(owners) == 1
    binding = detector._route_binding("R", owners[0])
    cold_state = _catalog_state_with_member(binding, "value", "/old")
    cold_states = {binding: cold_state}
    execution_a = ("effect_order", "one")
    execution_b = ("effect_order", "two")

    result_a = detector._catalog_accessor_result_once(
        execution_a,
        setter_a,
        receiver_state=None,
        states=cold_states,
        aliases={},
        incoming_value=_literal("/one"),
        allow_cross_owner_writes=True,
    )
    result_b = detector._catalog_accessor_result_once(
        execution_b,
        setter_b,
        receiver_state=None,
        states=cold_states,
        aliases={},
        incoming_value=_literal("/two"),
        allow_cross_owner_writes=True,
    )
    key_a = (id(setter_a), True, *execution_a)
    key_b = (id(setter_b), True, *execution_b)
    record_a = _accessor_record(detector, key_a)
    record_b = _accessor_record(detector, key_b)
    cold_work = detector._static_work

    assert result_a[0] == result_b[0] == "normal"
    assert _member_literal_value(cold_state, "value") == "/two"
    assert len(record_a.effects) == len(record_b.effects) == 1
    assert _projection_literal_value(record_a.effects[0].before, "value") == "/old"
    assert _projection_literal_value(record_a.effects[0].after, "value") == "/one"
    assert _projection_literal_value(record_b.effects[0].before, "value") == "/one"
    assert _projection_literal_value(record_b.effects[0].after, "value") == "/two"

    keys = tuple({"a": key_a, "b": key_b}[name] for name in effect_order)
    evaluation_order = detector._read_order(descriptors, None)
    outer_key = (id(descriptors), evaluation_order)
    bundle_result: tuple[str, list[tuple[str, route_module._RoutePropertyDescriptor]]] = (
        "normal",
        [],
    )
    outer_record = route_module._RouteDefinePropertiesExecution(bundle_result, keys)
    detector._catalog_define_properties_cache[outer_key] = outer_record
    fresh_state = _catalog_state_with_member(binding, "value", "/old")
    fresh_states = {binding: fresh_state}
    initial_signature = _state_signature(fresh_state)
    monkeypatch.setattr(detector, "_catalog_plain_object_properties", _forbid_re_evaluation)

    replay_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states=fresh_states,
        aliases={},
    )

    assert detector._static_work == cold_work
    assert detector._catalog_define_properties_cache[outer_key] is outer_record
    if not expected_success:
        assert replay_result == ("dynamic", [])
        assert replay_result is not bundle_result
        assert _state_signature(fresh_state) == initial_signature
        assert detector._catalog_accessor_execution_cache[key_a] is record_a
        assert detector._catalog_accessor_execution_cache[key_b] is record_b
        assert _analysis_events(context) == ()
        return

    assert replay_result is bundle_result
    assert _member_literal_value(fresh_state, "value") == "/two"
    replayed_a = _accessor_record(detector, key_a)
    replayed_b = _accessor_record(detector, key_b)
    assert replayed_a is not record_a
    assert replayed_b is not record_b
    assert sum(target is fresh_state for target in replayed_a.effects[0].applied_targets) == 1
    assert sum(target is fresh_state for target in replayed_b.effects[0].applied_targets) == 1
    successful_signature = _state_signature(fresh_state)

    repeated_result = detector._catalog_define_properties_descriptors(
        descriptors,
        evaluation_order,
        execution_id=id(descriptors),
        states=fresh_states,
        aliases={},
    )

    assert repeated_result is bundle_result
    assert detector._static_work == cold_work
    assert _state_signature(fresh_state) == successful_signature
    assert detector._catalog_accessor_execution_cache[key_a] is replayed_a
    assert detector._catalog_accessor_execution_cache[key_b] is replayed_b
    assert detector._catalog_define_properties_cache[outer_key] is outer_record
    assert _analysis_events(context) == ()


def test_accessor_effect_replay_validates_all_fresh_targets_before_mutation() -> None:
    (
        detector,
        context,
        setter,
        binding_a,
        binding_b,
        cache_key,
        cold_result,
        cold_record,
    ) = _two_target_fixture()
    cold_work = detector._static_work
    fresh_a = _catalog_state_with_member(binding_a, "X", "/old-a")
    mismatched_b = _catalog_state_with_member(binding_b, "Y", "/mismatch")
    fresh_states = {binding_a: fresh_a, binding_b: mismatched_b}
    mismatch_signatures = tuple(_state_signature(state) for state in fresh_states.values())

    mismatch_result = detector._catalog_accessor_result_once(
        ("atomic_effect_replay", "two-target"),
        setter,
        receiver_state=None,
        states=fresh_states,
        aliases={},
        incoming_value=_literal("/new"),
        allow_cross_owner_writes=True,
    )

    assert mismatch_result == ("dynamic", None)
    assert mismatch_result is not cold_result
    assert tuple(_state_signature(state) for state in fresh_states.values()) == (
        mismatch_signatures
    )
    assert detector._catalog_accessor_execution_cache[cache_key] is cold_record
    assert detector._static_work == cold_work

    corrected_b = _catalog_state_with_member(binding_b, "Y", "/old-b")
    fresh_states[binding_b] = corrected_b
    corrected_result = detector._catalog_accessor_result_once(
        ("atomic_effect_replay", "two-target"),
        setter,
        receiver_state=None,
        states=fresh_states,
        aliases={},
        incoming_value=_literal("/new"),
        allow_cross_owner_writes=True,
    )

    assert corrected_result is cold_result
    assert _member_literal_value(fresh_a, "X") == "/new"
    assert _member_literal_value(corrected_b, "Y") == "/new"
    replayed_record = _accessor_record(detector, cache_key)
    assert replayed_record is not cold_record
    assert all(
        sum(target is fresh for target in effect.applied_targets) == 1
        for effect, fresh in zip(
            replayed_record.effects,
            (fresh_a, corrected_b),
            strict=True,
        )
    )
    successful_signatures = tuple(_state_signature(state) for state in fresh_states.values())

    repeated_result = detector._catalog_accessor_result_once(
        ("atomic_effect_replay", "two-target"),
        setter,
        receiver_state=None,
        states=fresh_states,
        aliases={},
        incoming_value=_literal("/new"),
        allow_cross_owner_writes=True,
    )

    assert repeated_result is cold_result
    assert tuple(_state_signature(state) for state in fresh_states.values()) == (
        successful_signatures
    )
    assert detector._catalog_accessor_execution_cache[cache_key] is replayed_record
    assert detector._static_work == cold_work
    assert _analysis_events(context) == ()


def test_budget_transaction_restores_replayed_effect_graph_cache_and_work() -> None:
    (
        detector,
        context,
        setter,
        binding_a,
        binding_b,
        cache_key,
        cold_result,
        cold_record,
    ) = _two_target_fixture()
    fresh_a = _catalog_state_with_member(binding_a, "X", "/old-a")
    fresh_b = _catalog_state_with_member(binding_b, "Y", "/old-b")
    states = {binding_a: fresh_a, binding_b: fresh_b}
    aliases = {(9001, "AliasA"): binding_a, (9002, "AliasB"): binding_b}
    state_order = [fresh_a, fresh_b]
    states_identity = id(states)
    aliases_identity = id(aliases)
    order_identity = id(state_order)
    baseline_state_items = tuple(states.items())
    baseline_signatures = tuple(_state_signature(state) for state in state_order)
    baseline_map_identities = tuple(_state_map_identities(state) for state in state_order)
    baseline_aliases = dict(aliases)
    baseline_order = tuple(state_order)
    baseline_work = detector._static_work
    transaction = route_module._RouteCatalogBudgetTransaction(detector, binding_a)
    transaction.capture_call_graph(states, aliases, state_order)

    replay_result = detector._catalog_accessor_result_once(
        ("atomic_effect_replay", "two-target"),
        setter,
        receiver_state=None,
        states=states,
        aliases=aliases,
        incoming_value=_literal("/new"),
        allow_cross_owner_writes=True,
    )
    replayed_record = _accessor_record(detector, cache_key)
    aliases[(9003, "Transient")] = binding_a
    state_order.reverse()
    detector._static_work += 17

    assert replay_result is cold_result
    assert replayed_record is not cold_record
    assert (_member_literal_value(fresh_a, "X"), _member_literal_value(fresh_b, "Y")) == (
        "/new",
        "/new",
    )

    transaction.restore(detector)

    assert id(states) == states_identity
    assert id(aliases) == aliases_identity
    assert id(state_order) == order_identity
    assert tuple(states.items()) == baseline_state_items
    assert dict(aliases) == baseline_aliases
    assert tuple(state_order) == baseline_order
    assert tuple(_state_signature(state) for state in state_order) == baseline_signatures
    assert tuple(_state_map_identities(state) for state in state_order) == baseline_map_identities
    assert detector._catalog_accessor_execution_cache[cache_key] is cold_record
    assert detector._static_work == baseline_work
    assert _analysis_events(context) == ()
