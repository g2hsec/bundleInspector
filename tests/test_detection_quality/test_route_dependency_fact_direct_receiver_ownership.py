"""Direct Route accessor-effect ownership at non-owning evidence parents."""

from __future__ import annotations

import json
from hashlib import sha256
from typing import Any, NamedTuple, cast

import pytest

import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.engine import RuleEngine

_FILE_URL = "route-dependency-fact-direct-receiver-ownership.js"
_DIRECT_RECEIVER_SOURCE = (
    "const Source={get Admin(){return this.flag}};const ROUTE_DESCRIPTORS={};"
    "Object.assign(ROUTE_DESCRIPTORS,Source);const Pages={};"
    "Object.defineProperties(Pages,ROUTE_DESCRIPTORS);"
)
_DIRECT_RECEIVER_SHA256 = "03feaecb7ca791277592ae132c5226f34d8ef4e8a694c2534c793f79673da1e2"
_CONTEXT_FREE_CONTROL_SOURCE = (
    "const R={value:'/old'};const T={get one(){R.value='/one';return '/a'},get two(){return '/b'}};"
)
_CONTEXT_FREE_CONTROL_SHA256 = "42dbe34bc6714ae11c86033b283d324c9676469ce2009e774de620c20f750264"
_EXPECTED_EVENT = (
    '{"component":"route_detector","declaration_name":"ROUTE_DESCRIPTORS",'
    '"line":1,"mutation_kind":"object_assign","partial_results":true,'
    '"reason":"route_catalog_dynamic_mutation"}'
)


class _DefineCapture(NamedTuple):
    evaluation_order: int
    execution_id: int
    states: dict[tuple[int, str], route_module._RouteCatalogState]
    aliases: dict[tuple[int, str], tuple[int, str]]


class _DirectReceiverObservation(NamedTuple):
    cold_result: tuple[
        str,
        list[tuple[str, route_module._RoutePropertyDescriptor]],
    ]
    repeated_result: tuple[
        str,
        list[tuple[str, route_module._RoutePropertyDescriptor]],
    ]
    receiver_key: tuple[object, ...]
    receiver_effect_kinds: tuple[str, ...]
    receiver_effect_bindings: tuple[tuple[int, str] | None, ...]
    receiver_effect_applied_target_counts: tuple[int, ...]
    parent_stacks: tuple[tuple[tuple[bool, bool], ...], ...]
    define_effect_keys: tuple[tuple[object, ...], ...]
    accessor_cache_keys: tuple[tuple[object, ...], ...]
    define_cache_keys: tuple[tuple[int, int], ...]
    collected_work: int
    cold_work: int
    repeated_work: int
    cold_is_define_result: bool
    repeated_is_cold_result: bool
    define_record_preserved: bool
    accessor_record_preserved: bool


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


def _index_named_nodes(
    detector: RouteDetector,
    nodes: list[dict[str, Any]],
) -> None:
    named_nodes: dict[str, dict[str, Any]] = {}
    ambiguous_names: set[str] = set()
    for node in nodes:
        if node.get("type") != "VariableDeclarator":
            continue
        identifier = node.get("id")
        initializer = node.get("init")
        name = identifier.get("name") if isinstance(identifier, dict) else None
        if not isinstance(name, str) or not isinstance(initializer, dict):
            continue
        if name in named_nodes:
            ambiguous_names.add(name)
        else:
            named_nodes[name] = initializer
    detector._named_nodes = {
        name: node for name, node in named_nodes.items() if name not in ambiguous_names
    }


def _prepare_private(
    source: str,
) -> tuple[RouteDetector, AnalysisContext, dict[str, Any], list[dict[str, Any]]]:
    ast = _parse_complete(source)
    detector = RouteDetector()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=sha256(source.encode("utf-8")).hexdigest(),
        source_content=source,
    )
    detector._context = context
    nodes = detector._build_route_scopes(ast)
    _index_named_nodes(detector, nodes)
    return detector, context, ast, nodes


def _native_calls(
    detector: RouteDetector,
    nodes: list[dict[str, Any]],
    operation: str,
) -> tuple[dict[str, Any], ...]:
    return tuple(
        node
        for node in nodes
        if node.get("type") == "CallExpression"
        and detector._catalog_native_call(
            node,
            root="Object",
            operations={operation},
        )
        == operation
    )


def _analysis_events(context: AnalysisContext) -> tuple[str, ...]:
    raw_events = context.metadata.get("analysis_incomplete", [])
    assert isinstance(raw_events, list)
    return tuple(
        json.dumps(event, allow_nan=False, separators=(",", ":"), sort_keys=True)
        for event in raw_events
    )


def _observe_direct_receiver(
    monkeypatch: pytest.MonkeyPatch,
) -> _DirectReceiverObservation:
    detector, _context, ast, nodes = _prepare_private(_DIRECT_RECEIVER_SOURCE)
    source = _initializer(ast, "Source")
    accessor = _object_property(source, "Admin").get("value")
    assert isinstance(accessor, dict)
    assign_calls = _native_calls(detector, nodes, "assign")
    define_calls = _native_calls(detector, nodes, "defineProperties")
    assert len(assign_calls) == len(define_calls) == 1
    assign_call = assign_calls[0]
    define_call = define_calls[0]
    arguments = define_call.get("arguments") or []
    assert len(arguments) == 2
    descriptors_identifier = arguments[1]
    assert isinstance(descriptors_identifier, dict)
    assert descriptors_identifier.get("type") == "Identifier"
    assert descriptors_identifier.get("name") == "ROUTE_DESCRIPTORS"
    call_order = detector._read_order(define_call, None)
    receiver_key = (
        id(accessor),
        False,
        "plain_object_assign_get",
        id(assign_call),
        0,
        "Admin",
    )

    define_captures: list[_DefineCapture] = []
    original_define = detector._catalog_define_properties_descriptors

    def capture_define(
        descriptors_node: Any,
        evaluation_order: int,
        *,
        execution_id: int,
        states: dict[tuple[int, str], route_module._RouteCatalogState],
        aliases: dict[tuple[int, str], tuple[int, str]],
        report_dynamic_dependency: bool = False,
    ) -> tuple[str, list[tuple[str, route_module._RoutePropertyDescriptor]]]:
        if descriptors_node is descriptors_identifier:
            define_captures.append(_DefineCapture(evaluation_order, execution_id, states, aliases))
        return original_define(
            descriptors_node,
            evaluation_order,
            execution_id=execution_id,
            states=states,
            aliases=aliases,
            report_dynamic_dependency=report_dynamic_dependency,
        )

    monkeypatch.setattr(detector, "_catalog_define_properties_descriptors", capture_define)
    catalog_states, handled_calls, class_states = detector._collect_catalog_states(nodes)
    collected_work = detector._static_work

    assert len(catalog_states) == 2
    assert handled_calls == set()
    assert class_states == []
    assert len(define_captures) == 1
    capture = define_captures[0]
    assert capture.evaluation_order == call_order
    assert capture.execution_id == id(define_call)
    collected_accessor = detector._catalog_accessor_execution_cache[receiver_key]
    assert isinstance(collected_accessor, route_module._RouteAccessorExecution)

    accessor_facts = detector._catalog_accessor_dependency_facts_cache.get(receiver_key, ())
    detector._catalog_accessor_execution_cache.clear()
    detector._catalog_accessor_execution_cache[receiver_key] = collected_accessor
    detector._catalog_accessor_dependency_facts_cache.clear()
    detector._catalog_accessor_dependency_facts_cache[receiver_key] = accessor_facts
    detector._catalog_define_properties_cache.clear()
    detector._catalog_define_properties_dependency_facts_cache.clear()
    assert tuple(detector._catalog_accessor_execution_cache) == (receiver_key,)
    assert detector._catalog_define_properties_cache == {}
    assert detector._catalog_local_evidence_stack == []

    parent_stacks: list[tuple[tuple[bool, bool], ...]] = []
    original_record = detector._record_catalog_accessor_effect_keys

    def trace_record(keys: tuple[tuple[object, ...], ...]) -> None:
        if receiver_key in keys:
            parent_stacks.append(
                tuple(
                    (evidence.owns_accessor_effects, evidence.suppresses_accessor_effects)
                    for evidence in detector._catalog_local_evidence_stack
                )
            )
        original_record(keys)

    monkeypatch.setattr(detector, "_record_catalog_accessor_effect_keys", trace_record)
    direct_execution_id = capture.execution_id
    define_key = (direct_execution_id, call_order)
    cold_result = original_define(
        descriptors_identifier,
        call_order,
        execution_id=direct_execution_id,
        states=capture.states,
        aliases=capture.aliases,
    )
    cold_work = detector._static_work
    define_record = detector._catalog_define_properties_cache[define_key]
    receiver_record = detector._catalog_accessor_execution_cache[receiver_key]
    assert isinstance(define_record, route_module._RouteDefinePropertiesExecution)
    assert isinstance(receiver_record, route_module._RouteAccessorExecution)

    repeated_result = original_define(
        descriptors_identifier,
        call_order,
        execution_id=direct_execution_id,
        states=capture.states,
        aliases=capture.aliases,
    )
    repeated_work = detector._static_work

    return _DirectReceiverObservation(
        cold_result=cold_result,
        repeated_result=repeated_result,
        receiver_key=receiver_key,
        receiver_effect_kinds=tuple(effect.target_kind for effect in receiver_record.effects),
        receiver_effect_bindings=tuple(effect.binding for effect in receiver_record.effects),
        receiver_effect_applied_target_counts=tuple(
            len(effect.applied_targets) for effect in receiver_record.effects
        ),
        parent_stacks=tuple(parent_stacks),
        define_effect_keys=define_record.accessor_effect_keys,
        accessor_cache_keys=tuple(detector._catalog_accessor_execution_cache),
        define_cache_keys=tuple(detector._catalog_define_properties_cache),
        collected_work=collected_work,
        cold_work=cold_work,
        repeated_work=repeated_work,
        cold_is_define_result=cold_result is define_record.result,
        repeated_is_cold_result=repeated_result is cold_result,
        define_record_preserved=(
            detector._catalog_define_properties_cache[define_key] is define_record
        ),
        accessor_record_preserved=(
            detector._catalog_accessor_execution_cache[receiver_key] is receiver_record
        ),
    )


def _literal(value: str) -> dict[str, Any]:
    return {"type": "Literal", "value": value}


def _catalog_state_with_member(
    binding: tuple[int, str],
    value: str,
) -> route_module._RouteCatalogState:
    state = route_module._RouteCatalogState(binding, binding[1], 0)
    state.whole_state = "container"
    state.members["value"] = _literal(value)
    state.member_kinds["value"] = "data"
    state.member_writable["value"] = True
    state.member_enumerable["value"] = True
    state.member_configurable["value"] = True
    state.member_getters["value"] = None
    state.member_setters["value"] = None
    return state


def _member_value(state: route_module._RouteCatalogState) -> object:
    value = state.members.get("value")
    assert isinstance(value, dict)
    assert value.get("type") == "Literal"
    return value.get("value")


def _public_projection(
    detector: RouteDetector,
) -> tuple[int, tuple[str, ...], tuple[tuple[str, str, int], ...], int]:
    ast = _parse_complete(_DIRECT_RECEIVER_SOURCE)
    file_hash = sha256(_DIRECT_RECEIVER_SOURCE.encode("utf-8")).hexdigest()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=_DIRECT_RECEIVER_SOURCE,
    )
    results = tuple(detector.match(build_ir(ast, _FILE_URL, file_hash), context))
    return (
        len(results),
        _analysis_events(context),
        tuple(detector._catalog_dependency_facts),
        detector._static_work,
    )


def _engine_projection(*, reverse_rule_order: bool) -> tuple[int, tuple[str, ...]]:
    ast = _parse_complete(_DIRECT_RECEIVER_SOURCE)
    file_hash = sha256(_DIRECT_RECEIVER_SOURCE.encode("utf-8")).hexdigest()
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=file_hash,
        source_content=_DIRECT_RECEIVER_SOURCE,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = tuple(
        finding
        for finding in engine.analyze(build_ir(ast, _FILE_URL, file_hash), context)
        if finding.rule_id == "route-detector"
    )
    return len(findings), _analysis_events(context)


def test_direct_receiver_sources_are_frozen_and_parse_completely() -> None:
    assert len(_DIRECT_RECEIVER_SOURCE.encode("utf-8")) == 176
    assert sha256(_DIRECT_RECEIVER_SOURCE.encode("utf-8")).hexdigest() == (_DIRECT_RECEIVER_SHA256)
    assert sha256(_CONTEXT_FREE_CONTROL_SOURCE.encode("utf-8")).hexdigest() == (
        _CONTEXT_FREE_CONTROL_SHA256
    )
    assert _walk_ast(_parse_complete(_DIRECT_RECEIVER_SOURCE))
    assert _walk_ast(_parse_complete(_CONTEXT_FREE_CONTROL_SOURCE))


def test_direct_receiver_key_is_excluded_from_non_owning_define_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed = _observe_direct_receiver(monkeypatch)

    assert observed.cold_result == ("abrupt", [])
    assert observed.receiver_effect_kinds == ("receiver",)
    assert observed.receiver_effect_bindings == (None,)
    assert observed.receiver_effect_applied_target_counts == (1,)
    assert observed.parent_stacks == (((False, False),),)
    assert observed.collected_work == 10
    assert observed.cold_work == 11
    assert observed.cold_is_define_result
    assert observed.accessor_cache_keys == (observed.receiver_key,)
    assert len(observed.define_cache_keys) == 1
    assert observed.define_effect_keys == ()


def test_direct_receiver_define_cache_hit_preserves_result_identity_without_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed = _observe_direct_receiver(monkeypatch)

    assert observed.cold_result == ("abrupt", [])
    assert observed.repeated_work == observed.cold_work == 11
    assert observed.parent_stacks == (((False, False),),)
    assert observed.define_record_preserved
    assert observed.accessor_record_preserved
    assert observed.repeated_result == observed.cold_result
    assert observed.repeated_is_cold_result


def test_direct_context_free_effects_replay_with_order_multiplicity_and_identity() -> None:
    detector, context, ast, _nodes = _prepare_private(_CONTEXT_FREE_CONTROL_SOURCE)
    target = _initializer(ast, "T")
    state_accessor = _object_property(target, "one").get("value")
    empty_accessor = _object_property(target, "two").get("value")
    assert isinstance(state_accessor, dict)
    assert isinstance(empty_accessor, dict)
    assignment = next(
        node for node in _walk_ast(state_accessor) if node.get("type") == "AssignmentExpression"
    )
    left = assignment.get("left")
    assert isinstance(left, dict)
    owner = left.get("object")
    assert isinstance(owner, dict)
    binding = detector._route_binding("R", owner)
    state_key = (id(state_accessor), True, "direct_context_free", "state")
    empty_key = (id(empty_accessor), True, "direct_context_free", "empty")
    cold_state = _catalog_state_with_member(binding, "/old")
    states = {binding: cold_state}

    cold_evidence = detector._begin_catalog_local_evidence()
    state_result = detector._catalog_accessor_result_once(
        ("direct_context_free", "state"),
        state_accessor,
        receiver_state=None,
        states=states,
        aliases={},
        allow_cross_owner_writes=True,
    )
    cached_state_result = detector._catalog_accessor_result_once(
        ("direct_context_free", "state"),
        state_accessor,
        receiver_state=None,
        states=states,
        aliases={},
        allow_cross_owner_writes=True,
    )
    empty_result = detector._catalog_accessor_result_once(
        ("direct_context_free", "empty"),
        empty_accessor,
        receiver_state=None,
        states=states,
        aliases={},
        allow_cross_owner_writes=True,
    )
    cold_keys = tuple(cold_evidence.accessor_effect_keys)
    detector._finish_catalog_local_evidence(cold_evidence, selected=False)
    cold_work = detector._static_work
    state_record = detector._catalog_accessor_execution_cache[state_key]
    empty_record = detector._catalog_accessor_execution_cache[empty_key]
    assert isinstance(state_record, route_module._RouteAccessorExecution)
    assert isinstance(empty_record, route_module._RouteAccessorExecution)

    assert state_result[0] == cached_state_result[0] == empty_result[0] == "normal"
    assert state_result is cached_state_result
    assert _member_value(cold_state) == "/one"
    assert cold_keys == (state_key, state_key, empty_key)
    assert tuple(effect.target_kind for effect in state_record.effects) == ("state",)
    assert tuple(effect.binding for effect in state_record.effects) == (binding,)
    assert empty_record.effects == ()
    assert cold_work == 4

    fresh_state = _catalog_state_with_member(binding, "/old")
    fresh_states = {binding: fresh_state}
    replay_evidence = detector._begin_catalog_local_evidence()
    replayed_state_result = detector._catalog_accessor_result_once(
        ("direct_context_free", "state"),
        state_accessor,
        receiver_state=None,
        states=fresh_states,
        aliases={},
        allow_cross_owner_writes=True,
    )
    replayed_state_record = detector._catalog_accessor_execution_cache[state_key]
    assert isinstance(replayed_state_record, route_module._RouteAccessorExecution)
    repeated_state_result = detector._catalog_accessor_result_once(
        ("direct_context_free", "state"),
        state_accessor,
        receiver_state=None,
        states=fresh_states,
        aliases={},
        allow_cross_owner_writes=True,
    )
    replayed_empty_result = detector._catalog_accessor_result_once(
        ("direct_context_free", "empty"),
        empty_accessor,
        receiver_state=None,
        states=fresh_states,
        aliases={},
        allow_cross_owner_writes=True,
    )
    replay_keys = tuple(replay_evidence.accessor_effect_keys)
    detector._finish_catalog_local_evidence(replay_evidence, selected=False)

    assert replayed_state_result is repeated_state_result is state_result
    assert replayed_empty_result is empty_result
    assert _member_value(fresh_state) == "/one"
    assert replay_keys == (state_key, state_key, empty_key)
    assert detector._static_work == cold_work
    assert detector._catalog_accessor_execution_cache[state_key] is replayed_state_record
    assert detector._catalog_accessor_execution_cache[empty_key] is empty_record
    assert len(replayed_state_record.effects) == 1
    assert len(replayed_state_record.effects[0].applied_targets) == 1
    assert replayed_state_record.effects[0].applied_targets[0] is fresh_state
    assert tuple(detector._catalog_accessor_execution_cache) == (state_key, empty_key)
    assert _analysis_events(context) == ()


def test_public_detector_repeat_and_rule_order_remain_invariant() -> None:
    detector = RouteDetector()
    expected_direct = (0, (_EXPECTED_EVENT,), (), 13)

    first = _public_projection(detector)
    repeated = _public_projection(detector)
    forward = _engine_projection(reverse_rule_order=False)
    reverse = _engine_projection(reverse_rule_order=True)

    assert first == repeated == expected_direct
    assert forward == reverse == (0, (_EXPECTED_EVENT,))
