"""Authority for private authenticated Route recovery projections."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import get_context
from threading import Barrier, Event, Lock
from typing import Any, Literal

import pytest

import bundleInspector.rules.detectors.public_config as public_config_module
import bundleInspector.rules.detectors.routes as route_module
from bundleInspector.parser import ast_identity
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import AST_STRUCTURAL_SHA256_METADATA_KEY
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.storage.models import IntermediateRepresentation

_FILE_HASH = "route-projection-authority-hash"
_MISMATCHED_HASH = "route-projection-authority-mismatch"
_SOURCE = 'const ROUTES={One:"/one",Two:"/two"};'
_PRIVATE_RAW_ROUTE = "/raw-private-route"
_PRIVATE_CACHED_ROUTE = "/cached-private-route"
_PRIVATE_PARSER_PATH = "/parser-private-route"
_PRIVATE_PARSER_ERROR = f"private parser failure with {_PRIVATE_PARSER_PATH}"
_VERDICT_CACHE_ATTRIBUTE = "_authenticated_source_reparse_cache"
_PROJECTION_CACHE_FALLBACK = "_authenticated_source_reparse_projection_cache"
# The worker process imports the whole scanner before it can begin; only its work has the hard deadline.
_WORKER_START_SECONDS = 60
_WORK_DEADLINE_SECONDS = 5

_ProjectionMode = Literal[
    "mutated-value",
    "coordinate",
    "reentrant",
    "input-mutation",
    "projection-tamper",
    "terminal",
    "mixed-program",
]
_InputMutation = Literal[
    "ast-graph",
    "source-content",
    "context-hash",
    "ir-hash",
    "effective-hint",
    "ir-partial",
]
_ProjectionTamper = Literal[
    "literal-value",
    "nested-loc-start",
    "root-partial",
    "root-regex-fallback",
    "root-structural-sha",
]
_TerminalCase = Literal[
    "source-cap-plus-one",
    "graph-cap",
    "parser-failure",
]
_TERMINAL_REASONS: dict[_TerminalCase, str] = {
    "source-cap-plus-one": "authenticated_reparse_source_cap",
    "graph-cap": "authenticated_reparse_graph_work_cap",
    "parser-failure": "authenticated_reparse_failed",
}
_MixedCase = Literal[
    "top-level-call",
    "member-write",
    "function-declaration",
    "block",
]
_MIXED_PRIVATE_ROUTES: dict[_MixedCase, str] = {
    "top-level-call": "/call-private",
    "member-write": "/member-private",
    "function-declaration": "/function-private",
    "block": "/block-private",
}
_MIXED_SOURCES: dict[_MixedCase, str] = {
    "top-level-call": f'{_SOURCE}sideEffect("/call-private");',
    "member-write": f'{_SOURCE}ROUTES.Three="/member-private";',
    "function-declaration": f'function helper(){{return "/function-private";}}{_SOURCE}',
    "block": f'{_SOURCE}{{const hidden="/block-private";}}',
}
_PRIVATE_ROUTE_VALUES = (
    _PRIVATE_RAW_ROUTE,
    _PRIVATE_CACHED_ROUTE,
    *_MIXED_PRIVATE_ROUTES.values(),
)


def _walk_nodes(root: Any) -> list[dict[str, Any]]:
    pending: list[Any] = [root]
    nodes: list[dict[str, Any]] = []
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
                pending.extend(item for item in value if isinstance(item, dict))
    return nodes


def _literal(root: dict[str, Any], value: str) -> dict[str, Any]:
    for node in _walk_nodes(root):
        if node.get("type") in {"Literal", "StringLiteral"} and node.get("value") == value:
            return node
    raise AssertionError("expected fixture literal was not parsed")


def _build(
    source: str = _SOURCE,
) -> tuple[IntermediateRepresentation, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert isinstance(parsed.ast, dict)
    ir = build_ir(parsed.ast, "route-projection-authority.js", _FILE_HASH)
    context = AnalysisContext(
        file_url="route-projection-authority.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    return ir, context


def _mutate_raw_value(ir: IntermediateRepresentation) -> None:
    assert isinstance(ir.raw_ast, dict)
    _literal(ir.raw_ast, "/one")["value"] = _PRIVATE_RAW_ROUTE


def _route_values(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> tuple[str, ...]:
    return tuple(
        result.extracted_value
        for result in RouteDetector().match(ir, context)
        if result.value_type == "client_route"
    )


def _event_payload(context: AnalysisContext) -> str:
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return json.dumps(
        events,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def _projection_cache_attribute() -> str:
    attribute = getattr(
        public_config_module,
        "_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE",
        _PROJECTION_CACHE_FALLBACK,
    )
    assert isinstance(attribute, str)
    assert attribute.startswith("_authenticated_")
    return attribute


def _declared_projection_cache_attribute() -> str | None:
    attribute = getattr(
        public_config_module,
        "_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE",
        None,
    )
    if type(attribute) is str and attribute == _PROJECTION_CACHE_FALLBACK:
        return attribute
    return None


def _assert_old_verdict_tuple(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> tuple[object, object]:
    ir_entry = ir.__dict__.get(_VERDICT_CACHE_ATTRIBUTE)
    context_entry = context.__dict__.get(_VERDICT_CACHE_ATTRIBUTE)
    assert isinstance(ir_entry, tuple)
    assert len(ir_entry) == 2
    assert context_entry is ir_entry
    assert ir_entry[1] == "coordinate_ast_structure_invalid"
    return ir_entry


def _assert_payload_privacy(context: AnalysisContext, *protected: str) -> None:
    payload = _event_payload(context)
    assert '"raw"' not in payload
    assert "source_content" not in payload
    assert all(value not in payload for value in protected)


def _mutate_raw_coordinate(ir: IntermediateRepresentation) -> None:
    _mutate_raw_value(ir)
    assert isinstance(ir.raw_ast, dict)
    literal = _literal(ir.raw_ast, _PRIVATE_RAW_ROUTE)
    node_range = literal.get("range")
    assert (
        isinstance(node_range, list)
        and len(node_range) == 2
        and all(type(item) is int for item in node_range)
        and node_range[0] < node_range[1]
    )
    literal["range"] = [node_range[1], node_range[0]]


def _fresh_contexts(count: int) -> list[AnalysisContext]:
    return [
        AnalysisContext(
            file_url="route-projection-authority.js",
            file_hash=_FILE_HASH,
            source_content=_SOURCE,
        )
        for _ in range(count)
    ]


def _install_parse_probe(
    *,
    before_parse: Callable[[int], None] | None = None,
    expected_source: str = _SOURCE,
    failure_message: str | None = None,
) -> tuple[list[str | None], Callable[..., Any]]:
    original_parse = parse_js
    calls: list[str | None] = []
    lock = Lock()

    def counted_parse(source: str, *args: Any, **kwargs: Any) -> Any:
        hint = kwargs.get("language_hint")
        assert hint is None or isinstance(hint, str)
        assert source == expected_source
        with lock:
            calls.append(hint)
            call_number = len(calls)
        if before_parse is not None:
            before_parse(call_number)
        if failure_message is not None:
            raise RuntimeError(failure_message)
        return original_parse(source, *args, **kwargs)

    public_config_module.parse_js = counted_parse
    return calls, original_parse


def _parallel_route_values_in_worker(
    ir: IntermediateRepresentation,
    contexts: list[AnalysisContext],
) -> tuple[tuple[tuple[str, ...], ...], bool]:
    barrier = Barrier(len(contexts))
    executor = ThreadPoolExecutor(
        max_workers=len(contexts),
        thread_name_prefix="route-projection-authority",
    )

    def observe(context: AnalysisContext) -> tuple[str, ...]:
        barrier.wait(timeout=5)
        return _route_values(ir, context)

    futures = [executor.submit(observe, context) for context in contexts]
    try:
        observations = tuple(future.result(timeout=5) for future in futures)
    finally:
        workers = tuple(getattr(executor, "_threads", ()))
        executor.shutdown(wait=True, cancel_futures=True)
    workers_stopped = (
        bool(workers)
        and all(future.done() for future in futures)
        and all(not worker.is_alive() for worker in workers)
    )
    return observations, workers_stopped


def _assert_shared_projection_entry(
    ir: IntermediateRepresentation,
    contexts: list[AnalysisContext],
) -> tuple[object, object]:
    attribute = _projection_cache_attribute()
    entry = ir.__dict__.get(attribute)
    assert isinstance(entry, tuple)
    assert len(entry) == 2
    assert entry[1] is not None
    assert all(context.__dict__.get(attribute) is entry for context in contexts)
    return entry


def _projection_entry_is_shared(
    ir: IntermediateRepresentation,
    contexts: list[AnalysisContext],
) -> bool:
    attribute = _projection_cache_attribute()
    entry = ir.__dict__.get(attribute)
    return bool(
        isinstance(entry, tuple)
        and len(entry) == 2
        and entry[1] is not None
        and all(context.__dict__.get(attribute) is entry for context in contexts)
    )


def _worker_payload_is_private(contexts: list[AnalysisContext]) -> bool:
    return all(
        all(
            protected not in _event_payload(context)
            for protected in (
                _SOURCE,
                *_PRIVATE_ROUTE_VALUES,
                _PRIVATE_PARSER_ERROR,
                _PRIVATE_PARSER_PATH,
                '"raw"',
                "source_content",
            )
        )
        for context in contexts
    )


def _safe_route_payload(routes: tuple[str, ...]) -> tuple[tuple[str, ...], bool]:
    protected = _PRIVATE_ROUTE_VALUES
    private_free = all(all(private not in route for private in protected) for route in routes)
    sanitized = tuple(
        route if all(private not in route for private in protected) else "<redacted-route>"
        for route in routes
    )
    return sanitized, private_free


def _container_identities(root: Any) -> set[int]:
    identities: set[int] = set()
    pending: list[Any] = [root]
    while pending:
        current = pending.pop()
        if not isinstance(current, (dict, list)) or id(current) in identities:
            continue
        identities.add(id(current))
        pending.extend(current.values() if isinstance(current, dict) else current)
    return identities


def _projection_candidate_attribute() -> str:
    attribute = getattr(
        public_config_module,
        "_AUTHENTICATED_REPARSE_PROJECTION_AST_ATTRIBUTE",
        "_candidate_ast",
    )
    assert isinstance(attribute, str)
    assert attribute.startswith("_")
    return attribute


def _apply_during_parse_mutation(
    mutation: _InputMutation,
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> None:
    if mutation == "ast-graph":
        assert isinstance(ir.raw_ast, dict)
        ir.raw_ast["lateProjectionMutation"] = 1
    elif mutation == "source-content":
        context.source_content = f"{_SOURCE} "
    elif mutation == "context-hash":
        context.file_hash = "changed-context-hash"
    elif mutation == "ir-hash":
        ir.file_hash = "changed-ir-hash"
    elif mutation == "effective-hint":
        context.file_url = "route-projection-authority.tsx"
    else:
        ir.partial = True


def _authenticated_caches_are_cleared(
    ir: IntermediateRepresentation,
    contexts: list[AnalysisContext],
) -> bool:
    attributes = (_VERDICT_CACHE_ATTRIBUTE, _projection_cache_attribute())
    owners: list[Any] = [ir, *contexts]
    return all(attribute not in owner.__dict__ for owner in owners for attribute in attributes)


def _apply_cached_projection_tamper(
    tamper: _ProjectionTamper,
    candidate: dict[str, Any],
    target: dict[str, Any],
) -> None:
    if tamper == "literal-value":
        target["value"] = _PRIVATE_CACHED_ROUTE
    elif tamper == "nested-loc-start":
        location = target.get("loc")
        assert isinstance(location, dict)
        start = location.get("start")
        assert isinstance(start, dict)
        line = start.get("line")
        column = start.get("column")
        assert type(line) is int and line > 0
        assert type(column) is int and column >= 0
        start["line"] = line + 1
        start["column"] = column + 1
    elif tamper == "root-partial":
        assert candidate.get("partial") is not True
        candidate["partial"] = True
    elif tamper == "root-regex-fallback":
        assert candidate.get("regex_fallback") is not True
        candidate["regex_fallback"] = True
    else:
        marker = candidate.get(AST_STRUCTURAL_SHA256_METADATA_KEY)
        assert isinstance(marker, str) and len(marker) == 64
        replacement = "0" if marker[0] != "0" else "1"
        candidate[AST_STRUCTURAL_SHA256_METADATA_KEY] = replacement + marker[1:]


def _cached_projection_tamper_snapshot(
    tamper: _ProjectionTamper,
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> dict[str, Any]:
    first_routes_raw = _route_values(ir, context)
    first_routes, first_routes_private = _safe_route_payload(first_routes_raw)
    verdict = ir.__dict__.get(_VERDICT_CACHE_ATTRIBUTE)
    verdict_ready = bool(
        isinstance(verdict, tuple)
        and len(verdict) == 2
        and verdict[1] == "coordinate_ast_structure_invalid"
        and context.__dict__.get(_VERDICT_CACHE_ATTRIBUTE) is verdict
    )

    projection_attribute = _projection_cache_attribute()
    projection_entry = ir.__dict__.get(projection_attribute)
    sidecar_ready = bool(
        isinstance(projection_entry, tuple)
        and len(projection_entry) == 2
        and projection_entry[1] is not None
        and context.__dict__.get(projection_attribute) is projection_entry
    )
    sidecar_distinct = bool(sidecar_ready and projection_entry is not verdict)
    candidate_identity = False
    candidate_detached = False
    projection_repr_opaque = False
    tamper_count = 0
    candidate_changed = False
    raw_unchanged = False
    second_routes: tuple[str, ...] = ()
    second_routes_private = True
    caches_cleared = False

    if sidecar_ready and isinstance(projection_entry, tuple):
        projection = projection_entry[1]
        projection_repr = repr(projection)
        projection_repr_opaque = bool(
            len(projection_repr.encode("utf-8")) <= 160
            and all(
                protected not in projection_repr
                for protected in (
                    _SOURCE,
                    _PRIVATE_RAW_ROUTE,
                    _PRIVATE_CACHED_ROUTE,
                    "Program",
                    "Literal",
                    "body",
                )
            )
        )
        candidate_attribute = _projection_candidate_attribute()
        candidate = getattr(projection, candidate_attribute, None)
        repeated_candidate = getattr(projection, candidate_attribute, None)
        candidate_identity = bool(isinstance(candidate, dict) and repeated_candidate is candidate)
        if candidate_identity and isinstance(candidate, dict) and isinstance(ir.raw_ast, dict):
            candidate_detached = bool(
                candidate is not ir.raw_ast
                and _container_identities(candidate).isdisjoint(_container_identities(ir.raw_ast))
            )
            target = next(
                (
                    node
                    for node in _walk_nodes(candidate)
                    if node.get("type") in {"Literal", "StringLiteral"}
                    and node.get("value") == "/one"
                ),
                None,
            )
            if candidate_detached and projection_repr_opaque and target is not None:
                raw_before = copy.deepcopy(ir.raw_ast)
                candidate_before = copy.deepcopy(candidate)
                _apply_cached_projection_tamper(tamper, candidate, target)
                tamper_count = 1
                candidate_changed = candidate != candidate_before
                raw_unchanged = ir.raw_ast == raw_before
                second_routes_raw = _route_values(ir, context)
                second_routes, second_routes_private = _safe_route_payload(second_routes_raw)
                caches_cleared = _authenticated_caches_are_cleared(ir, [context])

    return {
        "projection_tamper": tamper,
        "first_routes": first_routes,
        "first_routes_private": first_routes_private,
        "verdict_before_shared": verdict_ready,
        "sidecar_ready": sidecar_ready,
        "sidecar_distinct": sidecar_distinct,
        "candidate_identity": candidate_identity,
        "candidate_detached": candidate_detached,
        "projection_repr_opaque": projection_repr_opaque,
        "tamper_count": tamper_count,
        "candidate_changed": candidate_changed,
        "raw_unchanged": raw_unchanged,
        "second_routes": second_routes,
        "second_routes_private": second_routes_private,
        "tamper_caches_cleared": caches_cleared,
    }


def _public_incomplete_event(
    reason: str,
    *,
    limit: int | None = None,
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
    return event


def _incomplete_events(context: AnalysisContext) -> tuple[dict[str, Any], ...]:
    return tuple(
        copy.deepcopy(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )


def _terminal_snapshot(
    terminal_case: _TerminalCase,
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    parse_hints: list[str | None],
    *,
    active_limit: int | None,
    source_bytes: int,
    graph_digest_work: int,
    graph_digest_success: bool,
) -> dict[str, Any]:
    expected_reason = _TERMINAL_REASONS[terminal_case]
    first_routes_raw = _route_values(ir, context)
    first_routes, first_routes_private = _safe_route_payload(first_routes_raw)
    first_hints = tuple(parse_hints)
    first_events = _incomplete_events(context)
    public_cache = context.__dict__.get("_public_static_analysis_cache")
    public_cache_ready = bool(isinstance(public_cache, tuple) and len(public_cache) == 2)
    analysis = public_cache[1] if public_cache_ready and isinstance(public_cache, tuple) else None
    source_binding_valid = getattr(analysis, "source_binding_valid", None)
    authority_valid = getattr(analysis, "authority_valid", None)
    verdict = ir.__dict__.get(_VERDICT_CACHE_ATTRIBUTE)
    verdict_absent_first = bool(
        verdict is None
        and _VERDICT_CACHE_ATTRIBUTE not in ir.__dict__
        and _VERDICT_CACHE_ATTRIBUTE not in context.__dict__
    )
    verdict_ready = bool(
        isinstance(verdict, tuple)
        and len(verdict) == 2
        and verdict[1] == expected_reason
        and context.__dict__.get(_VERDICT_CACHE_ATTRIBUTE) is verdict
    )
    projection_attribute = _projection_cache_attribute()
    sidecar_absent_first = bool(
        projection_attribute not in ir.__dict__ and projection_attribute not in context.__dict__
    )

    repeat_routes_raw = _route_values(ir, context)
    repeat_routes, repeat_routes_private = _safe_route_payload(repeat_routes_raw)
    repeat_hints = tuple(parse_hints[len(first_hints) :])
    repeat_events = _incomplete_events(context)
    repeat_public_cache = context.__dict__.get("_public_static_analysis_cache")
    repeat_verdict = ir.__dict__.get(_VERDICT_CACHE_ATTRIBUTE)
    verdict_absent_repeat = bool(
        repeat_verdict is None
        and _VERDICT_CACHE_ATTRIBUTE not in ir.__dict__
        and _VERDICT_CACHE_ATTRIBUTE not in context.__dict__
    )
    verdict_stable = bool(
        verdict_ready
        and repeat_verdict is verdict
        and context.__dict__.get(_VERDICT_CACHE_ATTRIBUTE) is verdict
    )
    sidecar_absent_repeat = bool(
        projection_attribute not in ir.__dict__ and projection_attribute not in context.__dict__
    )
    cache_repr = repr((public_cache, verdict, repeat_public_cache, repeat_verdict))
    cache_repr_private = all(
        protected not in cache_repr
        for protected in (
            _SOURCE,
            _PRIVATE_RAW_ROUTE,
            _PRIVATE_CACHED_ROUTE,
            _PRIVATE_PARSER_ERROR,
            _PRIVATE_PARSER_PATH,
            "source_content",
        )
    )
    return {
        "terminal_case": terminal_case,
        "terminal_reason": expected_reason,
        "active_limit": active_limit,
        "source_bytes": source_bytes,
        "graph_digest_work": graph_digest_work,
        "graph_digest_success": graph_digest_success,
        "first_routes": first_routes,
        "repeat_routes": repeat_routes,
        "first_routes_private": first_routes_private,
        "repeat_routes_private": repeat_routes_private,
        "first_hints": first_hints,
        "repeat_hints": repeat_hints,
        "first_events": first_events,
        "repeat_events": repeat_events,
        "public_cache_ready": public_cache_ready,
        "public_cache_stable": repeat_public_cache is public_cache,
        "source_binding_valid": source_binding_valid,
        "authority_valid": authority_valid,
        "verdict_absent_first": verdict_absent_first,
        "verdict_absent_repeat": verdict_absent_repeat,
        "verdict_ready": verdict_ready,
        "verdict_stable": verdict_stable,
        "sidecar_absent_first": sidecar_absent_first,
        "sidecar_absent_repeat": sidecar_absent_repeat,
        "cache_repr_private": cache_repr_private,
    }


def _mixed_route_state(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> dict[str, Any]:
    detector = RouteDetector()
    results = list(detector.match(ir, context))
    routes_raw = tuple(
        result.extracted_value for result in results if result.value_type == "client_route"
    )
    routes, routes_private = _safe_route_payload(routes_raw)
    result_payload = json.dumps(
        [
            {
                "title": result.title,
                "description": result.description,
                "value": result.extracted_value,
                "metadata": result.metadata,
            }
            for result in results
        ],
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )
    paths_repr = repr(detector._catalog_paths_seen)
    protected = (_SOURCE, *_PRIVATE_ROUTE_VALUES)
    return {
        "routes": routes,
        "routes_private": routes_private,
        "result_count": len(results),
        "result_payload_private": all(value not in result_payload for value in protected),
        "static_work": detector._static_work,
        "catalog_items": detector._catalog_items,
        "catalog_findings": detector._catalog_findings,
        "catalog_path_count": len(detector._catalog_paths_seen),
        "catalog_paths_private": all(value not in paths_repr for value in protected),
    }


def _mixed_program_snapshot(
    mixed_case: _MixedCase,
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    parse_hints: list[str | None],
) -> dict[str, Any]:
    assert isinstance(ir.raw_ast, dict)
    typed_node_count = sum(
        1 for node in _walk_nodes(ir.raw_ast) if isinstance(node.get("type"), str)
    )
    active_work_cap = getattr(route_module, "_MAX_ROUTE_STATIC_WORK", None)
    assert type(active_work_cap) is int and active_work_cap > 0
    declared_attribute = _declared_projection_cache_attribute()
    projection_attribute = _projection_cache_attribute()

    first_state = _mixed_route_state(ir, context)
    first_hints = tuple(parse_hints)
    first_events = _incomplete_events(context)
    public_cache = context.__dict__.get("_public_static_analysis_cache")
    public_cache_ready = bool(isinstance(public_cache, tuple) and len(public_cache) == 2)
    analysis = public_cache[1] if public_cache_ready and isinstance(public_cache, tuple) else None
    source_binding_valid = getattr(analysis, "source_binding_valid", None)
    authority_valid = getattr(analysis, "authority_valid", None)
    verdict_absent_first = bool(
        _VERDICT_CACHE_ATTRIBUTE not in ir.__dict__
        and _VERDICT_CACHE_ATTRIBUTE not in context.__dict__
    )
    sidecar = ir.__dict__.get(projection_attribute)
    sidecar_absent_first = bool(
        projection_attribute not in ir.__dict__ and projection_attribute not in context.__dict__
    )
    sidecar_ready_first = bool(
        isinstance(sidecar, tuple)
        and len(sidecar) == 2
        and sidecar[1] is not None
        and context.__dict__.get(projection_attribute) is sidecar
    )

    repeat_state = _mixed_route_state(ir, context)
    repeat_hints = tuple(parse_hints[len(first_hints) :])
    repeat_events = _incomplete_events(context)
    repeat_public_cache = context.__dict__.get("_public_static_analysis_cache")
    repeat_sidecar = ir.__dict__.get(projection_attribute)
    verdict_absent_repeat = bool(
        _VERDICT_CACHE_ATTRIBUTE not in ir.__dict__
        and _VERDICT_CACHE_ATTRIBUTE not in context.__dict__
    )
    sidecar_absent_repeat = bool(
        projection_attribute not in ir.__dict__ and projection_attribute not in context.__dict__
    )
    sidecar_stable = bool(
        sidecar_ready_first
        and repeat_sidecar is sidecar
        and context.__dict__.get(projection_attribute) is sidecar
    )
    cache_repr = repr((public_cache, repeat_public_cache, sidecar, repeat_sidecar))
    cache_repr_private = all(
        protected not in cache_repr
        for protected in (
            _MIXED_SOURCES[mixed_case],
            _SOURCE,
            *_PRIVATE_ROUTE_VALUES,
            "source_content",
        )
    )
    return {
        "mixed_case": mixed_case,
        "projection_contract_declared": declared_attribute is not None,
        "typed_node_count": typed_node_count,
        "active_work_cap": active_work_cap,
        "first_state": first_state,
        "repeat_state": repeat_state,
        "first_hints": first_hints,
        "repeat_hints": repeat_hints,
        "first_events": first_events,
        "repeat_events": repeat_events,
        "public_cache_ready": public_cache_ready,
        "public_cache_stable": repeat_public_cache is public_cache,
        "source_binding_valid": source_binding_valid,
        "authority_valid": authority_valid,
        "verdict_absent_first": verdict_absent_first,
        "verdict_absent_repeat": verdict_absent_repeat,
        "sidecar_absent_first": sidecar_absent_first,
        "sidecar_absent_repeat": sidecar_absent_repeat,
        "sidecar_ready_first": sidecar_ready_first,
        "sidecar_stable": sidecar_stable,
        "cache_repr_private": cache_repr_private,
    }


def _projection_worker(
    mode: _ProjectionMode,
    mutation: _InputMutation | None,
    projection_tamper: _ProjectionTamper | None,
    terminal_case: _TerminalCase | None,
    mixed_case: _MixedCase | None,
    connection: Any,
) -> None:
    # No tree counts as one this process parsed, so every verdict here comes from a re-parse.
    ast_identity._MAX_PARSED_TREES = 0
    connection.send({"started": True})
    original_parse: Callable[..., Any] | None = None
    original_source_cap: int | None = None
    original_graph_cap: int | None = None
    try:
        terminal_source = (
            _MIXED_SOURCES[mixed_case]
            if mode == "mixed-program" and mixed_case is not None
            else f"{_SOURCE};"
            if mode == "terminal" and terminal_case == "source-cap-plus-one"
            else _SOURCE
        )
        if mode == "mixed-program":
            assert mixed_case is not None
        ir, outer_context = _build(terminal_source)
        active_limit: int | None = None
        source_bytes = len(terminal_source.encode("utf-8"))
        graph_digest_work = 0
        graph_digest_success = False
        if mode == "terminal":
            assert terminal_case is not None
            outer_context.file_hash = _MISMATCHED_HASH
            source_cap = getattr(
                public_config_module,
                "_MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES",
                None,
            )
            graph_cap = getattr(
                public_config_module,
                "_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK",
                None,
            )
            assert type(source_cap) is int and source_cap > 0
            assert type(graph_cap) is int and graph_cap > 0
            if terminal_case == "source-cap-plus-one":
                original_source_cap = source_cap
                active_limit = len(_SOURCE.encode("utf-8"))
                assert source_bytes == active_limit + 1
                public_config_module._MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES = active_limit
            elif terminal_case == "graph-cap":
                assert isinstance(ir.raw_ast, dict)
                digest_function = getattr(
                    public_config_module,
                    "_authenticated_ast_semantic_digest",
                    None,
                )
                assert callable(digest_function)
                digest = digest_function(
                    ir.raw_ast,
                    source=terminal_source,
                    max_work=graph_cap,
                    exclude_root_authority_markers=True,
                )
                graph_digest_work = digest.work
                graph_digest_success = bool(digest.reason is None and graph_digest_work > 0)
                assert graph_digest_success
                active_limit = graph_digest_work * 2 - 1
                assert 0 < active_limit < graph_cap
                original_graph_cap = graph_cap
                public_config_module._MAX_AUTHENTICATED_REPARSE_GRAPH_WORK = active_limit
        elif mode in {"mutated-value", "projection-tamper"}:
            _mutate_raw_value(ir)
        else:
            _mutate_raw_coordinate(ir)

        contexts = (
            _fresh_contexts(8) if mode in {"mutated-value", "coordinate"} else [outer_context]
        )
        reentered = Event()
        nested_observations: list[tuple[str, ...]] = []
        nested_context = _fresh_contexts(1)[0]
        mutation_count = 0
        tamper_snapshot: dict[str, Any] = {}
        terminal_snapshot: dict[str, Any] = {}
        mixed_snapshot: dict[str, Any] = {}

        def before_parse(call_number: int) -> None:
            nonlocal mutation_count
            if call_number != 1:
                return
            if mode == "reentrant":
                reentered.set()
                nested_observations.append(_route_values(ir, nested_context))
            elif mode == "input-mutation":
                assert mutation is not None
                mutation_count += 1
                _apply_during_parse_mutation(mutation, ir, outer_context)

        parse_hints, original_parse = _install_parse_probe(
            before_parse=before_parse,
            expected_source=terminal_source,
            failure_message=(
                _PRIVATE_PARSER_ERROR
                if mode == "terminal" and terminal_case == "parser-failure"
                else None
            ),
        )
        observations: tuple[tuple[str, ...], ...]
        if mode == "reentrant":
            observations = (_route_values(ir, outer_context),)
            workers_stopped = True
            sidecar_contexts = [outer_context, nested_context]
        elif mode == "input-mutation":
            observations = (_route_values(ir, outer_context),)
            workers_stopped = True
            sidecar_contexts = [outer_context]
        elif mode == "projection-tamper":
            assert projection_tamper is not None
            tamper_snapshot = _cached_projection_tamper_snapshot(
                projection_tamper,
                ir,
                outer_context,
            )
            observations = (tamper_snapshot["first_routes"],)
            workers_stopped = True
            sidecar_contexts = [outer_context]
        elif mode == "terminal":
            assert terminal_case is not None
            terminal_snapshot = _terminal_snapshot(
                terminal_case,
                ir,
                outer_context,
                parse_hints,
                active_limit=active_limit,
                source_bytes=source_bytes,
                graph_digest_work=graph_digest_work,
                graph_digest_success=graph_digest_success,
            )
            observations = (terminal_snapshot["first_routes"],)
            workers_stopped = True
            sidecar_contexts = [outer_context]
        elif mode == "mixed-program":
            assert mixed_case is not None
            mixed_snapshot = _mixed_program_snapshot(
                mixed_case,
                ir,
                outer_context,
                parse_hints,
            )
            observations = (mixed_snapshot["first_state"]["routes"],)
            workers_stopped = True
            sidecar_contexts = [outer_context]
        else:
            observations, workers_stopped = _parallel_route_values_in_worker(ir, contexts)
            sidecar_contexts = contexts

        verdict = ir.__dict__.get(_VERDICT_CACHE_ATTRIBUTE)
        verdict_shared = bool(
            isinstance(verdict, tuple)
            and len(verdict) == 2
            and all(
                context.__dict__.get(_VERDICT_CACHE_ATTRIBUTE) is verdict for context in contexts
            )
        )
        payload = {
            "ok": True,
            "hints": tuple(parse_hints),
            "observations": observations,
            "nested": tuple(nested_observations),
            "reentered": reentered.is_set(),
            "sidecar_shared": _projection_entry_is_shared(ir, sidecar_contexts),
            "verdict_shared": verdict_shared,
            "privacy": _worker_payload_is_private(sidecar_contexts),
            "workers_stopped": workers_stopped,
            "mutation_count": mutation_count,
            "caches_cleared": _authenticated_caches_are_cleared(
                ir,
                sidecar_contexts,
            ),
            **tamper_snapshot,
            **terminal_snapshot,
            **mixed_snapshot,
        }
        serialized_payload = json.dumps(
            payload,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
        assert all(value not in serialized_payload for value in _PRIVATE_ROUTE_VALUES)
        assert _PRIVATE_PARSER_ERROR not in serialized_payload
        assert _PRIVATE_PARSER_PATH not in serialized_payload
        assert _SOURCE not in serialized_payload
        connection.send(payload)
    except BaseException as error:
        connection.send({"ok": False, "error_type": type(error).__name__})
    finally:
        if original_parse is not None:
            public_config_module.parse_js = original_parse
        if original_source_cap is not None:
            public_config_module._MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES = original_source_cap
        if original_graph_cap is not None:
            public_config_module._MAX_AUTHENTICATED_REPARSE_GRAPH_WORK = original_graph_cap
        connection.close()


def _run_projection_worker(
    mode: _ProjectionMode,
    *,
    mutation: _InputMutation | None = None,
    projection_tamper: _ProjectionTamper | None = None,
    terminal_case: _TerminalCase | None = None,
    mixed_case: _MixedCase | None = None,
) -> dict[str, Any]:
    process_context = get_context("spawn")
    parent_connection, child_connection = process_context.Pipe(duplex=False)
    process = process_context.Process(
        target=_projection_worker,
        args=(
            mode,
            mutation,
            projection_tamper,
            terminal_case,
            mixed_case,
            child_connection,
        ),
        name=f"route-projection-{mode}",
    )
    process.start()
    child_connection.close()
    try:
        for seconds, problem in (
            (_WORKER_START_SECONDS, "did not start"),
            (_WORK_DEADLINE_SECONDS, "exceeded its hard deadline"),
        ):
            if not parent_connection.poll(seconds):
                process.terminate()
                process.join(timeout=2)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=2)
                raise AssertionError(f"isolated projection authority {problem}")
            payload = parent_connection.recv()
        process.join(timeout=2)
        if process.is_alive():
            process.terminate()
            process.join(timeout=2)
            if process.is_alive():
                process.kill()
                process.join(timeout=2)
            raise AssertionError("isolated projection authority did not exit after reporting")
    finally:
        parent_connection.close()
    assert process.exitcode == 0
    assert isinstance(payload, dict)
    assert payload.get("ok") is True, payload.get("error_type")
    return payload


def test_existing_authenticated_verdict_tuple_remains_two_item_and_raw_free() -> None:
    ir, context = _build()
    _mutate_raw_value(ir)

    analysis = public_config_module.public_static_analysis(ir, context)
    verdict = _assert_old_verdict_tuple(ir, context)

    assert analysis.source_binding_valid is False
    assert analysis.authority_valid is False
    verdict_repr = repr(verdict)
    assert all(
        protected not in verdict_repr
        for protected in (_SOURCE, "/one", "/two", _PRIVATE_RAW_ROUTE, "body", "Literal")
    )
    _assert_payload_privacy(context, _SOURCE, "/one", "/two", _PRIVATE_RAW_ROUTE)


def test_projection_sidecar_is_distinct_opaque_and_model_serialization_neutral() -> None:
    ir, context = _build()
    _mutate_raw_value(ir)
    original_json = ir.model_dump_json()

    routes = _route_values(ir, context)
    verdict = _assert_old_verdict_tuple(ir, context)

    attribute = _projection_cache_attribute()
    ir_entry = ir.__dict__.get(attribute)
    context_entry = context.__dict__.get(attribute)
    assert isinstance(ir_entry, tuple)
    declared_attribute = _declared_projection_cache_attribute()
    assert declared_attribute is not None
    assert declared_attribute == attribute == _PROJECTION_CACHE_FALLBACK
    assert len(ir_entry) == 2
    assert context_entry is ir_entry
    assert ir_entry is not verdict
    projection = ir_entry[1]
    assert projection is not None and not isinstance(projection, (dict, list, str, bytes))
    projection_repr = repr(projection)
    assert len(projection_repr.encode("utf-8")) <= 160
    assert all(
        protected not in projection_repr
        for protected in (
            _SOURCE,
            "/one",
            "/two",
            _PRIVATE_RAW_ROUTE,
            "Program",
            "Literal",
            "body",
        )
    )
    assert routes == ("/one", "/two")
    assert ir.model_dump_json() == original_json
    assert ir.model_copy(deep=True).model_dump_json() == original_json
    assert attribute not in original_json
    _assert_payload_privacy(context, _SOURCE, _PRIVATE_RAW_ROUTE)


def test_mutated_value_projection_is_shared_across_eight_contexts() -> None:
    payload = _run_projection_worker("mutated-value")

    assert payload["workers_stopped"] is True
    assert payload["hints"] == (None, "javascript")
    assert payload["verdict_shared"] is True
    assert payload["privacy"] is True
    observations = payload["observations"]
    assert all(observation in ((), ("/one", "/two")) for observation in observations)
    assert payload["sidecar_shared"] is True
    assert observations == (("/one", "/two"),) * 8


def test_coordinate_projection_is_single_public_parse_across_eight_contexts() -> None:
    payload = _run_projection_worker("coordinate")

    assert payload["workers_stopped"] is True
    assert payload["privacy"] is True
    observations = payload["observations"]
    assert all(observation in ((), ("/one", "/two")) for observation in observations)
    assert payload["hints"] == (None,)
    assert payload["sidecar_shared"] is True
    assert observations == (("/one", "/two"),) * 8


def test_coordinate_projection_recovery_is_reentrant_and_bounded() -> None:
    payload = _run_projection_worker("reentrant")

    assert payload["workers_stopped"] is True
    assert payload["privacy"] is True
    outer_observation = payload["observations"][0]
    assert outer_observation in ((), ("/one", "/two"))
    assert len(payload["nested"]) <= 1
    assert payload["reentered"] is True
    assert 1 <= len(payload["hints"]) <= 2
    assert all(hint is None for hint in payload["hints"])
    assert payload["sidecar_shared"] is True
    assert outer_observation == ("/one", "/two")
    assert payload["nested"] == (("/one", "/two"),)


@pytest.mark.parametrize(
    "mutation",
    (
        "ast-graph",
        "source-content",
        "context-hash",
        "ir-hash",
        "effective-hint",
        "ir-partial",
    ),
    ids=(
        "ast-graph",
        "source-content",
        "context-hash",
        "ir-hash",
        "effective-file-language-hint",
        "ir-partial",
    ),
)
def test_coordinate_projection_input_mutation_is_atomic_and_not_retried(
    mutation: _InputMutation,
) -> None:
    payload = _run_projection_worker("input-mutation", mutation=mutation)

    assert payload["workers_stopped"] is True
    assert payload["privacy"] is True
    assert payload["observations"] == ((),)
    assert payload["caches_cleared"] is True
    assert payload["mutation_count"] == 1
    assert payload["hints"] == (None,)


@pytest.mark.parametrize(
    "projection_tamper",
    (
        "literal-value",
        "nested-loc-start",
        "root-partial",
        "root-regex-fallback",
        "root-structural-sha",
    ),
    ids=(
        "literal-value",
        "nested-loc-start-line-column",
        "root-partial",
        "root-regex-fallback",
        "root-structural-sha-marker",
    ),
)
def test_cached_projection_ast_tamper_is_rejected_without_retry(
    projection_tamper: _ProjectionTamper,
) -> None:
    payload = _run_projection_worker(
        "projection-tamper",
        projection_tamper=projection_tamper,
    )
    serialized_payload = json.dumps(
        payload,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )

    assert payload["workers_stopped"] is True
    assert payload["projection_tamper"] == projection_tamper
    assert payload["privacy"] is True
    assert payload["first_routes_private"] is True
    assert payload["second_routes_private"] is True
    assert all(
        protected not in serialized_payload
        for protected in (_SOURCE, _PRIVATE_RAW_ROUTE, _PRIVATE_CACHED_ROUTE)
    )
    assert payload["hints"] == (None, "javascript")
    assert payload["verdict_before_shared"] is True
    assert payload["first_routes"] in ((), ("/one", "/two"))

    assert payload["sidecar_ready"] is True
    assert payload["first_routes"] == ("/one", "/two")
    assert payload["sidecar_distinct"] is True
    assert payload["candidate_identity"] is True
    assert payload["candidate_detached"] is True
    assert payload["projection_repr_opaque"] is True
    assert payload["tamper_count"] == 1
    assert payload["candidate_changed"] is True
    assert payload["raw_unchanged"] is True
    assert payload["second_routes"] == ()
    assert payload["tamper_caches_cleared"] is True
    assert payload["caches_cleared"] is True
    assert payload["hints"] == (None, "javascript")


@pytest.mark.parametrize(
    (
        "terminal_case",
        "expected_reason",
        "expected_first_hints",
        "expects_verdict",
        "expects_limit",
    ),
    (
        (
            "source-cap-plus-one",
            "authenticated_reparse_source_cap",
            (),
            False,
            True,
        ),
        (
            "graph-cap",
            "authenticated_reparse_graph_work_cap",
            (None,),
            True,
            True,
        ),
        (
            "parser-failure",
            "authenticated_reparse_failed",
            (None, "javascript"),
            True,
            False,
        ),
    ),
    ids=("source-cap-plus-one", "graph-cap", "two-hint-parser-failure"),
)
def test_authenticated_projection_terminal_state_is_cached_without_sidecar(
    terminal_case: _TerminalCase,
    expected_reason: str,
    expected_first_hints: tuple[str | None, ...],
    expects_verdict: bool,
    expects_limit: bool,
) -> None:
    payload = _run_projection_worker("terminal", terminal_case=terminal_case)
    serialized_payload = json.dumps(
        payload,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )

    assert payload["workers_stopped"] is True
    assert payload["privacy"] is True
    assert payload["first_routes_private"] is True
    assert payload["repeat_routes_private"] is True
    assert payload["cache_repr_private"] is True
    assert all(
        protected not in serialized_payload
        for protected in (
            _SOURCE,
            _PRIVATE_RAW_ROUTE,
            _PRIVATE_CACHED_ROUTE,
            _PRIVATE_PARSER_ERROR,
            _PRIVATE_PARSER_PATH,
        )
    )
    assert payload["first_routes"] == ()
    assert payload["repeat_routes"] == ()
    assert payload["first_hints"] == expected_first_hints
    assert payload["repeat_hints"] == ()
    assert payload["hints"] == expected_first_hints
    assert payload["source_binding_valid"] is False
    assert payload["authority_valid"] is False

    active_limit = payload["active_limit"] if expects_limit else None
    expected_event = _public_incomplete_event(expected_reason, limit=active_limit)
    assert payload["terminal_reason"] == expected_reason
    assert payload["first_events"] == (expected_event,)
    assert payload["repeat_events"] == (expected_event,)
    assert payload["public_cache_ready"] is True
    assert payload["public_cache_stable"] is True
    assert payload["sidecar_absent_first"] is True
    assert payload["sidecar_absent_repeat"] is True
    assert payload["sidecar_shared"] is False

    if terminal_case == "source-cap-plus-one":
        assert type(active_limit) is int and active_limit > 0
        assert payload["source_bytes"] == active_limit + 1
        assert payload["graph_digest_success"] is False
        assert payload["graph_digest_work"] == 0
    elif terminal_case == "graph-cap":
        assert type(active_limit) is int and active_limit > 0
        assert payload["graph_digest_success"] is True
        assert payload["graph_digest_work"] > 0
        assert active_limit == payload["graph_digest_work"] * 2 - 1
    else:
        assert active_limit is None
        assert payload["graph_digest_success"] is False
        assert payload["graph_digest_work"] == 0

    if expects_verdict:
        assert payload["verdict_ready"] is True
        assert payload["verdict_stable"] is True
        assert payload["verdict_absent_first"] is False
        assert payload["verdict_absent_repeat"] is False
    else:
        assert payload["verdict_ready"] is False
        assert payload["verdict_stable"] is False
        assert payload["verdict_absent_first"] is True
        assert payload["verdict_absent_repeat"] is True


@pytest.mark.parametrize(
    "mixed_case",
    (
        "top-level-call",
        "member-write",
        "function-declaration",
        "block",
    ),
    ids=(
        "top-level-call-after-catalog",
        "member-write-after-catalog",
        "function-declaration-before-catalog",
        "block-after-catalog",
    ),
)
def test_mixed_recovered_program_is_atomically_rejected(
    mixed_case: _MixedCase,
) -> None:
    payload = _run_projection_worker("mixed-program", mixed_case=mixed_case)
    serialized_payload = json.dumps(
        payload,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )

    assert payload["mixed_case"] == mixed_case
    assert payload["workers_stopped"] is True
    assert payload["privacy"] is True
    assert payload["cache_repr_private"] is True
    assert all(
        protected not in serialized_payload
        for protected in (
            _MIXED_SOURCES[mixed_case],
            _SOURCE,
            *_PRIVATE_ROUTE_VALUES,
            _PRIVATE_PARSER_ERROR,
            _PRIVATE_PARSER_PATH,
        )
    )

    first_state = payload["first_state"]
    repeat_state = payload["repeat_state"]
    for state in (first_state, repeat_state):
        assert state["routes"] == ()
        assert state["routes_private"] is True
        assert state["result_count"] == 0
        assert state["result_payload_private"] is True
        assert state["catalog_items"] == 0
        assert state["catalog_findings"] == 0
        assert state["catalog_path_count"] == 0
        assert state["catalog_paths_private"] is True

    expected_event = _public_incomplete_event("coordinate_source_mismatch")
    assert payload["first_events"] == (expected_event,)
    assert payload["repeat_events"] == (expected_event,)
    assert payload["source_binding_valid"] is False
    assert payload["authority_valid"] is False
    assert payload["public_cache_ready"] is True
    assert payload["public_cache_stable"] is True
    assert payload["verdict_absent_first"] is True
    assert payload["verdict_absent_repeat"] is True
    assert payload["repeat_hints"] == ()
    assert payload["typed_node_count"] > 0
    assert payload["active_work_cap"] > 0
    assert first_state["static_work"] == repeat_state["static_work"]

    if payload["projection_contract_declared"]:
        assert payload["first_hints"] == (None,)
        assert payload["hints"] == (None,)
        assert payload["sidecar_absent_first"] is False
        assert payload["sidecar_absent_repeat"] is False
        assert payload["sidecar_ready_first"] is True
        assert payload["sidecar_stable"] is True
        assert payload["sidecar_shared"] is True
        assert 0 < first_state["static_work"] <= payload["typed_node_count"]
        assert first_state["static_work"] <= payload["active_work_cap"]
    else:
        assert payload["first_hints"] == ()
        assert payload["hints"] == ()
        assert payload["sidecar_absent_first"] is True
        assert payload["sidecar_absent_repeat"] is True
        assert payload["sidecar_ready_first"] is False
        assert payload["sidecar_stable"] is False
        assert payload["sidecar_shared"] is False
        assert first_state["static_work"] == 0
