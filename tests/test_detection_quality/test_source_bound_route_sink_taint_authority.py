"""Source-bound authority and eval-effect contracts for route, sink, and taint consumers."""

from __future__ import annotations

import json
from collections.abc import Iterator

import pytest

import bundleInspector.rules.detectors.public_config as public_config_module
import bundleInspector.rules.detectors.sinks as sinks_module
import bundleInspector.rules.detectors.taint as taint_module
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.routes import RouteDetector
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from bundleInspector.storage.models import IntermediateRepresentation

_FILE_HASH = "source-bound-tier-hash"
_ENCODED_INNER_HTML = "aW5uZXJIVE1M"


def _inputs(
    source: str,
    *,
    current_source: str | None = None,
    context_hash: str = _FILE_HASH,
    raw_partial: bool = False,
    ir_partial: bool = False,
) -> tuple[IntermediateRepresentation, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    if raw_partial:
        parsed.ast["partial"] = True
        attach_ast_source_coordinate_metadata(
            parsed.ast,
            source,
            "unicode_code_point",
        )
    ir = build_ir(parsed.ast, "source-bound.js", _FILE_HASH)
    if ir_partial:
        ir.partial = True
    context = AnalysisContext(
        file_url="source-bound.js",
        file_hash=context_hash,
        source_content=source if current_source is None else current_source,
    )
    return ir, context


def _results(
    detector: BaseRule,
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> list[RuleResult]:
    match = detector.match(ir, context)
    assert isinstance(match, Iterator)
    return list(match)


def _route_values(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> set[str]:
    return {
        result.extracted_value
        for result in _results(RouteDetector(), ir, context)
        if result.value_type == "client_route"
    }


def _sink_rows(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> set[tuple[str, int]]:
    return {
        (result.extracted_value, result.line) for result in _results(DomSinkDetector(), ir, context)
    }


def _taint_results(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> list[RuleResult]:
    return [
        result
        for result in _results(TaintFlowDetector(), ir, context)
        if result.value_type == "taint_flow"
    ]


def _find_literal(
    ir: IntermediateRepresentation,
    value: str,
) -> dict[str, object]:
    pending: list[object] = [ir.raw_ast]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            if current.get("type") == "Literal" and current.get("value") == value:
                return current
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    raise AssertionError(f"missing literal {value!r}")


def test_same_length_source_mismatch_atomically_rejects_route_sink_and_taint() -> None:
    route_source = 'const ROUTES={ADMIN:"/admin",SETTINGS:"/settings"};'
    stale_route_source = route_source.replace("/admin", "/xxxxx")
    assert len(stale_route_source) == len(route_source)
    route_ir, route_context = _inputs(
        route_source,
        current_source=stale_route_source,
    )

    flow_source = "let x=location.hash;el.innerHTML=x;"
    safe_current_source = "let x=location.href;el.innerText=x;"
    assert len(safe_current_source) == len(flow_source)
    flow_ir, sink_context = _inputs(
        flow_source,
        current_source=safe_current_source,
    )
    _, taint_context = _inputs(
        flow_source,
        current_source=safe_current_source,
    )

    assert _route_values(route_ir, route_context) == set()
    assert _sink_rows(flow_ir, sink_context) == set()
    assert _taint_results(flow_ir, taint_context) == []


def test_post_seal_ast_mutation_atomically_rejects_route_sink_and_taint() -> None:
    source = (
        'const ROUTES={ADMIN:"/admin",SETTINGS:"/settings"};let x=location.hash;el.innerHTML=x;'
    )
    ir, route_context = _inputs(source)
    _find_literal(ir, "/admin")["value"] = "/forged"
    sink_context = AnalysisContext(
        file_url="source-bound.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )
    taint_context = AnalysisContext(
        file_url="source-bound.js",
        file_hash=_FILE_HASH,
        source_content=source,
    )

    assert _route_values(ir, route_context) == set()
    assert _sink_rows(ir, sink_context) == set()
    assert _taint_results(ir, taint_context) == []


_ROUTE_AUTHORITY_SOURCE = """
const BASE="/base";
const ALIAS=BASE;
const SPREAD={Spread:"/spread"};
const ROUTES={
    Direct:"/direct",
    Binary:"/bin"+"/ary",
    Dynamic:`/users/${id}`,
    StaticTemplate:`/static`,
    Alias:ALIAS,
    ...SPREAD
};
ROUTES.Final="/final";
const ROUTE_ENUM=(function(table){
    table.Compiled="/compiled";
    return table;
})({});
createBrowserRouter([
    {path:"/framework",element:Page},
    {path:"/fw"+"/binary",element:Page},
]);
"""
_FULL_ROUTE_VALUES = {
    "/base",
    "/bin/ary",
    "/compiled",
    "/direct",
    "/final",
    "/framework",
    "/fw/binary",
    "/spread",
    "/static",
    "/users/${...}",
}
_DEGRADED_ROUTE_VALUES = {
    "/direct",
    "/framework",
    "/static",
}


@pytest.mark.parametrize(
    ("tier", "expected"),
    (
        ("full", _FULL_ROUTE_VALUES),
        ("hash_mismatch", _DEGRADED_ROUTE_VALUES),
        ("raw_partial", _DEGRADED_ROUTE_VALUES),
        ("ir_partial", _FULL_ROUTE_VALUES),
    ),
)
def test_route_authority_tiers_limit_degraded_inventory_to_direct_literals(
    tier: str,
    expected: set[str],
) -> None:
    ir, context = _inputs(
        _ROUTE_AUTHORITY_SOURCE,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
        raw_partial=tier == "raw_partial",
        ir_partial=tier == "ir_partial",
    )

    assert _route_values(ir, context) == expected


_TYPESCRIPT_ROUTE_ENUM_SOURCE = """
const BASE="/base";
enum Pages {
    Admin="/admin",
    Settings="/settings",
    Alias=BASE,
    Binary="/bin"+"/ary",
}
"""


@pytest.mark.parametrize(
    ("tier", "expected"),
    (
        ("full", {"/admin", "/settings", "/base", "/bin/ary"}),
        ("hash_mismatch", {"/admin", "/settings"}),
        ("raw_partial", {"/admin", "/settings"}),
        ("source_mismatch", set()),
        ("structure_mismatch", set()),
    ),
)
def test_typescript_enum_tiers_preserve_only_direct_source_bound_members(
    tier: str,
    expected: set[str],
) -> None:
    current_source = _TYPESCRIPT_ROUTE_ENUM_SOURCE
    if tier == "source_mismatch":
        current_source = current_source.replace("/admin", "/xxxxx")
        assert len(current_source) == len(_TYPESCRIPT_ROUTE_ENUM_SOURCE)
    ir, context = _inputs(
        _TYPESCRIPT_ROUTE_ENUM_SOURCE,
        current_source=current_source,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
        raw_partial=tier == "raw_partial",
    )
    if tier == "structure_mismatch":
        _find_literal(ir, "/admin")["value"] = "/forged"

    assert _route_values(ir, context) == expected


def test_public_candidate_cap_does_not_globally_degrade_clean_route_or_taint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_CANDIDATES", 0)
    route_ir, route_context = _inputs(_ROUTE_AUTHORITY_SOURCE)
    taint_source = 'const marker="x";let value=location.hash;el.innerHTML=value;'
    taint_ir, taint_context = _inputs(taint_source)

    route_analysis = public_static_analysis(route_ir, route_context)
    taint_analysis = public_static_analysis(taint_ir, taint_context)

    assert route_analysis.source_binding_valid is True
    assert route_analysis.authority_valid is False
    assert taint_analysis.source_binding_valid is True
    assert taint_analysis.authority_valid is False
    assert _route_values(route_ir, route_context) == _FULL_ROUTE_VALUES
    flows = _taint_results(taint_ir, taint_context)
    assert len(flows) == 1
    assert flows[0].metadata["confirmed"] is True


_DIRECT_AND_DECODED_SINK_SOURCE = f"""
el.innerHTML=location.hash;
el["innerHTML"]=location.hash;
const key="innerHTML";
el[key]=location.hash;
el["inner"+"HTML"]=location.hash;
document.body[atob("{_ENCODED_INNER_HTML}")]=location.hash;
"""


@pytest.mark.parametrize(
    ("tier", "expected_rows"),
    (
        (
            "full",
            {
                ("innerHTML=", 2),
                ("innerHTML=", 3),
                ("innerHTML=", 5),
                ("innerHTML=", 6),
            },
        ),
        (
            "hash_mismatch",
            {
                ("innerHTML=", 2),
                ("innerHTML=", 3),
            },
        ),
        (
            "raw_partial",
            {
                ("innerHTML=", 2),
                ("innerHTML=", 3),
            },
        ),
        (
            "ir_partial",
            {
                ("innerHTML=", 2),
                ("innerHTML=", 3),
                ("innerHTML=", 5),
                ("innerHTML=", 6),
            },
        ),
    ),
)
def test_dom_sink_degraded_tiers_keep_only_direct_syntax_and_never_atob_facts(
    tier: str,
    expected_rows: set[tuple[str, int]],
) -> None:
    ir, context = _inputs(
        _DIRECT_AND_DECODED_SINK_SOURCE,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
        raw_partial=tier == "raw_partial",
        ir_partial=tier == "ir_partial",
    )

    assert _sink_rows(ir, context) == expected_rows

    captured = 'const read=atob;' + _DIRECT_AND_DECODED_SINK_SOURCE.replace('atob(', 'read(')
    ir, context = _inputs(
        captured,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
        raw_partial=tier == "raw_partial",
        ir_partial=tier == "ir_partial",
    )
    assert _sink_rows(ir, context) == expected_rows | ({("innerHTML=", 7)} if tier == "full" else set())


@pytest.mark.parametrize("tier", ("full", "hash_mismatch"))
def test_dom_sink_ast_node_cap_has_exact_n_and_n_plus_one_boundary(
    tier: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "el.innerHTML=location.hash;"
    probe_ir, _ = _inputs(source)
    exact_nodes = len(list(DomSinkDetector._iter_nodes(probe_ir.raw_ast)))
    assert exact_nodes > 1

    monkeypatch.setattr(sinks_module, "_MAX_DOM_SINK_AST_NODES", exact_nodes)
    exact_ir, exact_context = _inputs(
        source,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
    )
    assert _sink_rows(exact_ir, exact_context) == {("innerHTML=", 1)}
    assert not any(
        event.get("component") == "sink-detector" and event.get("reason") == "ast_node_cap"
        for event in exact_context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )

    monkeypatch.setattr(sinks_module, "_MAX_DOM_SINK_AST_NODES", exact_nodes - 1)
    capped_ir, capped_context = _inputs(
        source,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
    )
    _sink_rows(capped_ir, capped_context)
    events = [
        event
        for event in capped_context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
        and event.get("component") == "sink-detector"
        and event.get("reason") == "ast_node_cap"
    ]
    assert events == [
        {
            "component": "sink-detector",
            "reason": "ast_node_cap",
            "processed": exact_nodes - 1,
            "limit": exact_nodes - 1,
            "partial_results": True,
        }
    ]


def test_dom_sink_node_walk_is_identity_bounded_for_shared_or_cyclic_projection() -> None:
    shared: dict[str, object] = {"type": "Identifier", "name": "value"}
    root: dict[str, object] = {
        "type": "Program",
        "body": [shared, shared],
        "projection": shared,
    }
    shared["cycle"] = root

    nodes = list(DomSinkDetector._iter_nodes(root))

    assert nodes.count(root) == 1
    assert nodes.count(shared) == 1


@pytest.mark.parametrize(
    "tier",
    ("hash_mismatch", "raw_partial"),
)
def test_confirmed_taint_abstains_without_hash_and_complete_raw_ast_authority(
    tier: str,
) -> None:
    source = "let value=location.hash;el.innerHTML=value;"
    ir, context = _inputs(
        source,
        context_hash="different-hash" if tier == "hash_mismatch" else _FILE_HASH,
        raw_partial=tier == "raw_partial",
    )

    assert _taint_results(ir, context) == []


def test_raw_ast_complete_ir_only_partial_retains_confirmed_taint() -> None:
    source = "let value=location.hash;el.innerHTML=value;"
    ir, context = _inputs(source, ir_partial=True)

    flows = _taint_results(ir, context)

    assert len(flows) == 1
    assert flows[0].metadata["confirmed"] is True


@pytest.mark.parametrize(
    "eval_source",
    (
        'atob=value=>"safe"',
        'globalThis.atob=value=>"safe"',
    ),
)
def test_definite_eval_replaceable_global_effects_remove_confirmed_native_flow(
    eval_source: str,
) -> None:
    trailing_source = "el.innerHTML=atob(location.hash);"
    source = f"eval({eval_source!r});{trailing_source}"
    ir, context = _inputs(source)

    assert _taint_results(ir, context) == []


@pytest.mark.parametrize(
    ("eval_expression", "trailing_source"),
    (
        ("eval('location={hash:\"safe\"}')", "el.innerHTML=location.hash;"),
        (
            "eval('globalThis.location={hash:\"safe\"}')",
            "el.innerHTML=location.hash;",
        ),
        (
            "(0,eval)('var location={hash:\"safe\"}')",
            "el.innerHTML=location.hash;",
        ),
        ('eval("document={}")', "document.body.innerHTML=location.hash;"),
        (
            'eval("globalThis.document={}")',
            "document.body.innerHTML=location.hash;",
        ),
        (
            '(0,eval)("var document={}")',
            "document.body.innerHTML=location.hash;",
        ),
    ),
)
def test_eval_browser_global_putforwards_and_readonly_writes_preserve_native_flow(
    eval_expression: str,
    trailing_source: str,
) -> None:
    ir, context = _inputs(f"{eval_expression};{trailing_source}")

    flows = _taint_results(ir, context)

    assert len(flows) == 1
    assert flows[0].metadata["confirmed"] is True


@pytest.mark.parametrize(
    ("binding", "initializer", "assignment", "sink"),
    (
        (
            "location",
            "globalThis.location",
            'location={hash:"safe"}',
            "el.innerHTML=location.hash",
        ),
        (
            "document",
            "globalThis.document",
            "document={}",
            "el.innerHTML=document.location.hash",
        ),
    ),
)
def test_direct_eval_writes_kill_real_local_browser_named_bindings(
    binding: str,
    initializer: str,
    assignment: str,
    sink: str,
) -> None:
    baseline_source = f"function flow(){{let {binding}={initializer};{sink};}}flow();"
    killed_source = (
        f"function flow(){{let {binding}={initializer};eval({assignment!r});{sink};}}flow();"
    )
    baseline_ir, baseline_context = _inputs(baseline_source)
    killed_ir, killed_context = _inputs(killed_source)

    baseline = _taint_results(baseline_ir, baseline_context)
    assert len(baseline) == 1
    assert baseline[0].metadata["confirmed"] is True
    assert _taint_results(killed_ir, killed_context) == []


@pytest.mark.parametrize(
    "eval_source",
    (
        'if(flag)location={hash:"safe"}',
        "if(flag)document={}",
        'if(flag)atob=value=>"safe"',
        'if(flag)globalThis.location={hash:"safe"}',
        "if(flag)globalThis.document={}",
        'if(flag)globalThis.atob=value=>"safe"',
    ),
)
def test_possible_eval_global_effects_never_produce_confirmed_flow(
    eval_source: str,
) -> None:
    if "document" in eval_source:
        trailing_source = "document.body.innerHTML=location.hash;"
    elif "atob" in eval_source:
        trailing_source = "el.innerHTML=atob(location.hash);"
    else:
        trailing_source = "el.innerHTML=location.hash;"
    source = f"eval({eval_source!r});{trailing_source}"
    ir, context = _inputs(source)

    # A possible eval write is in-file ambiguity: never CONFIRMED, but the flow stays visible as
    # PROBABLE with the eval assumption (TNT-05).
    flows = _taint_results(ir, context)
    assert flows
    assert all(flow.metadata["confirmed"] is False for flow in flows)
    assert all(
        flow.metadata["provenance_assumptions"] == ["eval_preserves_bindings"]
        for flow in flows
    )


def test_eval_throw_stops_following_flow_and_caught_throw_resumes() -> None:
    uncaught_source = 'eval("throw 0");el.innerHTML=location.hash;'
    caught_source = 'try{eval("throw 0")}catch(error){el.innerHTML=location.hash}'
    uncaught_ir, uncaught_context = _inputs(uncaught_source)
    caught_ir, caught_context = _inputs(caught_source)

    assert _taint_results(uncaught_ir, uncaught_context) == []
    caught = _taint_results(caught_ir, caught_context)
    assert len(caught) == 1
    assert caught[0].metadata["confirmed"] is True


@pytest.mark.parametrize(
    ("eval_source", "expected_assumptions"),
    (
        ("if(flag)throw 0", None),
        ("unknown()", ["eval_preserves_bindings"]),
    ),
)
def test_mixed_or_unknown_eval_completion_abstains_from_confirmed_flow(
    eval_source: str,
    expected_assumptions: list[str] | None,
) -> None:
    source = f"eval({eval_source!r});el.innerHTML=location.hash;"
    ir, context = _inputs(source)

    # Abstain from CONFIRMED, never erase (TNT-05): the sink after an eval whose completion is
    # mixed is reachable only on the normal path, and unknown eval effects are an explicit
    # assumption -- both surface as PROBABLE.
    flows = _taint_results(ir, context)
    assert len(flows) == 1
    assert flows[0].metadata["confirmed"] is False
    assert flows[0].metadata["evidence"] == "probable"
    assert flows[0].metadata.get("provenance_assumptions") == expected_assumptions


def test_nonterminating_eval_makes_following_sink_unreachable() -> None:
    source = 'eval("while(true){}");el.innerHTML=location.hash;'
    ir, context = _inputs(source)

    assert _taint_results(ir, context) == []


@pytest.mark.parametrize(
    ("kind", "expected_reason", "protected"),
    (
        ("unresolved", "eval_source_unresolved", "runtimeEvalSource"),
        ("limit", "eval_scope_limit_exhausted", "location={hash:'private'}"),
    ),
)
def test_eval_incomplete_reasons_are_canonical_and_raw_free(
    kind: str,
    expected_reason: str,
    protected: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if kind == "unresolved":
        source = "eval(runtimeEvalSource);el.innerHTML=location.hash;"
    else:
        monkeypatch.setattr(taint_module, "_MAX_DIRECT_EVAL_SOURCE_CHARS", 1)
        source = """eval("location={hash:'private'}");el.innerHTML=location.hash;"""
    ir, context = _inputs(source)

    # The flow behind the unanalyzable eval is surfaced as PROBABLE with the eval assumption
    # (TNT-05); the incompleteness event stays and marks the coverage as preserved (CMP-01).
    flows = _taint_results(ir, context)
    assert [flow.metadata["confirmed"] for flow in flows] == [False]
    assert flows[0].metadata["provenance_assumptions"] == ["eval_preserves_bindings"]
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "taint_detector"
    ]
    assert [event.get("reason") for event in events] == [expected_reason]
    assert [event.get("coverage_preserved") for event in events] == [True]
    serialized = json.dumps(events, allow_nan=False, sort_keys=True)
    assert protected not in serialized
    assert "direct_eval_" not in serialized


def test_strict_direct_eval_lexical_nonleak_but_explicit_global_effect_applies() -> None:
    lexical_source = (
        'function flow(){"use strict";eval("var location;");el.innerHTML=location.hash;}'
    )
    global_source = (
        'function flow(){"use strict";'
        """eval('globalThis.atob=value=>"safe"');"""
        "el.innerHTML=atob(location.hash);}"
    )
    lexical_ir, lexical_context = _inputs(lexical_source)
    global_ir, global_context = _inputs(global_source)

    lexical_flows = _taint_results(lexical_ir, lexical_context)
    assert len(lexical_flows) == 1
    assert lexical_flows[0].metadata["confirmed"] is True
    assert _taint_results(global_ir, global_context) == []
