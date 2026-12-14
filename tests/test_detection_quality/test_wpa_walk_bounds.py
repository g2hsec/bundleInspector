"""The endpoint detector stays bounded on production-sized inputs and never erases at a bound.

Two generated shapes make every opaque effect revisit all indexed functions: many trivial
top-level helpers, and compiled view modules with escaping callbacks. The provenance walk
has a deterministic work bound for them. At the bound the evidence degrades (assumed or
candidate lane), it is never lost, and the recorded event says that coverage is preserved.

The same holds for the static-analysis conditions of a large bundle: an analysis without
advanced facts (source binding valid), and a binding that an AST cap left invalid.
"""

from __future__ import annotations

import hashlib
import time

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import AST_SOURCE_SHA256_METADATA_KEY
from bundleInspector.rules import source_syntax
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors import public_config
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import assumed, candidates, events, lane_a, literals, strict

_CANARY = 'fetch("/api/injected/canary",{method:"POST"});\n'
_NEGATIVES = (
    'function auditTrail(fetch){return fetch("/api/injected/shadowed",{method:"POST"})}\n'
    'if(false){fetch("/api/injected/unreachable",{method:"POST"})}\n'
)


def helper_bundle(count: int) -> str:
    """`count` pairs of trivial top-level formatting helpers; every 50th pair sends a request."""
    parts = []
    for index in range(count):
        parts.append(
            f"function fmt{index}(e,t){{if(e==null)return``;let n=String(e).trim();"
            f"return t&&n.length>t?n.slice(0,t-1)+`...`:n}}\n"
            f"function dur{index}(e){{if(!isFinite(e))return`-`;if(e<1e3)return`${{Math.round(e)}}ms`;"
            f"let t=e/1e3;return t<60?`${{t.toFixed(1)}}s`:`${{Math.floor(t/60)}}m`}}\n"
        )
        if index % 50 == 49:
            parts.append(f'function load{index}(id){{return fetch("/api/helpers/{index}/"+id)}}\n')
    return "".join(parts) + _NEGATIVES + _CANARY


def view_bundle(count: int) -> str:
    """`count` compiled view modules with escaping callbacks, a bootstrap and requests."""
    parts = ['import{C as e,D as t,S as r,m}from"./assets/vendor.js";var E=m(t()),D=m(r(),1),B=m(e());\n']
    for index in range(count):
        parts.append(
            f"function fmt{index}(e,t){{if(e==null)return``;let n=String(e).trim();"
            f"return t&&n.length>t?n.slice(0,t-1)+`...`:n}}\n"
            f"function V{index}({{items:e,onSelect:t}}){{let[n,a]=E.useState(``);return(0,B.jsxs)(`div`,"
            f"{{className:`list-view`,children:[(0,B.jsx)(`input`,{{value:n,onChange:s=>a(s.target.value),"
            f"placeholder:`Filter {index}`}}),e.filter(s=>fmt{index}(s.title).includes(n)).map(s=>"
            f"(0,B.jsx)(`div`,{{className:`row`,onClick:()=>t(s),title:s.title,children:s.title}},s.id))]}})}}\n"
        )
        if index % 50 == 49:
            parts.append(
                f"function save{index}(id,body){{return fetch(`/api/views/{index}/${{id}}`,"
                '{method:"PUT",body:JSON.stringify(body)})}\n'
            )
    parts.append(
        "D.createRoot(document.querySelector(`#root`)).render((0,B.jsx)(V0,{items:[],onSelect:()=>{}}));\n"
    )
    return "".join(parts) + _NEGATIVES + _CANARY


def _run(source: str, detector: EndpointDetector | None = None):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=source)
    ir = build_ir(parsed.ast, context.file_url, digest)
    active = detector or EndpointDetector()
    started = time.perf_counter()
    results = list(active.match(ir, context))
    return results, context, time.perf_counter() - started, active


def _assert_nothing_erased(results, expected_sites: int) -> None:
    rows = lane_a(results) + [(value, method) for value, method, _ in candidates(results)]
    values = [value for value, _ in rows]
    assert ("/api/injected/canary", "POST") in rows
    # Every generated request site is still reported with its method and literal prefix.
    assert sum("/api/helpers/" in value or "/api/views/" in value for value in values) == expected_sites
    # Proven negatives stay negative at the bound.
    assert not any("shadowed" in value or "unreachable" in value for value in values)


# ---------------------------------------------------------------------------------------------
# The work bound
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("build", "small", "large", "sites"),
    [(helper_bundle, 50, 500, 10), (view_bundle, 20, 200, 4)],
    ids=["1000-helpers", "200-view-modules"],
)
def test_detector_time_grows_near_linearly_on_function_dense_bundles(build, small, large, sites) -> None:
    _, _, small_seconds, _ = _run(build(small))
    results, context, large_seconds, detector = _run(build(large))

    # Ten times the input. A walk that revisits every function at every opaque effect
    # is quadratic (about a hundred times the work); the bound keeps it far below that.
    assert large_seconds <= 30 * max(small_seconds, 0.5), (small_seconds, large_seconds)
    # A generous absolute ceiling for a loaded machine; unbounded runs take minutes.
    assert large_seconds < 240, large_seconds
    # The walk stops at the first step after the bound: it exceeds the bound only by
    # the state that single step cloned.
    bound = endpoint_module._MAX_HTTP_FLOW_WORK
    assert bound < detector._flow_work <= bound + bound // 50
    _assert_nothing_erased(results, sites)

    bound = [event for event in events(context) if event["reason"] == "provenance_work_budget_exhausted"]
    assert bound == [{
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_work_budget_exhausted",
        "partial_results": True,
        "limit": endpoint_module._MAX_HTTP_FLOW_WORK,
        "coverage_preserved": True,
    }]


def test_small_function_dense_bundle_completes_below_the_bound() -> None:
    results, context, _, detector = _run(helper_bundle(50))

    assert 0 < detector._flow_work < endpoint_module._MAX_HTTP_FLOW_WORK
    assert all(event["reason"] != "provenance_work_budget_exhausted" for event in events(context))
    _assert_nothing_erased(results, 1)


def test_work_bound_is_deterministic_and_degrades_to_the_other_lanes(monkeypatch) -> None:
    source = helper_bundle(60)
    complete, _, _, _ = _run(source)
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 20_000)
    first, context, _, detector = _run(source)
    second, _, _, _ = _run(source)

    rows = [(item.value_type, item.extracted_value, item.confidence.value, tuple(item.tags)) for item in first]
    assert rows == [(item.value_type, item.extracted_value, item.confidence.value, tuple(item.tags)) for item in second]
    assert detector._flow_work > 20_000
    assert any(event["reason"] == "provenance_work_budget_exhausted" for event in events(context))
    # The same sites as the complete walk, none lost; unreached ones rely on the assumption.
    assert sorted(value for value, _ in lane_a(first)) == sorted(value for value, _ in lane_a(complete))
    assert assumed(first), "the unreached request sites are published under the assumption"
    _assert_nothing_erased(first, 1)


def test_statement_level_recovery_does_not_resume_after_the_bound(monkeypatch) -> None:
    # An exposure abstention is recovered statement by statement; the bound is final.
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 200)
    charges: list[bool] = []
    charge = EndpointDetector._flow_charge

    def recorded(self, flow):
        charges.append(False)
        try:
            charge(self, flow)
        except BaseException:
            charges[-1] = True
            raise

    monkeypatch.setattr(EndpointDetector, "_flow_charge", recorded)
    source = "window.state=1;" + "".join(f"var v{index}=String(x{index});\n" for index in range(400)) + _CANARY
    results, context, _, detector = _run(source)

    # The charge that crossed the bound is the last step the walk ever took.
    assert charges.count(True) == 1 and charges[-1] is True
    assert detector._flow_work > 200
    assert assumed(results) == [("/api/injected/canary", "POST")]
    assert [event["reason"] for event in events(context)].count("provenance_work_budget_exhausted") == 1


def data_table_bundle(elements: int, statements: int) -> str:
    """One large array literal, then plain statements: every one of them clones the table."""
    return (
        "const table=[" + "0," * elements + "0];\n"
        + "".join(f"var s{index}=String(q{index});\n" for index in range(statements))
        + _NEGATIVES + _CANARY
    )


def test_walk_is_charged_for_the_state_it_clones(monkeypatch) -> None:
    # Few steps, large state: a step count alone would let the walk copy the table at
    # every statement (quadratic). The clones are what the bound charges.
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 60_000)
    steps: list[int] = []
    charge = EndpointDetector._flow_charge

    def counted(self, flow):
        steps.append(1)
        charge(self, flow)

    monkeypatch.setattr(EndpointDetector, "_flow_charge", counted)
    source = data_table_bundle(2_000, 400)
    results, context, _, detector = _run(source)
    again, _, _, repeated = _run(source)

    assert len(steps) // 2 < 60_000 < detector._flow_work
    assert detector._flow_work == repeated._flow_work
    assert [event["reason"] for event in events(context)] == ["provenance_work_budget_exhausted"]
    assert all(event["coverage_preserved"] is True for event in events(context))
    # Nothing is erased at the bound, and it stops at the same place every time.
    assert assumed(results) == [("/api/injected/canary", "POST")] == assumed(again)
    assert strict(results) == [] and candidates(results) == []
    assert not any("shadowed" in value or "unreachable" in value for value, _ in lane_a(results))


# ---------------------------------------------------------------------------------------------
# Static-analysis conditions of a large bundle
# ---------------------------------------------------------------------------------------------


def _static_analysis(monkeypatch, *, binding_valid: bool):
    """Make the shared static analysis answer as it does past its AST caps."""
    analysis = public_config._public_static_analysis_without_advanced_facts(
        source_binding_valid=binding_valid,
    )

    def capped(ir, context, *args, **kwargs):
        return analysis

    for module in (public_config, endpoint_module, source_syntax):
        monkeypatch.setattr(module, "public_static_analysis", capped)
    return analysis


def _cap_event(context: AnalysisContext) -> None:
    context.metadata.setdefault("analysis_incomplete", []).append({
        "component": "public_config_detector", "rule_id": "public-config-detector",
        "phase": "static_atob_authority", "reason": "ast_node_cap", "partial_results": True,
    })


def _context_and_ir(source: str):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert parsed.ast[AST_SOURCE_SHA256_METADATA_KEY] == digest
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=source)
    return context, build_ir(parsed.ast, context.file_url, digest)


def test_analysis_without_advanced_facts_still_runs_every_lane(monkeypatch) -> None:
    _static_analysis(monkeypatch, binding_valid=True)
    source = (
        'window.boot=1;const base="/api/v2";\n'
        'function load(id){return fetch(base+"/items/"+id,{method:"PUT"})}\n'
        'const ENDPOINTS={orders:"/orders",health:"/internal/healthz"};\n' + _NEGATIVES + _CANARY
    )
    context, ir = _context_and_ir(source)
    results = list(EndpointDetector().match(ir, context))

    assert assumed(results) == [("/api/v2/items/${...}", "PUT"), ("/api/injected/canary", "POST")]
    assert strict(results) == [] and candidates(results) == []
    assert ("api_path", "/orders") in literals(results)
    assert all(event.get("coverage_preserved") is True for event in events(context))


def test_past_the_index_node_cap_nothing_claims_preserved_coverage(monkeypatch) -> None:
    _static_analysis(monkeypatch, binding_valid=True)
    monkeypatch.setattr(source_syntax, "MAX_NODES", 200)
    source = "window.boot=1;" + helper_bundle(50)
    context, ir = _context_and_ir(source)
    results = list(EndpointDetector().match(ir, context))

    # The one syntax index is the outermost bound of the syntax lanes. Past it the request
    # sites the walk could not verify are recovered from their own arguments (F02 §9.2
    # item 1): as unverified candidates, which own their literals; what remains besides
    # are the index's own event and provenance events that no longer claim preserved coverage.
    assert source_syntax.source_syntax(ir, context) is None
    assert source_syntax.syntax_index(ir, context) is None
    assert lane_a(results) == []
    assert candidates(results) == [
        ("/api/helpers/49/${dynamic}", "GET", "fetch"),
        ("/api/injected/canary", "POST", "fetch"),
    ]
    # The walk still proved the constant-false branch unreachable: no clue from it.
    assert not any("unreachable" in value for _, value in literals(results))
    recorded = events(context)
    assert [event["reason"] for event in recorded if event["component"] == "source_syntax"] == [
        "syntax_node_inventory",
    ]
    provenance = [event for event in recorded if event["component"] == "endpoint_detector"]
    assert provenance and not any("coverage_preserved" in event for event in provenance)


def test_binding_left_invalid_by_an_ast_cap_keeps_the_candidate_lane(monkeypatch) -> None:
    _static_analysis(monkeypatch, binding_valid=False)
    source = 'function load(id){return fetch("/api/v2/items/"+id,{method:"PUT"})}\n' + _NEGATIVES + _CANARY
    context, ir = _context_and_ir(source)
    _cap_event(context)
    results = list(EndpointDetector().match(ir, context))

    # No authenticated lane without a bound source view; request syntax still surfaces
    # from an independent parse of the sealed source.
    assert lane_a(results) == []
    assert candidates(results) == [
        ("/api/v2/items/${dynamic}", "PUT", "fetch"),
        ("/api/injected/canary", "POST", "fetch"),
    ]


def test_unauthenticated_input_publishes_nothing(monkeypatch) -> None:
    _static_analysis(monkeypatch, binding_valid=False)
    context, ir = _context_and_ir(_CANARY)
    # No cap admits the fallback: the tree is not known to describe this source.
    assert list(EndpointDetector().match(ir, context)) == []

    # A cap event alone is not enough either when the parser seal does not match.
    context, ir = _context_and_ir(_CANARY)
    _cap_event(context)
    ir.raw_ast[AST_SOURCE_SHA256_METADATA_KEY] = "0" * 64
    assert list(EndpointDetector().match(ir, context)) == []


def _count_walks(monkeypatch) -> list[int]:
    walks: list[int] = []
    build = EndpointDetector._build_http_provenance

    def counted(self, *args, **kwargs):
        walks.append(1)
        return build(self, *args, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", counted)
    return walks


def test_source_view_ended_at_its_cap_keeps_the_candidate_lane_without_a_walk(monkeypatch) -> None:
    # The binding is valid, but validating the IR against the tree ended at its work cap:
    # the view is empty, so no call or literal can be published as authenticated.
    _static_analysis(monkeypatch, binding_valid=True)
    monkeypatch.setattr(public_config, "_MAX_SOURCE_BOUND_IR_WORK", 8)
    walks = _count_walks(monkeypatch)
    source = 'function load(id){return fetch("/api/v2/items/"+id,{method:"PUT"})}\n' + _NEGATIVES + _CANARY
    context, ir = _context_and_ir(source)
    results = list(EndpointDetector().match(ir, context))

    # A walk could publish nothing here; it is not run. The request syntax still surfaces
    # from an independent parse of the sealed source, and the cap keeps its own event. The
    # cap stops work without revoking the binding (F02 §9.2 item 6): the assumable sites
    # are published as assumed rows that name the missing verification.
    assert walks == []
    assert literals(results) == [] and candidates(results) == []
    assert assumed(results) == [("/api/v2/items/${...}", "PUT"), ("/api/injected/canary", "POST")]
    assert all(
        item.metadata["analysis_assumptions"] == ["request_site_unverified"]
        for item in results if item.value_type == "api_endpoint"
    )
    assert [(event["component"], event["phase"], event["reason"]) for event in events(context)] == [
        ("public_config_detector", "source_bound_ir_validation", "source_bound_ir_work_cap"),
    ]


def test_capped_source_view_fallback_needs_the_cap_event_and_the_parser_seal(monkeypatch) -> None:
    _static_analysis(monkeypatch, binding_valid=True)
    empty = public_config._empty_source_bound_ir_view()

    def unexplained_empty_view(ir, context, *args, **kwargs):
        return empty

    # An empty partial view that no cap explains does not admit the syntax lanes: only
    # what the walk itself authenticates on the bound tree is published, as before.
    for module in (public_config, endpoint_module, source_syntax):
        monkeypatch.setattr(module, "source_bound_ir_view", unexplained_empty_view)
    source = "window.boot=1;" + _CANARY
    context, ir = _context_and_ir(source)
    assert list(EndpointDetector().match(ir, context)) == []
    assert source_syntax.syntax_index(ir, context) is None
    context, ir = _context_and_ir(_CANARY)
    results = list(EndpointDetector().match(ir, context))
    assert strict(results) == [("/api/injected/canary", "POST")]
    assert assumed(results) == [] and candidates(results) == []

    # With the cap recorded, the sealed source is parsed again and must match its seal.
    cap = {
        "component": "public_config_detector", "rule_id": "public-config-detector",
        "phase": "source_bound_ir_validation", "reason": "source_bound_ir_work_cap",
        "partial_results": True,
    }
    context, ir = _context_and_ir(source)
    context.metadata.setdefault("analysis_incomplete", []).append(dict(cap))
    results = list(EndpointDetector().match(ir, context))
    # F02 §9.2 item 6: the request sites of the sealed source are published as assumed rows.
    assert strict(results) == [] and candidates(results) == []
    assert assumed(results) == [("/api/injected/canary", "POST")]
    context, ir = _context_and_ir(source)
    context.metadata.setdefault("analysis_incomplete", []).append(dict(cap))
    ir.raw_ast[AST_SOURCE_SHA256_METADATA_KEY] = "0" * 64
    assert list(EndpointDetector().match(ir, context)) == []


def test_static_analysis_is_looked_up_once_per_match(monkeypatch) -> None:
    # Every lookup validates the analysis against the whole AST, which costs seconds on a
    # large bundle: the request, candidate and completeness lanes share one lookup.
    calls = {"analysis": 0, "view": 0}
    analysis = public_config.public_static_analysis
    view = public_config.source_bound_ir_view

    def counted_analysis(*args, **kwargs):
        calls["analysis"] += 1
        return analysis(*args, **kwargs)

    def counted_view(*args, **kwargs):
        calls["view"] += 1
        return view(*args, **kwargs)

    for module in (endpoint_module, source_syntax):
        monkeypatch.setattr(module, "public_static_analysis", counted_analysis)
        monkeypatch.setattr(module, "source_bound_ir_view", counted_view)
    context, ir = _context_and_ir('window.q.push(function(){' + _CANARY + '});x.open("GET","/api/c")')
    results = list(EndpointDetector().match(ir, context))

    assert assumed(results) == [("/api/injected/canary", "POST")]
    assert calls == {"analysis": 1, "view": 1}
