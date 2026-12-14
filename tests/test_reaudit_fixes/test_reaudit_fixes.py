"""Regression tests for the full-codebase re-audit fixes (BOM tolerance, recursion guards
on the other AST spines, ast_hash resume alignment, serial-analyze hardening).

Any token-like literals are fake sample values, not real secrets.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from tests.fixtures.wpa_lane_support import authenticated

BOM = "﻿"


def _endpoint_snapshot(src):
    r = parse_js(src)
    assert r.success
    ir = build_ir(r.ast, "f.js", "h")
    eng = RuleEngine(Config().rules)
    eng.register_defaults()
    ctx = AnalysisContext(file_url="f.js", file_hash="h", source_content=src)
    return (
        sorted(f.extracted_value for f in authenticated(eng.analyze(ir, ctx), ctx.source_content) if f.category.value == "endpoint"),
        ctx.metadata.get("analysis_incomplete", []),
    )


def _endpoints(src):
    return _endpoint_snapshot(src)[0]


def _endpoint_types(src):
    """Value types per endpoint-category value (request, literal clue, route, ...)."""
    r = parse_js(src)
    assert r.success
    ir = build_ir(r.ast, "f.js", "h")
    eng = RuleEngine(Config().rules)
    eng.register_defaults()
    ctx = AnalysisContext(file_url="f.js", file_hash="h", source_content=src)
    types = {}
    for f in authenticated(eng.analyze(ir, ctx), ctx.source_content):
        if f.category.value == "endpoint":
            types.setdefault(f.extracted_value, set()).add(f.value_type)
    return types


# ------------------------------------------------------------------ BOM tolerance

def test_config_from_file_tolerates_bom(tmp_path):
    cf = tmp_path / "c.json"
    cf.write_text(BOM + json.dumps({"crawler": {"max_depth": 2}}), encoding="utf-8")
    assert Config.from_file(cf).crawler.max_depth == 2  # no crash


def test_cookie_file_tolerates_bom(tmp_path):
    from bundleInspector.core.cookie_import import import_cookies_from_file

    ck = tmp_path / "ck.json"
    ck.write_text(BOM + json.dumps([{"name": "sid", "value": "abc", "domain": "x"}]), encoding="utf-8")
    assert import_cookies_from_file(ck).get("sid") == "abc"


def test_custom_rule_file_tolerates_bom(tmp_path):
    from bundleInspector.rules.custom import _load_rule_data

    rf = tmp_path / "r.json"
    rf.write_text(BOM + json.dumps({"rules": []}), encoding="utf-8")
    assert _load_rule_data(rf) == {"rules": []}


# ------------------------------------------------------------------ recursion guards (other spines)

def test_endpoints_deep_boolean_chain_keeps_endpoints():
    # _resolve_bool_expr previously bypassed the depth guard; a deep &&/||/! chain in a
    # request-contract context would RecursionError and drop the whole endpoint finding.
    chain = "&&".join(f"a{i}" for i in range(800))
    source = f'fetch("/api/orders",{{headers:{{x:{chain}}}}});fetch("/api/plain");'
    original_values, events = _endpoint_snapshot(source)
    # The call after the exhausted expression is never certified as a request, but its
    # target is not erased either: it stays visible as a literal clue.
    assert set(original_values) <= {"/api/orders", "/api/plain"}
    assert _endpoint_types(source)["/api/plain"] == {"api_path"}
    assert any(event.get("reason") in {
        "provenance_recursion_exhausted", "unsupported_expression_ast",
    } for event in events)
    assert not any(event.get("reason") == "rule_execution_error" for event in events)
    # Unvisited calls after the exhausted expression lack transport authority.
    # A completed prefix is still retained with the original deep input intact.
    vals = _endpoints('fetch("/api/plain");' + source)
    assert "/api/plain" in vals


def test_ir_builder_deep_ast_degrades_not_crashes():
    arr = "0"
    for _ in range(5000):
        arr = "[" + arr + "]"
    assert "/api/arr" in _endpoints(f'fetch("/api/arr");const z={arr};')


def test_endpoint_flow_graph_clone_is_iterative_and_preserves_identity():
    from bundleInspector.rules.detectors.endpoints import _clone_flow_graph

    class DictSubclass(dict):
        pass

    root = {}
    cursor = root
    for _ in range(5000):
        child = {}
        cursor["next"] = child
        cursor = child
    root["alias"] = root["next"]
    root["subclass"] = DictSubclass({"owner": root["next"]})
    cursor["root"] = root

    cloned = _clone_flow_graph(root)

    assert cloned is not root
    assert cloned["alias"] is cloned["next"]
    assert cloned["subclass"] is not root["subclass"]
    assert cloned["subclass"]["owner"] is cloned["next"]
    cursor = cloned
    for _ in range(5000):
        cursor = cursor["next"]
    assert cursor["root"] is cloned


def test_flow_state_builtin_prefilter_preserves_exact_and_cycle_authority():
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    assert EndpointDetector._flow_states_equal(
        [{"value": {"kind": "static_number", "value": 1}}],
        [{"value": {"kind": "static_number", "value": 1}}],
    )
    assert not EndpointDetector._flow_states_equal(
        [{"value": {"kind": "static_number", "value": True}}],
        [{"value": {"kind": "static_number", "value": 1}}],
    )
    assert not EndpointDetector._flow_states_equal(
        [{"value": ["same"]}],
        [{"value": ("same",)}],
    )

    left: list[object] = []
    right: list[object] = []
    left.append(left)
    right.append(right)
    assert EndpointDetector._flow_states_equal(left, right)

    class DictSubclass(dict):
        pass

    assert EndpointDetector._flow_states_equal(
        [{"value": DictSubclass({"kind": "unknown"})}],
        [{"value": DictSubclass({"kind": "unknown"})}],
    )


def test_endpoint_literal_only_static_freeze_skips_http_provenance(
    monkeypatch: pytest.MonkeyPatch,
):
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    def unexpected(*_args, **_kwargs):
        raise AssertionError("static freeze-only inventory must not start HTTP provenance")

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", unexpected)
    values = _endpoints(
        'const routes=[{path:"/app/routes/a",component:PageA}];'
        'const paths=Object.freeze({Audit:"/catalog/a",Billing:"/catalog/b"});'
    )

    assert {"/app/routes/a", "/catalog/a", "/catalog/b"} <= set(values)


@pytest.mark.parametrize(
    "source",
    [
        'const Object={freeze:fetch};Object.freeze({path:"/api/shadow"});',
        'Object.freeze=fetch;Object.freeze({path:"/api/assigned"});',
        "Object.freeze(makeRoutes());",
        "Object.freeze({path:globalThis.path});",
        'Object.freeze({[globalThis.key]:"/api/computed"});',
        'new WebSocket("wss://example.test");Object.freeze({path:"/api/socket"});',
    ],
)
def test_endpoint_static_freeze_skip_fails_closed_for_effectful_shapes(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
):
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    original = EndpointDetector._build_http_provenance
    calls = 0

    def observed(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        return original(self, *args, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", observed)
    _endpoints(source)

    assert calls == 1


def test_endpoint_static_freeze_skip_requires_complete_authority():
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    source = 'const paths=Object.freeze({Audit:"/catalog/a"});'
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "f.js", "h")
    detector = EndpointDetector()
    detector._node_cache = {}
    calls = tuple(ir.function_calls)

    assert not detector._http_provenance_can_skip_static_freeze(
        parsed.ast,
        calls,
        authority_valid=False,
        source_bound_partial=False,
    )
    assert not detector._http_provenance_can_skip_static_freeze(
        parsed.ast,
        calls,
        authority_valid=True,
        source_bound_partial=True,
    )


def test_endpoint_literal_const_arrays_skip_http_provenance(
    monkeypatch: pytest.MonkeyPatch,
):
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    def unexpected(*_args, **_kwargs):
        raise AssertionError("literal const arrays must not start HTTP provenance")

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", unexpected)

    assert _endpoints('const names=["zip","home"];const counts=[1,2,null];') == []


@pytest.mark.parametrize(
    "source",
    [
        'let names=["zip","home"];',
        "const names=[getName()];",
        "const names=[...other];",
        'const names=[,"home"];',
        "const names=[/zip/];",
        'const names=["zip"];fetch("/api/profile");',
        'const names={primary:"home"};',
        'const {names}={names:["home"]};',
    ],
)
def test_endpoint_literal_const_array_skip_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
):
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    original = EndpointDetector._build_http_provenance
    calls = 0

    def observed(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        return original(self, *args, **kwargs)

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", observed)
    # This pins the const-array skip only: the string-free walk skip (FIX-T D9-P3,
    # tests/test_rules/test_fixt_endpoint_walk_skip.py) legitimately applies to the
    # string-free sources here and is held off.
    monkeypatch.setattr(
        EndpointDetector, "_http_provenance_cannot_reach_a_request", lambda *_args: False
    )
    _endpoints(source)

    assert calls == 1


def test_endpoint_literal_const_array_skip_requires_complete_authority():
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    source = 'const names=["zip","home"];'
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "f.js", "h")
    calls = tuple(ir.function_calls)

    assert not EndpointDetector._http_provenance_can_skip_static_const_arrays(
        parsed.ast,
        calls,
        authority_valid=False,
        source_bound_partial=False,
    )
    assert not EndpointDetector._http_provenance_can_skip_static_const_arrays(
        parsed.ast,
        calls,
        authority_valid=True,
        source_bound_partial=True,
    )


def test_endpoint_http_provenance_coalesces_gc_and_restores_caller_state(
    monkeypatch: pytest.MonkeyPatch,
):
    import gc

    from bundleInspector.rules.detectors import endpoints as endpoint_module

    original = endpoint_module.EndpointDetector._build_http_provenance
    observed_gc_state: list[bool] = []

    def observed(self, *args, **kwargs):
        observed_gc_state.append(gc.isenabled())
        return original(self, *args, **kwargs)

    monkeypatch.setattr(
        endpoint_module.EndpointDetector,
        "_build_http_provenance",
        observed,
    )
    caller_enabled = gc.isenabled()
    try:
        gc.enable()
        assert "/api/gc-window" in _endpoints('fetch("/api/gc-window");')
        assert observed_gc_state == [True]
        assert gc.isenabled()

        with endpoint_module._coalesced_flow_gc():
            assert gc.isenabled()
            with endpoint_module._coalesced_flow_gc():
                assert gc.isenabled()
        assert gc.isenabled()

        gc.disable()
        with endpoint_module._coalesced_flow_gc():
            assert not gc.isenabled()
        assert not gc.isenabled()
    finally:
        if caller_enabled:
            gc.enable()
        else:
            gc.disable()


def test_endpoint_path_union_deduplicates_exact_static_numbers_without_graph_comparison(
    monkeypatch: pytest.MonkeyPatch,
):
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    detector = EndpointDetector()
    bindings = [
        detector._flow_binding(
            "static_number",
            state={"value": value},
            declared=True,
        )
        for value in range(32)
    ]
    duplicate = detector._flow_binding(
        "static_number",
        state={"value": 0},
        declared=True,
    )
    original = EndpointDetector._flow_states_equal
    comparisons = 0

    def observed(left, right):
        nonlocal comparisons
        comparisons += 1
        return original(left, right)

    monkeypatch.setattr(
        EndpointDetector,
        "_flow_states_equal",
        staticmethod(observed),
    )

    union = detector._flow_path_union((*bindings, duplicate))
    alternatives = detector._flow_path_alternatives(union)

    assert comparisons == 0
    assert union["kind"] == "path_union"
    assert union["state"]["truncated"] is False
    assert tuple(binding["state"]["value"] for binding in alternatives) == tuple(range(32))


def test_endpoint_dormant_capture_prunes_only_proven_sibling_functions(
    monkeypatch: pytest.MonkeyPatch,
):
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    source = "\n".join(
        f"function renderMaybe{index:03d}(n){{let value{index:03d};"
        f"for(let i=0;i<n;i++){{value{index:03d}=location.hash;}}"
        f"target.innerHTML=value{index:03d};}}"
        for index in range(8)
    )
    original = EndpointDetector._flow_dormant_capture_env
    observations: list[tuple[int, int]] = []
    checked_incomplete = False

    def observed(self, env, function_name):
        nonlocal checked_incomplete
        before = sum(
            binding.get("kind") == "legacy_function"
            for scope in env
            for binding in scope.values()
        )
        binding = self._flow_lookup(env, function_name)
        state = binding.get("state")
        assert isinstance(state, dict)
        if not checked_incomplete:
            checked_incomplete = True
            complete = state[self._FLOW_LEXICAL_CAPTURE_COMPLETE]
            state[self._FLOW_LEXICAL_CAPTURE_COMPLETE] = False
            try:
                assert original(self, env, function_name) is env
            finally:
                state[self._FLOW_LEXICAL_CAPTURE_COMPLETE] = complete
        projected = original(self, env, function_name)
        after = sum(
            candidate.get("kind") == "legacy_function"
            for scope in projected
            for candidate in scope.values()
        )
        observations.append((before, after))
        return projected

    monkeypatch.setattr(EndpointDetector, "_flow_dormant_capture_env", observed)
    # This checks capture pruning inside the ordinary interpreter. The separate
    # request-absence admission tests cover skipping HTTP work for this syntax.
    monkeypatch.setattr(
        EndpointDetector, "_http_provenance_has_no_request_syntax",
        lambda *_args, **_kwargs: False,
    )
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "f.js", "h")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    context = AnalysisContext(file_url="f.js", file_hash="h", source_content=source)

    findings = authenticated(engine.analyze(ir, context), context.source_content)

    assert len(findings) == 16
    # None of these nonrecursive bodies reads a sibling or its own function
    # binding. The projected environment can omit all eight function values.
    assert observations == [(8, 0)] * 8
    # `location.hash` is a page-location read the interpreter models as a known symbolic
    # string (modify_plan F03 §5.2), so it is no longer an unresolved ambient property read.
    assert context.metadata["analysis_incomplete"] == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": limit,
        "coverage_preserved": True,
    } for reason, limit in [
        ("implicit_coercion_unresolved", 0),
        ("provenance_budget_exhausted", 64), ("provenance_budget_exhausted", 32),
        ("member_update_semantics_unresolved", 0),
    ]]


def test_route_detector_deep_ast_does_not_wipe_file():
    src = 'const r=createBrowserRouter([' + ('{path:"/a",children:[' * 400) + \
          '{path:"/admin"}' + (']}' * 400) + ']);fetch("/api/route-normal");'
    values, events = _endpoint_snapshot(src)
    # The call after the truncated argument is not a request; its literal clue remains.
    assert values == ["/a", "/admin", "/api/route-normal"]
    assert _endpoint_types(src)["/api/route-normal"] == {"api_path"}
    # F02-1 records why the syntax index is missing; F02 §9.2 item 3 discloses the call read
    # past the truncated argument, which a partial view does not publish as a row.
    assert [event["reason"] for event in events] == [
        "partial_ast_authority", "unsupported_expression_ast",
        "partial_recovery_completion_budget_exhausted",
        "syntax_index_unavailable:partial_ast", "request_sites_unpublished",
    ]
    assert events[-1]["affected_count"] == 1
    assert events[-1]["sample_locations"] == [{"line": 1, "column": src.rindex("fetch(")}]
    # A truncated argument can conceal effects on the later transport. Keep
    # route inventory and completed calls without certifying that suffix.
    prefix = 'fetch("/api/route-normal");'
    before, before_events = _endpoint_snapshot(prefix + src)
    assert before == ["/a", "/admin", "/api/route-normal"]
    assert _endpoint_types(prefix + src)["/api/route-normal"] == {"api_endpoint"}
    # The same disclosure: only the unpublished site's column moves with the prefix.
    assert before_events[:-1] == events[:-1]
    assert before_events[-1] == {
        **events[-1], "sample_locations": [{"line": 1, "column": len(prefix) + src.rindex("fetch(")}],
    }


def test_iter_nodes_iterative_matches_recursive_order():
    # routes._iter_nodes and custom._iter_nodes were converted to iterative; order must match.
    from bundleInspector.rules.detectors.routes import RouteDetector

    def recursive(node):
        if not isinstance(node, dict):
            return
        yield id(node)
        for v in node.values():
            if isinstance(v, dict):
                yield from recursive(v)
            elif isinstance(v, list):
                for it in v:
                    if isinstance(it, dict):
                        yield from recursive(it)

    ast = parse_js('const a={b:[1,{c:2}],d:fetch("/x")};function f(){return g("/y");}').ast
    det = RouteDetector()
    assert [id(n) for n in det._iter_nodes(ast)] == list(recursive(ast))


# ------------------------------------------------------------------ ast_hash resume alignment

@pytest.mark.asyncio
async def test_local_ast_hash_matches_artifact_store_key(tmp_path):
    from bundleInspector.core.orchestrator import Orchestrator
    from bundleInspector.storage.models import JSAsset

    source = b'fetch("/x");const a={b:1};'
    result = parse_js(source.decode("utf-8"))
    assert result.success
    assert result.ast is not None
    canonical = json.dumps(
        result.ast,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    expected = hashlib.sha256(canonical).hexdigest()[:16]
    asset = JSAsset(url="file:///ast-hash.js", content=source, size=len(source))
    asset.compute_hash()
    orchestrator = Orchestrator(
        Config(cache_dir=tmp_path, job_id="ast-hash-contract")
    )

    assert await orchestrator._store_parse_result(asset, result) is True
    assert asset.ast_hash == expected
    assert orchestrator._artifact_store is not None
    assert (
        await orchestrator._artifact_store.get_ast(asset.content_hash, expected)
        == result.ast
    )
    # str(ast) hash must NOT equal the canonical persisted form (the old, broken key).
    assert hashlib.sha256(str(result.ast).encode()).hexdigest()[:16] != expected


# ------------------------------------------------------------------ max_concurrent clamp

def test_download_semaphore_clamped_to_at_least_one():
    import inspect

    from bundleInspector.core.orchestrator import Orchestrator
    src = inspect.getsource(Orchestrator._stage_download)
    assert "max(1, self.config.crawler.max_concurrent)" in src


# ------------------------------------------------------------------ serial analyze hardening

@pytest.mark.asyncio
async def test_serial_analyze_survives_enrichment_failure(monkeypatch, tmp_path):
    """A per-asset enrichment failure in the DEFAULT serial analyze path must neither drop
    that asset's findings nor abort the scan."""
    from bundleInspector.core.orchestrator import Orchestrator
    from bundleInspector.parser.js_parser import JSParser
    from bundleInspector.storage.models import JSAsset

    cfg = Config()
    cfg.cache_dir = tmp_path
    insp = Orchestrator(cfg)

    a1 = JSAsset(url="https://x/a.js", content=b'fetch("/api/one");')
    a1.compute_hash()
    a2 = JSAsset(url="https://x/b.js", content=b'fetch("/api/two");')
    a2.compute_hash()
    for a in (a1, a2):
        insp._parse_results[a.content_hash] = JSParser(tolerant=True).parse(a.content.decode())
        a.parse_success = True

    # Enrichment blows up for EVERY asset -> findings must still be preserved + scan continues.
    monkeypatch.setattr(insp, "_annotate_finding_metadata",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(insp, "_store_checkpoint", _noop_async)

    findings = await insp._stage_analyze([a1, a2])
    vals = {f.extracted_value for f in findings}
    assert "/api/one" in vals and "/api/two" in vals  # both survived despite enrichment failure


async def _noop_async(*args, **kwargs):
    return None
