"""Pending loop headers retain one owned snapshot without changing path results."""

from __future__ import annotations

import hashlib
import sys
from collections import Counter
from dataclasses import asdict
from types import CodeType

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from tests.fixtures.wpa_lane_support import authenticated

# Full RuleResult and metadata goldens captured before this change, endpoint SHA256:
# 2ffcd52291d8f1614467bd8b47b08c733e4c493e2974fe14b411268e4183be54.
_CASES = (
    ("while-alias", "const cfg={url:'/api/old'};const alias=cfg;let i=0;while(i<2){alias.url='/api/new';fetch(cfg.url);i++}fetch(cfg.url);", "dd230667eec5b922be826afa45506dca4c7255bf5b30ce433b711a94359df094", 2),
    ("for-continue", "for(let i=0;i<3;i++){if(i===1)continue;fetch('/api/loop')}fetch('/api/after');", "b676785c1f39ba0dbadc0170cbf825a8c96367bf687276f11fdf8270c1f84022", 2),
    ("do-break", "let i=0;do{i++;fetch('/api/do');if(i===2)break}while(i<4);fetch('/api/after');", "d72b4f7afa19be3aed9113c264f833488e4668e32c63cf455eae372b614536d7", 2),
    ("labeled", "let i=0;outer:while(i<2){i++;for(let j=0;j<2;j++){if(j===0)continue outer;fetch('/api/dead')}}fetch('/api/after');", "e7591345edbbc241bcaafda30d4316baf5ca64c42872675cbe946215dad5d77b", 1),
    ("throw-catch", "let url='/api/old';try{for(let i=0;i<2;i++){if(i===1){url='/api/caught';throw 1}fetch(url)}}catch{fetch(url)}finally{fetch('/api/final')}", "798fadc16b61ad8cb962537f11ee1a7d99988681e2beef6d3998a3663993a275", 3),
    ("xhr-publication", "const xhr=new XMLHttpRequest();xhr.open('POST','/api/xhr');let i=0;while(i<2){xhr.setRequestHeader('X-Loop','yes');i++}xhr.send('sent=1');", "178a108da4e4366a373d77942d03af0606b6cbe05b20f5a7591e7af5141d5dc3", 1),
    ("conditional-path", "let i=0;let url='/api/old';while(i<2){url=globalThis.flag?'/api/one':'/api/two';fetch(url);i++}fetch(url);", "1efdbe11ced6fa1d187128ddee28ec313407962e0c72d151476bd71a74a1cbfa", 5),
    ("test-throw", "function test(i){if(i===1)throw 1;return true}try{for(let i=0;test(i);i++){fetch('/api/body')}}catch{fetch('/api/caught')}", "19c7d776ee576d31b10cbd8927493c91cb6de9b17851bc3e02ff0370e2070f8e", 2),
)


def _snapshot(source):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    source_url = "file:///loop-header-copy.js"
    digest = hashlib.sha256(source.encode()).hexdigest()
    context = AnalysisContext(source_url, digest, source)
    rows = [
        asdict(row)
        for row in authenticated(module.EndpointDetector().match(
            build_ir(parsed.ast, source_url, digest), context,
        ), context.source_content)
    ]
    return {"rows": rows, "metadata": context.metadata}


def _environment():
    state = {"value": "original"}
    state["self"] = state
    binding = {"kind": "static_object", "state": state, "declared": True}
    return [{"left": binding, "right": binding, "inert": {"kind": "unknown"}}]


def _exercise_loop(monkeypatch, detector, env, *, branches=1):
    """Produce one controlled backedge, then break; retain native bounding/cloning."""
    body_calls = []

    def body(_node, owned_env, _flow, *, depth):
        body_calls.append(owned_env)
        if len(body_calls) > 1:
            return module._FlowStatementEvaluation((
                module._FlowStatementExit(module._FlowCompletion("break"), owned_env),
            ))
        exits = []
        for index in range(branches):
            branch = detector._flow_clone_env(owned_env)
            branch[0]["iteration"] = {
                "kind": "static_number", "state": {"value": index + 1},
            }
            exits.append(module._FlowStatementExit(module._FLOW_NORMAL, branch))
        return module._FlowStatementEvaluation(tuple(exits))

    monkeypatch.setattr(detector, "_flow_visit_result", body)
    clone_code = detector._flow_clone_env.__func__.__code__
    loop_code = module.EndpointDetector._flow_bounded_tested_loop_exits.__code__
    generator_code = next(
        item for item in loop_code.co_consts
        if isinstance(item, CodeType) and item.co_name == "<genexpr>"
        and "_FlowStatementExit" in item.co_names
    )
    counts = Counter()
    previous = sys.getprofile()

    def profile(frame, event, _arg):
        if event == "call" and frame.f_code is clone_code and frame.f_back is not None:
            if frame.f_back.f_code is generator_code:
                counts["pending_header_clone"] += 1

    sys.setprofile(profile)
    try:
        result = detector._flow_bounded_tested_loop_exits(
            [env], {}, None, {}, depth=0, attached_labels=frozenset(), body_first=True,
        )
    finally:
        sys.setprofile(previous)
    return result, counts, body_calls


def test_single_pending_header_omits_only_unused_prebound_clone(monkeypatch):
    detector = module.EndpointDetector()
    source = _environment()
    result, counts, bodies = _exercise_loop(monkeypatch, detector, source)
    assert counts == {}
    exits, body_reachable, test_reachable, update_reachable = result
    assert (body_reachable, test_reachable, update_reachable) == (True, True, False)
    assert len(exits) == 1 and exits[0].completion == module._FLOW_NORMAL
    binding = exits[0].env[0]["left"]
    assert binding is exits[0].env[0]["right"]
    assert binding is not source[0]["left"]
    assert binding is not bodies[-1][0]["left"]
    assert binding["state"]["self"] is binding["state"]
    binding["state"]["value"] = "changed"
    assert source[0]["left"]["state"]["value"] == "original"
    assert bodies[-1][0]["left"]["state"]["value"] == "original"
    assert "inert" in source[0] and "inert" not in exits[0].env[0]


def test_multiple_pending_headers_keep_original_prebound_clones(monkeypatch):
    _result, counts, bodies = _exercise_loop(
        monkeypatch, module.EndpointDetector(), _environment(), branches=2,
    )
    # Two pending paths after the first body, then one path after the first break.
    assert counts == {"pending_header_clone": 2}
    assert len(bodies) == 3


@pytest.mark.parametrize(
    "method_name",
    ["_flow_clone_env", "_flow_sync_browser_global_aliases", "_flow_bound_statement_exits"],
)
@pytest.mark.parametrize("placement", ["instance", "class", "subclass"])
def test_custom_method_seams_keep_prebound_snapshot(monkeypatch, method_name, placement):
    native = getattr(module.EndpointDetector, method_name)
    observations = []

    def replacement(self, *args, **kwargs):
        observations.append(1)
        return native(self, *args, **kwargs)

    if placement == "subclass":
        detector_type = type("ObservedDetector", (module.EndpointDetector,), {method_name: replacement})
        detector = detector_type()
    else:
        detector = module.EndpointDetector()
        if placement == "instance":
            monkeypatch.setattr(detector, method_name, replacement.__get__(detector))
        else:
            monkeypatch.setattr(module.EndpointDetector, method_name, replacement)
    _result, counts, _bodies = _exercise_loop(monkeypatch, detector, _environment())
    assert counts == {"pending_header_clone": 1}
    assert observations


def test_custom_module_clone_keeps_prebound_snapshot(monkeypatch):
    native = module._clone_flow_graph
    monkeypatch.setattr(module, "_clone_flow_graph", lambda value: native(value))
    _result, counts, _bodies = _exercise_loop(
        monkeypatch, module.EndpointDetector(), _environment(),
    )
    assert counts == {"pending_header_clone": 1}


@pytest.mark.parametrize("placement", ["class", "subclass", "instance-callable"])
def test_custom_bounder_access_keeps_original_observations(monkeypatch, placement):
    native = module.EndpointDetector._flow_bound_statement_exits
    events = []

    def observed(self):
        events.append("bound.get")
        return native.__get__(self)

    if placement == "subclass":
        detector_type = type(
            "ObservedDetector", (module.EndpointDetector,),
            {"_flow_bound_statement_exits": property(observed)},
        )
        detector = detector_type()
    else:
        detector = module.EndpointDetector()
        if placement == "class":
            monkeypatch.setattr(module.EndpointDetector, "_flow_bound_statement_exits", property(observed))
        else:
            class Bound:
                def __getattribute__(self, name):
                    if name == "__func__":
                        events.append("bound.func")
                    return object.__getattribute__(self, name)

                def __call__(self, *args, **kwargs):
                    return native(detector, *args, **kwargs)

            monkeypatch.setattr(detector, "_flow_bound_statement_exits", Bound())
    _result, counts, _bodies = _exercise_loop(monkeypatch, detector, _environment())
    assert counts == {"pending_header_clone": 1}
    assert events == ([] if placement == "instance-callable" else ["bound.get", "bound.get"])


@pytest.mark.parametrize("custom", ["key", "leaf"])
def test_custom_graph_hooks_keep_prebound_observations(monkeypatch, custom):
    events = []

    class Key(str):
        def __hash__(self):
            events.append("hash")
            return super().__hash__()

    class Leaf:
        @property
        def __class__(self):
            events.append("class")
            return Leaf

    source = _environment()
    source[0]["left"]["state"][Key("key") if custom == "key" else "key"] = (
        Leaf() if custom == "leaf" else 1
    )
    expected_detector = module.EndpointDetector()
    native_bound = expected_detector._flow_bound_statement_exits
    monkeypatch.setattr(
        expected_detector, "_flow_bound_statement_exits",
        lambda *args, **kwargs: native_bound(*args, **kwargs),
    )
    events.clear()
    _exercise_loop(monkeypatch, expected_detector, source)
    expected_events = list(events)
    events.clear()
    _result, counts, _bodies = _exercise_loop(
        monkeypatch, module.EndpointDetector(), source,
    )
    assert counts == {"pending_header_clone": 1}
    assert events == expected_events


@pytest.mark.parametrize("_name,source,_historical_hash,expected_count", _CASES, ids=[row[0] for row in _CASES])
def test_complete_rule_results_match_two_pass_copy(monkeypatch, _name, source, _historical_hash, expected_count):
    optimized = _snapshot(source)
    native = module.EndpointDetector._flow_bound_statement_exits

    def bound(self, *args, **kwargs):
        return native(self, *args, **kwargs)

    monkeypatch.setattr(module.EndpointDetector, "_flow_bound_statement_exits", bound)
    assert optimized == _snapshot(source)
    if _name == "conditional-path":
        # An opaque host getter can replace fetch before either loop invocation.
        assert {(row["value_type"], row["extracted_value"]) for row in optimized["rows"]} == {
            ("api_path", "/api/old"), ("api_path", "/api/one"), ("api_path", "/api/two"),
        }
        assert {event["reason"] for event in optimized["metadata"]["analysis_incomplete"]} == {
            "ambient_property_read_unresolved",
        }
    else:
        assert len(optimized["rows"]) == expected_count
        assert not optimized["metadata"].get("analysis_incomplete")
