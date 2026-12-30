"""A single-path join needs one owned snapshot and unchanged publication."""

from __future__ import annotations

import hashlib
import sys
from collections import Counter
from dataclasses import asdict

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as module
from tests.fixtures.wpa_lane_support import authenticated


def _environment():
    state = {"value": "original"}
    state["self"] = state
    binding = {"kind": "static_object", "state": state, "declared": True}
    authority = {"kind": "global_object", "state": {"fetch": "native"}}
    stale = {"kind": "global_object", "state": {"fetch": "stale"}}
    scope = {
        "left": binding,
        "right": binding,
        "inert": {"kind": "unknown"},
        "declared": {"kind": "unknown", "declared": True},
        "was_http": {"kind": "unknown", "was_http": True},
        module.EndpointDetector._FLOW_BROWSER_GLOBAL_SLOT: authority,
        "windowAlias": stale,
    }
    state["frame"] = scope
    return [scope, {"nestedAlias": binding, "globalAlias": stale}]


def _topology(root):
    """Retain key order, cycle topology and scalar values without recursive equality."""
    pending, indices, rows = [root], {id(root): 0}, []
    for node in pending:
        edges = []
        for key, value in (node.items() if type(node) is dict else enumerate(node)):
            if type(value) in (dict, list):
                index = indices.get(id(value))
                if index is None:
                    index = len(pending)
                    indices[id(value)] = index
                    pending.append(value)
                edges.append((key, "ref", index))
            else:
                edges.append((key, type(value), value))
        rows.append((type(node), edges))
    return rows


def _profile_join(detector, target, exits, **kwargs):
    calls = Counter()
    clone_code = module._clone_flow_graph.__code__
    env_clone_code = module.EndpointDetector._flow_clone_env.__code__
    previous = sys.getprofile()

    def profile(frame, event, arg):
        if (
            event == "call" and frame.f_code is clone_code
            and frame.f_back is not None and frame.f_back.f_code is env_clone_code
        ):
            calls["graph_clone"] += 1

    sys.setprofile(profile)
    try:
        detector._flow_join_many_envs(target, exits, **kwargs)
    finally:
        sys.setprofile(previous)
    return calls


@pytest.mark.parametrize("self_target", [False, True], ids=["separate-target", "self-target"])
def test_single_exit_uses_one_owned_graph_clone(self_target):
    detector = module.EndpointDetector()
    source = _environment()
    before = _topology(source)
    target = source if self_target else [{"old": {"kind": "unknown"}}, {}, {"drop": {}}]
    original_binding = source[0]["left"]

    calls = _profile_join(detector, target, [source], publish_xhr=False)

    assert calls == {"graph_clone": 1}
    assert "inert" not in target[0]
    assert "declared" in target[0] and "was_http" in target[0]
    assert target[0]["left"] is target[0]["right"] is target[1]["nestedAlias"]
    assert target[0]["left"] is not original_binding
    state = target[0]["left"]["state"]
    assert state["self"] is state
    authority = target[0][detector._FLOW_BROWSER_GLOBAL_SLOT]["state"]
    assert target[0]["windowAlias"]["state"] is authority
    assert target[1]["globalAlias"]["state"] is authority
    if not self_target:
        assert target[2] == {}
        assert _topology(source) == before
    state["value"] = "changed"
    assert original_binding["state"]["value"] == "original"


def test_native_normalization_is_idempotent_for_aliases_cycles_and_global_state():
    detector = module.EndpointDetector()
    source = _environment()
    once = detector._flow_clone_env(source)
    twice = detector._flow_clone_env(once)
    assert _topology(once) == _topology(twice)
    assert once[0]["left"] is not twice[0]["left"]
    assert source[0]["windowAlias"]["state"] == {"fetch": "stale"}


@pytest.mark.parametrize("publish", [False, True])
def test_single_exit_preserves_exact_xhr_publication(publish):
    detector = module.EndpointDetector()
    slot = detector._FLOW_XHR_OCCURRENCE_SLOT
    request = {
        slot: 1, "kind": "xhr", "provenance": "xhr_allocation", "url": "/api/join",
        "method": "POST", "base_url": "", "base_headers": {},
        "extra_headers": {"X-Live": "yes"}, "body_node": None, "notes": [],
    }
    canonical = {**request, "extra_headers": {"X-Sent": "before"}}
    detector._flow_xhr_occurrence_records = {1: canonical}
    xhr = {"kind": "xhr", "state": {"active_request": request}}
    source, target = [{"xhr": xhr, "alias": xhr}], [{}]

    assert _profile_join(detector, target, [source], publish_xhr=publish) == {"graph_clone": 1}
    assert canonical["extra_headers"] == ({"X-Live": "yes"} if publish else {"X-Sent": "before"})
    target[0]["xhr"]["state"]["active_request"]["extra_headers"]["X-Later"] = "local"
    assert "X-Later" not in canonical["extra_headers"]
    assert "X-Later" not in request["extra_headers"]


@pytest.mark.parametrize("method_name", ["_flow_clone_env", "_flow_sync_browser_global_aliases"])
@pytest.mark.parametrize("placement", ["instance", "class", "subclass"])
def test_removed_call_dependencies_keep_override_observations(monkeypatch, method_name, placement):
    native = getattr(module.EndpointDetector, method_name)
    calls = []

    def replacement(self, value):
        calls.append(value)
        result = native(self, value)
        scope = (result if method_name == "_flow_clone_env" else value)[0]
        scope["observations"] = {"kind": "static_number", "state": {"value": len(calls)}}
        return result

    if placement == "subclass":
        detector_type = type("ObservedDetector", (module.EndpointDetector,), {method_name: replacement})
        detector = detector_type()
    else:
        detector = module.EndpointDetector()
        if placement == "instance":
            monkeypatch.setattr(detector, method_name, replacement.__get__(detector))
        else:
            monkeypatch.setattr(module.EndpointDetector, method_name, replacement)
    target = [{}]
    detector._flow_join_many_envs(target, [[{"value": {"kind": "static_string"}}]], publish_xhr=False)
    assert len(calls) == 2
    assert target[0]["observations"]["state"]["value"] == 2


def test_module_clone_override_keeps_both_passes(monkeypatch):
    native = module._clone_flow_graph
    calls = []

    def clone(value):
        calls.append(value)
        return native(value)

    monkeypatch.setattr(module, "_clone_flow_graph", clone)
    target = [{}]
    module.EndpointDetector()._flow_join_many_envs(target, [[{"value": {"kind": "static_string"}}]], publish_xhr=False)
    assert len(calls) == 2


def test_unchanged_join_and_xhr_overrides_keep_original_call_counts(monkeypatch):
    detector = module.EndpointDetector()
    joins, publications = [], []
    native_join = detector._flow_join_envs_with_memo

    def join(*args, **kwargs):
        joins.append(1)
        return native_join(*args, **kwargs)

    monkeypatch.setattr(detector, "_flow_join_envs_with_memo", join)
    monkeypatch.setattr(detector, "_flow_sync_xhr_env", lambda env: publications.append(env))
    source = [{"value": {"kind": "static_string", "state": {"value": "one"}}}]
    target = [{}]
    assert _profile_join(detector, target, [source]) == {"graph_clone": 1}
    assert joins == [] and publications == [target]
    detector._flow_join_many_envs(target, [source, source, source])
    assert len(joins) == 2 and publications == [target, target]


@pytest.mark.parametrize("custom", ["key", "leaf"])
def test_custom_graph_hooks_keep_both_clone_passes(custom):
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

    state = {Key("key") if custom == "key" else "key": Leaf() if custom == "leaf" else 1}
    source = [{"value": {"kind": "static_object", "state": state}}]
    detector = module.EndpointDetector()
    events.clear()
    expected = detector._flow_clone_env(detector._flow_clone_env(source))
    expected_events = list(events)
    events.clear()
    target = [{}]

    assert _profile_join(detector, target, [source], publish_xhr=False) == {"graph_clone": 2}
    assert events == expected_events
    assert _topology(target) == _topology(expected)


def test_empty_and_multiple_exit_paths_are_unchanged(monkeypatch):
    detector = module.EndpointDetector()
    target = [{"keep": {"kind": "static_string"}}]
    assert _profile_join(detector, target, [], publish_xhr=False) == {}
    assert "keep" in target[0]
    native = detector._flow_clone_env
    calls = []

    def clone(value):
        calls.append(value)
        return native(value)

    monkeypatch.setattr(detector, "_flow_clone_env", clone)
    sources = [[{"value": {"kind": "static_string", "state": {"value": value}}}] for value in ("one", "two")]
    detector._flow_join_many_envs(target, sources, publish_xhr=False)
    assert len(calls) == 2


@pytest.mark.parametrize("location", ["root", "scope", "binding"])
def test_custom_input_containers_keep_original_normalization_passes(location):
    events = []

    class Root(list):
        def __iter__(self):
            events.append("root.iter")
            return super().__iter__()

    class Scope(dict):
        def items(self):
            events.append("scope.items")
            return super().items()

    class Binding(dict):
        def items(self):
            events.append("binding.items")
            # The first filter sees a static value; cloning publishes an inert
            # binding, so the ordinary second filter must still remove it.
            return {"kind": "unknown"}.items()

    binding = {"kind": "static_string"}
    source = [{"value": binding}]
    if location == "root":
        source = Root(source)
    elif location == "scope":
        source[0] = Scope(source[0])
    else:
        source[0]["value"] = Binding(binding)
    detector = module.EndpointDetector()
    expected = detector._flow_clone_env(detector._flow_clone_env(source))
    expected_events = list(events)
    events.clear()
    target = [{}]

    assert _profile_join(detector, target, [source], publish_xhr=False) == {"graph_clone": 2}
    assert events == expected_events
    assert _topology(target) == _topology(expected)
    if location == "binding":
        assert target == [{}]


def test_custom_exit_sequence_keeps_original_reads_and_multi_exit_clone():
    events = []

    class Exits(list):
        def __len__(self):
            events.append("length")
            # Truthy, but deliberately not an admission proof for a single exit.
            return 1

        def __getitem__(self, key):
            events.append("slice" if type(key) is slice else "index")
            return super().__getitem__(key)

    first = [{"value": {"kind": "static_string", "state": {"value": "one"}}}]
    second = [{"value": {"kind": "static_string", "state": {"value": "two"}}}]
    detector = module.EndpointDetector()
    expected = [{}]
    detector._flow_join_many_envs(expected, [first, second], publish_xhr=False)
    target = [{}]

    assert _profile_join(detector, target, Exits([first, second]), publish_xhr=False) == {"graph_clone": 2}
    assert events == ["length", "index", "slice"]
    assert _topology(target) == _topology(expected)


# Full RuleResult plus metadata goldens captured before this change, endpoint SHA256:
# 71137c91195b448ee68e5ef52edbd3022cc15849d1fba2025ed6157bcfe40da8.
_GOLDENS = (
    ("nested-helper", "const cfg={method:'POST',headers:{'X-Mode':'one'}};function send(url,opts){fetch(url,opts)}function forward(url){return send(url,cfg)}forward('/api/helper');", "61d01bc37456b39294108ab8b15480e072520adecf7aa93c8bbc2f5a6970418f", 1),
    ("array-mutation", "const urls=['/api/old','/api/tail'];const alias=urls;function change(){alias[0]='/api/new'}change();fetch(urls[0]);fetch(urls[1]);", "12a77a996eb0209ce064e1fadcc9f38cf1c71467e20df97f40bfe3f2a3bde0c9", 3),
    ("browser-global-alias", "const root=window;root.fetch=(url)=>{globalThis.saved=url};globalThis.fetch('/api/custom');", "90d01ecaa6893b635271ec4dbf5a2b9a955714e6011bfbe4c6d29192b8c5334e", 1),
    ("browser-global-taint", "const root=window;root.atob=(value)=>value;fetch(atob('L2FwaS9qb2lu'));", "22ae1df38749cccf0bd36751a76e557665409bf20e0c98d49d163e9c0af5848d", 1),
    ("exception-order", "let url='/api/old';function fail(){url='/api/new';throw 1}try{fail();fetch('/api/dead')}catch{fetch(url)}finally{fetch('/api/final')};", "bda4dacacd2f382246ccfcc1cc2f2732fc05987438b5eeebc006210dfeefc813", 3),
    ("xhr-publication", "const xhr=new XMLHttpRequest();const alias=xhr;xhr.open('POST','/api/xhr');alias.setRequestHeader('X-Join','yes');xhr.send('sent=1');const done=1;", "a368ed78dbbfe6f16432cb57512e647a128fde220aa18a4b67fa70c18211c51a", 1),
    ("getter-order", "let url='/api/old';const config={get method(){url='/api/new';return 'POST'}};fetch(url,config);fetch(url);", "e763aff93538892d50b541de2273c54aa850d38b50934a1438a602f19d0de909", 3),
    ("conditional-helper", "function local(url){fetch('/api/local')}const send=globalThis.flag?fetch:local;send('/api/conditional');fetch('/api/after');", "f6b5b51db8da11d9ad5996187d1a0606f2e4786788529ae2a0da76d2909c921d", 1),
)


def _snapshot(source):
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    source_url = "file:///single-exit-join.js"
    digest = hashlib.sha256(source.encode()).hexdigest()
    context = AnalysisContext(source_url, digest, source)
    rows = [asdict(row) for row in authenticated(module.EndpointDetector().match(build_ir(parsed.ast, source_url, digest), context), context.source_content)]
    return {"rows": rows, "metadata": context.metadata}


@pytest.mark.parametrize("_name,source,_historical_hash,expected_count", _GOLDENS, ids=[row[0] for row in _GOLDENS])
def test_complete_rule_results_match_two_pass_copy(monkeypatch, _name, source, _historical_hash, expected_count):
    optimized = _snapshot(source)
    native = module._clone_flow_graph
    monkeypatch.setattr(module, "_clone_flow_graph", lambda value: native(value))
    assert optimized == _snapshot(source)
    assert len(optimized["rows"]) == expected_count
    if _name == "browser-global-taint":
        # The replacement is an exact identity function, so its result remains
        # encoded. It has no authority to publish a native decoded value.
        assert [(row["value_type"], row["extracted_value"]) for row in optimized["rows"]] == [
            ("api_endpoint", "L2FwaS9qb2lu"),
        ]
    if _name == "conditional-helper":
        # The external flag Get can replace the later global fetch, so neither direct
        # fetch call is authenticated. Both are published under the external-code
        # assumption (pinned in the assumed-lane record, compared for both copies by
        # `authenticated`); the conditional alias may call either function, so its call is an
        # unverified request site.
        assert [(row["value_type"], row["extracted_value"]) for row in optimized["rows"]] == [
            ("request_site_candidate", "/api/conditional"),
        ]
        assert "ambient_property_read_unresolved" in {
            event["reason"] for event in optimized["metadata"]["analysis_incomplete"]
        }
