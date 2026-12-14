"""Endpoint evidence lanes: uncertainty degrades evidence, it never erases a request site.

P1  proven negatives stay negative (lexical shadowing, explicit in-file replacement,
    proven or syntactically dead code).
P2  in-file ambiguity about the network callee keeps the site as an unverified candidate.
P3  uncertainty that only external code can cause publishes the request under the
    documented assumption that external code preserves the network globals.
P4  an analysis failure or budget never removes a request or a URL literal from all lanes.
"""

from __future__ import annotations

import pytest

from bundleInspector.core.finding_semantics import finding_meaning, is_replayable_http_finding
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import (
    ASSUMED_TAG,
    analyze,
    assumed,
    candidates,
    events,
    lane_a,
    literals,
    strict,
)

_WEBPACK5 = (
    '(self.webpackChunkacme=self.webpackChunkacme||[]).push([[399],{399:function(e,t,n){'
    'BODY}}]);'
)
_WEBPACK4 = '(window.webpackJsonp=window.webpackJsonp||[]).push([[3],{"x1":function(e,t,n){BODY}}]);'
_REFUND = 'fetch("/api/v1/billing/refund",{method:"POST"})'


# ---------------------------------------------------------------------------------------------
# P3: external-only uncertainty -> Lane A under the environment assumption
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        _WEBPACK5.replace("BODY", _REFUND),
        _WEBPACK4.replace("BODY", _REFUND),
        f"window.q.push(function(){{{_REFUND}}})",
        f"p.then(function(){{{_REFUND}}})",
        f"self.q=self.q||[];self.q.push([[1],{{1:function(e,t,n){{{_REFUND}}}}}])",
        f"console.log('boot');{_REFUND}",
        f"window.appState=1;{_REFUND}",
        f"module.exports={{refund:function(){{return {_REFUND}}}}}",
        f"el.addEventListener('click',function(){{{_REFUND}}})",
    ],
    ids=[
        "webpack5-chunk", "webpack4-jsonp", "global-queue-push", "then-callback",
        "self-queue-module-map", "ambient-read-first", "ambient-write-first", "commonjs-export",
        "listener-on-unknown-target",
    ],
)
def test_external_only_uncertainty_publishes_assumed_request(source: str) -> None:
    results, context = analyze(source)

    assert assumed(results) == [("/api/v1/billing/refund", "POST")]
    assert strict(results) == []
    assert candidates(results) == []
    # The literal is owned by the request; it is not repeated as a separate clue.
    assert literals(results) == []
    assert events(context), "the abstention itself stays recorded"
    assert all(event.get("coverage_preserved") is True for event in events(context))


def test_assumed_request_is_capped_labelled_and_keeps_a_contract() -> None:
    source = _WEBPACK5.replace(
        "BODY",
        'fetch("/api/v1/items/7",{method:"DELETE",headers:{"X-CSRF":"token"},'
        'body:JSON.stringify({reason:"dup"})})',
    )
    results, _ = analyze(source)

    (finding,) = [item for item in results if item.value_type == "api_endpoint"]
    assert finding.confidence == Confidence.MEDIUM
    assert ASSUMED_TAG in finding.tags
    assert finding.metadata["provenance_assumptions"] == ["external_code_preserves_network_globals"]
    assert finding.metadata["request_callee_basis"] == "native_global"
    contract = finding.metadata["request_contract"]
    assert contract["method"] == "DELETE"
    assert contract["headers"] == {"X-CSRF": "token"}
    assert contract["body"]["kind"] == "json" and contract["body"]["shape"] == {"reason": "string"}
    assert contract["confidence"] == "medium"
    assert any("external code preserves" in note for note in contract["notes"])


def test_authenticated_request_is_not_downgraded_to_the_assumed_lane() -> None:
    # No external effect precedes these calls: the proof lane owns them unchanged.
    results, context = analyze(
        'fetch("/api/direct");(function(){fetch("/api/iife",{method:"PUT"})})();'
        'unknownFn(function(){fetch("/api/callback")});'
    )

    assert strict(results) == [("/api/direct", "GET"), ("/api/iife", "PUT"), ("/api/callback", "GET")]
    assert assumed(results) == []
    assert all(item.confidence == Confidence.HIGH for item in results)
    assert events(context) == []


def test_xhr_and_socket_constructions_follow_the_same_policy() -> None:
    results, _ = analyze(
        "window.q.push(function(){"
        'var x=new XMLHttpRequest();x.open("POST","/api/x");x.send("a");'
        'var s=new WebSocket("wss://live.example.test/feed");'
        "})"
    )

    assert assumed(results) == [("/api/x", "POST"), ("wss://live.example.test/feed", "")]
    assert candidates(results) == []


def test_dormant_generator_is_an_entry_point_for_unknown_callers() -> None:
    results, _ = analyze('function* saga(){yield fetch("/api/saga",{method:"POST"})}')
    assert assumed(results) == [("/api/saga", "POST")]

    # Created here and never iterated: its body provably does not run in this file.
    results, _ = analyze('function* saga(){yield fetch("/api/saga")}saga();')
    assert lane_a(results) == [] and candidates(results) == []


# ---------------------------------------------------------------------------------------------
# P1: proven negatives stay negative, also inside an abandoned region
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        'function fetch(u){return cache[u]}fetch("/api/shadowed")',
        'var fetch=makeLocal();fetch("/api/shadowed")',
        '(function(fetch){fetch("/api/shadowed")})(stub)',
        'if(false){fetch("/api/shadowed")}',
        'if(!1){fetch("/api/shadowed")}',
        'false&&fetch("/api/shadowed")',
        '(function(){return;fetch("/api/shadowed")})()',
    ],
    ids=[
        "local-function", "local-variable", "parameter", "constant-false-branch",
        "minified-false-branch", "short-circuit", "after-return",
    ],
)
@pytest.mark.parametrize("wrapper", ["plain", "webpack5", "global-queue"])
def test_proven_negative_produces_no_request_in_any_lane(body: str, wrapper: str) -> None:
    source = {
        "plain": body,
        "webpack5": _WEBPACK5.replace("BODY", body),
        "global-queue": f"window.q.push(function(){{{body}}})",
    }[wrapper]
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results) == []


@pytest.mark.parametrize(
    "replacement",
    [
        "window.fetch=function(){return null};",
        "fetch=customTransport;",
        # A wrapper of the original (`wrap(globalThis.fetch)`) is P2, not a proven negative:
        # tests/test_rules/test_fixa_in_file_replacement.py (FIX-A R1-11).
        "globalThis.fetch=wrap(transport);",
        'Object.defineProperty(window,"fetch",{value:custom});',
        "Object.assign(self,{fetch:custom});",
        "var g=window;g.fetch=custom;",
        "delete window.fetch;",
    ],
)
def test_explicit_in_file_replacement_is_a_proven_negative(replacement: str) -> None:
    body = replacement + 'fetch("/api/replaced",{method:"POST"})'
    for source in (body, _WEBPACK5.replace("BODY", body)):
        results, _ = analyze(source)
        assert lane_a(results) == []
        assert candidates(results) == []


def test_missing_value_default_is_not_a_replacement() -> None:
    # A polyfill only fills an absent global; with the global present nothing is replaced.
    for guard in (
        "self.fetch||(self.fetch=polyfill);",
        "if(!window.fetch){window.fetch=polyfill}",
        'typeof fetch>"u"&&(window.fetch=polyfill);',
        "window.fetch=window.fetch||polyfill;",
    ):
        results, _ = analyze(_WEBPACK5.replace("BODY", guard + _REFUND))
        assert assumed(results) == [("/api/v1/billing/refund", "POST")], guard


def test_unrelated_property_named_like_the_transport_is_not_evidence() -> None:
    results, _ = analyze(
        _WEBPACK5.replace("BODY", "t.fetch=function(){};e.exports={fetch:t.fetch};" + _REFUND)
    )
    assert assumed(results) == [("/api/v1/billing/refund", "POST")]


# ---------------------------------------------------------------------------------------------
# P2: in-file ambiguity -> unverified candidate, never an endpoint
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "assumption"),
    [
        ("window[key]=handler;", "callee_replacement_unverified"),
        ("Object.defineProperty(globalThis,name,descriptor);", "callee_replacement_unverified"),
        ("Object.assign(window,overrides);", "callee_replacement_unverified"),
        ('patch(window,"fetch",wrapper);', "callee_replacement_unverified"),
        ("new Function(code)();", "callee_replacement_unverified"),
        ("eval(code);", "dynamic_scope_unverified"),
    ],
)
def test_in_file_ambiguity_keeps_an_unverified_candidate(prefix: str, assumption: str) -> None:
    results, context = analyze(prefix + _REFUND)

    assert lane_a(results) == []
    assert candidates(results) == [("/api/v1/billing/refund", "POST", "fetch")]
    (candidate,) = [item for item in results if item.value_type == "request_site_candidate"]
    assert assumption in candidate.metadata["projection_assumptions"]
    assert candidate.metadata["request_callee_basis"] == "native_global"
    finding = EndpointDetector().to_finding(candidate, context)
    meaning = finding_meaning(finding)
    assert (meaning.kind, meaning.basis, meaning.execution) == ("request_site", "syntax", "unverified")
    assert not is_replayable_http_finding(finding)


def test_with_scope_keeps_an_unverified_candidate() -> None:
    results, _ = analyze('with(scope){fetch("/api/with",{method:"PUT"})}')
    assert lane_a(results) == []
    assert candidates(results) == [("/api/with", "PUT", "fetch")]


# ---------------------------------------------------------------------------------------------
# P4: analysis failure degrades to candidates and literal clues
# ---------------------------------------------------------------------------------------------


def test_provenance_failure_keeps_candidates_and_literals(monkeypatch) -> None:
    def abstain(*args, **kwargs):
        raise endpoint_module._FlowExposureUnresolved()

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", abstain)
    results, context = analyze(
        'fetch("/api/known",{method:"POST"});const path="/api/v2/literal-only";'
        'function fetchShadow(fetch){fetch("/api/shadowed")}'
    )

    # Nothing is authenticated without provenance facts, so nothing is an endpoint.
    assert lane_a(results) == []
    assert candidates(results) == [("/api/known", "POST", "fetch")]
    assert ("api_path", "/api/v2/literal-only") in literals(results)
    assert any(event.get("reason") == "provenance_unavailable" for event in events(context))


def test_recursion_exhaustion_keeps_every_request_site(monkeypatch) -> None:
    original = EndpointDetector._flow_visit

    def exhausted(self, node, env, flow, *, depth, attached_labels=frozenset()):
        if depth == 0:
            raise RecursionError
        return original(self, node, env, flow, depth=depth, attached_labels=attached_labels)

    monkeypatch.setattr(EndpointDetector, "_flow_visit", exhausted)
    results, context = analyze('fetch("/api/one");var x=new XMLHttpRequest();x.open("PUT","/api/two")')

    assert assumed(results) == [("/api/one", "GET"), ("/api/two", "PUT")]
    assert {event["reason"] for event in events(context)} == {"provenance_recursion_exhausted"}


def test_walk_never_marks_unvisited_literals_dead_on_abstention() -> None:
    # The literal after the abandoned statement is neither a request nor dead.
    results, _ = analyze('window.state=1;var legacy="/api/v1/legacy/export";')
    assert literals(results) == [("api_path", "/api/v1/legacy/export")]


# ---------------------------------------------------------------------------------------------
# CMP-01: abstention events are analysis notes while the sites stay surfaced
# ---------------------------------------------------------------------------------------------


def test_abstention_events_are_flagged_coverage_preserved() -> None:
    _, context = analyze(_WEBPACK5.replace("BODY", _REFUND))

    recorded = events(context)
    assert {event["reason"] for event in recorded} >= {"ambient_property_write_unresolved"}
    assert all(event["coverage_preserved"] is True for event in recorded)
    assert all(event["component"] == "endpoint_detector" for event in recorded)


def test_item_dropping_caps_are_not_flagged(monkeypatch) -> None:
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_OCCURRENCES", 1)
    _, context = analyze('fetch("/api/a");fetch("/api/b");fetch("/api/c");')

    capped = [event for event in events(context) if event["reason"] == "http_occurrence_budget_exhausted"]
    assert capped and all("coverage_preserved" not in event for event in capped)


def test_flag_is_revoked_when_the_syntax_inventory_cannot_complete(monkeypatch) -> None:
    from bundleInspector.rules import request_sites

    def exhausted(self):
        raise request_sites.SyntaxBudgetExceeded("syntax_relation_work")

    monkeypatch.setattr(request_sites._Builder, "build", exhausted)
    source = 'fetch("/api/proven");' + _WEBPACK5.replace("BODY", _REFUND)
    results, context = analyze(source)

    # The bound never reaches the caller. Without an inventory the authenticated request
    # remains and the call the walk left unvisited is recovered from its own arguments
    # under the named assumption (F02 §9.2 item 1); the shortfall is recorded, and no
    # provenance event claims preserved coverage.
    assert strict(results) == [("/api/proven", "GET")]
    assert assumed(results) == [("/api/v1/billing/refund", "POST")] and candidates(results) == []
    (recovered,) = [item for item in results if ASSUMED_TAG in item.tags]
    assert recovered.metadata["analysis_assumptions"] == ["request_site_unverified"]
    recorded = events(context)
    assert [event["reason"] for event in recorded if event["component"] == "source_syntax"] == [
        "syntax_relation_work",
    ]
    provenance = [event for event in recorded if event["component"] == "endpoint_detector"]
    assert provenance and all("coverage_preserved" not in event for event in provenance)


def test_flag_is_revoked_for_an_incomplete_inventory(monkeypatch) -> None:
    from bundleInspector.rules import request_sites

    original = request_sites._Builder.build

    def incomplete(self):
        inventory = original(self)
        inventory.complete = False
        return inventory

    monkeypatch.setattr(request_sites._Builder, "build", incomplete)
    _, context = analyze(_WEBPACK5.replace("BODY", _REFUND))

    assert events(context)
    assert all("coverage_preserved" not in event for event in events(context))


# ---------------------------------------------------------------------------------------------
# An assumption never decides what is a secret, and never reads an unattributed tree
# ---------------------------------------------------------------------------------------------

_ENCODED_PATH = "L2FwaS9hZG1pbi1leHBvcnQ="


def _engine_findings(source: str):
    from bundleInspector.config import Config
    from bundleInspector.parser.ir_builder import build_ir
    from bundleInspector.parser.js_parser import parse_js
    from bundleInspector.rules.base import AnalysisContext
    from bundleInspector.rules.engine import RuleEngine

    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url="policy.js", file_hash="policy-hash", source_content=source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)


@pytest.mark.parametrize(
    ("source", "method"),
    [
        (f'window.boot=1;function send(v){{fetch(atob(v),{{method:"POST"}})}}send("{_ENCODED_PATH}");', "POST"),
        (
            'window.boot=1;const decode=window["atob"];function send(v){fetch(v,{method:"PUT"})}'
            f'send(decode("{_ENCODED_PATH}"));',
            "PUT",
        ),
        (f'window.boot=1;const u=atob("{_ENCODED_PATH}");new WebSocket(u);', "GET"),
    ],
    ids=["decode-in-target", "decode-at-the-caller", "socket-url"],
)
def test_target_less_request_stays_a_candidate_where_the_file_decodes_base64(source: str, method: str) -> None:
    # The occurrence classifier reads a target-less request as the consumer of an encoded
    # literal that reaches it. Only a proven request may do that, never an assumed one.
    results, _ = analyze(source)
    assert lane_a(results) == []
    assert [(value, verb) for value, verb, _ in candidates(results)] == [("${dynamic}", method)]

    findings = _engine_findings(source)
    assert [row.extracted_value for row in findings if row.value_type == "potential_secret"] == [_ENCODED_PATH]
    assert not [row for row in findings if row.value_type in {"api_endpoint", "websocket_url"}]


def test_target_less_request_without_any_decode_is_still_published_under_the_assumption() -> None:
    results, _ = analyze('window.boot=1;function send(v){fetch(decode(v),{method:"POST"})}send(payload);')
    assert assumed(results) == [("${dynamic}", "POST")]
    assert candidates(results) == []

    # A literal prefix makes the target more than a bare slot: it stays a request.
    results, _ = analyze('window.boot=1;function send(v){fetch("/api/items/"+atob(v),{method:"POST"})}send(x);')
    assert assumed(results) == [("/api/items/${...}", "POST")]


def test_tree_attributed_to_another_file_yields_no_reconstructed_request() -> None:
    from bundleInspector.parser.ir_builder import build_ir
    from bundleInspector.parser.js_parser import parse_js
    from bundleInspector.rules.base import AnalysisContext
    from bundleInspector.rules.request_sites import request_site_inventory

    source = 'window.boot=1;fetch("/api/"+"admin",{method:"DELETE"});navigator.sendBeacon("/beacon/"+"x");'
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "policy.js", "tree-hash")
    context = AnalysisContext(file_url="policy.js", file_hash="other-hash", source_content=source)
    results = list(EndpointDetector().match(ir, context))

    assert request_site_inventory(ir, context) is None
    assert lane_a(results) == [] and candidates(results) == []
    assert not any(value in {"/api/admin", "/beacon/x"} for _, value in literals(results))

    # The same tree under its own hash keeps both lanes.
    matching = AnalysisContext(file_url="policy.js", file_hash="tree-hash", source_content=source)
    results = list(EndpointDetector().match(ir, matching))
    assert assumed(results) == [("/api/admin", "DELETE")]
    assert [(value, verb) for value, verb, _ in candidates(results)] == [("/beacon/x", "POST")]


@pytest.mark.parametrize(
    "source",
    [
        f'window.boot=1;atob.call=()=>"/not-api";fetch(atob.call(null,"{_ENCODED_PATH}"));',
        'window.boot=1;atob.bind=()=>()=>"/not-api";const bound=atob.bind(null);'
        f'fetch(bound("{_ENCODED_PATH}"));',
        f'window.boot=1;const values=[atob("{_ENCODED_PATH}")];values[0]="/moved";fetch(values[0]);',
        f'window.boot=1;const box={{url:atob("{_ENCODED_PATH}")}};box.url=other;fetch(box.url);',
        f'window.boot=1;eval?.("var atob=value=>value");fetch(atob?.("{_ENCODED_PATH}"));',
        f'window.boot=1;window.atob=custom;fetch(`${{atob("{_ENCODED_PATH}")}}`);',
    ],
    ids=[
        "decoder-call-helper-assigned", "decoder-bind-helper-assigned", "stored-decode-overwritten",
        "stored-member-overwritten", "decoder-rebound-by-eval-text", "decoder-assigned",
    ],
)
def test_request_read_from_a_decode_the_file_replaces_is_published_in_no_lane(source: str) -> None:
    # The file itself replaces the decoder, or the storage of its result, that the whole
    # target is read from: an explicit in-file replacement of what is sent.
    results, _ = analyze(source)
    assert lane_a(results) == [] and candidates(results) == []
    assert not any(_ENCODED_PATH in value or "admin-export" in value for _, value in literals(results))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # The decoder is untouched: the unresolved target stays a candidate.
        (f'window.boot=1;fetch(atob(payload));atob("{_ENCODED_PATH}");', [("${dynamic}", "GET")]),
        # A missing-value default is a polyfill, not a replacement.
        ("window.boot=1;window.atob||(window.atob=polyfill);fetch(atob(payload));", [("${dynamic}", "GET")]),
        # The stored decode is never written.
        ("window.boot=1;const values=[atob(payload)];fetch(values[0]);", [("${dynamic}", "GET")]),
        # Another function is replaced, not the decoder the target uses.
        ("window.boot=1;btoa.call=()=>1;fetch(atob(payload));", [("${dynamic}", "GET")]),
        # A locally declared function named like the decoder is not the global decoder.
        (
            "window.boot=1;function make(atob){atob.call=()=>1;return fetch(atob.call(null,payload))}",
            [("${dynamic}", "GET")],
        ),
    ],
    ids=["untouched-decoder", "polyfill-default", "unwritten-storage", "other-function", "shadowed-name"],
)
def test_unreplaced_decode_target_stays_a_candidate(source: str, expected: list[tuple[str, str]]) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == []
    assert [(value, verb) for value, verb, _ in candidates(results)] == expected


def test_replaced_decode_does_not_hide_the_literal_part_of_a_target() -> None:
    # Only a target that is wholly read from the replaced decode is withheld.
    results, _ = analyze('window.boot=1;atob.call=()=>"/x";fetch("/api/items/"+atob.call(null,v),{method:"POST"});')
    assert assumed(results) == [("/api/items/${...}", "POST")]
