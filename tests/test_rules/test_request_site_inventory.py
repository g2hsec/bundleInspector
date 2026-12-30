"""Syntax candidates must survive abstention without claiming a native request."""

import pytest

from bundleInspector.core.finding_semantics import (
    is_network_request_finding,
    is_replayable_http_finding,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.wpa_lane_support import authenticated


def findings(source):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial
    ctx = AnalysisContext(file_url="sites.js", file_hash="source", source_content=source)
    ir = build_ir(parsed.ast, ctx.file_url, ctx.file_hash)
    detector = EndpointDetector()
    return [detector.to_finding(r, ctx) for r in detector.match(ir, ctx)]


@pytest.mark.parametrize(("source", "url", "family"), [
    ('navigator.sendBeacon("/metrics", "body");', "/metrics", "beacon"),
    ('const url=`https://metrics-${region}.example.test/v1/events`;navigator.sendBeacon(url);', "https://metrics-${dynamic}.example.test/v1/events", "beacon"),
])
def test_supported_source_shapes_are_preserved_with_explicit_uncertainty(source, url, family):
    candidates = [row for row in findings(source) if row.value_type == "request_site_candidate"]
    row = next(row for row in candidates if row.metadata["request_family"] == family)
    assert row.extracted_value == url
    assert not is_network_request_finding(row)
    assert not is_replayable_http_finding(row)
    assert "request_contract" not in row.metadata
    assert row.meaning.kind == "request_site"
    assert "request_target_unresolved" in row.meaning.limitations


@pytest.mark.parametrize(("source", "url"), [
    ('$fetch(`/_i18n/${locale}/messages.json`);', "/_i18n/${...}/messages.json"),
    ('globalThis.$fetch("/api/items");', "/api/items"),
])
def test_an_unbound_dollar_fetch_is_a_request_under_named_assumptions(source, url):
    # Nuxt installs `$fetch` (an ofetch instance) as a global: with no in-file evidence against
    # it, the call is an assumed request, not an unverified candidate (see
    # test_ofetch_ky_request_findings.py for the client semantics).
    rows = [row for row in findings(source) if row.value_type in {"api_endpoint", "request_site_candidate"}]
    assert [(row.value_type, row.extracted_value) for row in rows] == [("api_endpoint", url)]
    row = rows[0]
    assert is_network_request_finding(row) and is_replayable_http_finding(row)
    assert row.metadata["provenance_assumptions"] == [
        "nuxt_global_fetch_is_ofetch", "external_code_preserves_network_globals",
    ]
    assert "provenance-assumed" in row.tags and row.confidence.value == "medium"
    assert row.metadata["request_contract"]["method"] == "GET"
    assert row.meaning.execution == "unverified"


@pytest.mark.parametrize("source", [
    'function custom(navigator){navigator.sendBeacon("/fake")}',
    'const navigator={sendBeacon(){}};navigator.sendBeacon("/fake");',
    'function $fetch(){};$fetch("/fake");',
    'const XMLHttpRequest=function(){};const xhr=new XMLHttpRequest();xhr.open("GET","/fake");',
    'const xhr=new XMLHttpRequest();xhr=custom; xhr.open("GET","/fake");',
    'const o={open(){}};o.open("GET","/fake");',
    'navigator.sendBeacon=custom;navigator.sendBeacon("/fake");',
    'window.navigator=custom;navigator.sendBeacon("/fake");',
    'navigator=custom;window.navigator.sendBeacon("/fake");',
    'window.$fetch=custom;$fetch("/fake");',
    'window.XMLHttpRequest=custom;const xhr=new XMLHttpRequest();xhr.open("GET","/fake");',
    'const xhr=new XMLHttpRequest();xhr.open=custom;xhr.open("GET","/fake");',
    'delete navigator.sendBeacon;navigator.sendBeacon("/fake");',
])
def test_known_custom_implementations_are_not_framework_candidates(source):
    assert not [row for row in findings(source) if row.value_type == "request_site_candidate"]


def test_native_xhr_keeps_primary_evidence_without_duplicate_candidate():
    rows = findings('const xhr=new XMLHttpRequest();xhr.open("POST","/known");xhr.send();')
    assert any(row.value_type == "api_endpoint" and row.extracted_value == "/known" for row in rows)
    assert not [row for row in rows if row.value_type == "request_site_candidate"]


def test_unrelated_member_write_does_not_erase_beacon_clue():
    rows = findings('window.unrelated=1;navigator.sendBeacon("/metrics");')
    assert any(row.value_type == "request_site_candidate" and row.extracted_value == "/metrics" for row in rows)


@pytest.mark.parametrize("setup", [
    'globalThis.$fetch||(globalThis.$fetch=factory.create({baseURL:"/"}));',
    'window.$fetch??(window.$fetch=factory.create({}));',
])
def test_guarded_framework_factory_keeps_source_request_candidate(setup):
    rows = findings(setup + '$fetch(`/_i18n/${locale}/messages.json`);')
    candidates = [row for row in rows if row.value_type == "request_site_candidate"]
    assert len(candidates) == 1
    assert candidates[0].extracted_value == "/_i18n/${dynamic}/messages.json"
    assert candidates[0].metadata["request_family"] == "ofetch"
    assert not is_network_request_finding(candidates[0])
    assert "request_contract" not in candidates[0].metadata


def test_native_xhr_after_an_ambient_call_is_a_request_under_the_external_code_assumption():
    # Only code outside this file could have replaced XMLHttpRequest: the site is a
    # request with that assumption stated, no longer an unverified candidate.
    source = 'document.createElement("iframe"); const xhr=new XMLHttpRequest(); xhr.open("POST","/guarded");xhr.send();'
    rows = [row for row in findings(source) if row.value_type in {"api_endpoint", "request_site_candidate"}]
    assert [(row.value_type, row.extracted_value, row.metadata["method"]) for row in rows] == [
        ("api_endpoint", "/guarded", "POST"),
    ]
    row = rows[0]
    assert "provenance-assumed" in row.tags and row.confidence.value == "medium"
    assert row.metadata["provenance_assumptions"] == ["external_code_preserves_network_globals"]
    assert row.metadata["request_contract"]["method"] == "POST"
    assert row.meaning.execution == "unverified"


def test_guarded_computed_global_default_retains_only_unverified_call_syntax():
    source = '''
    globalThis.$fetch||(globalThis.$fetch=factory.create({}));
    function tracker(options){const key=options.name??"dataLayer";
        function init(){window[key]=window[key]||[];}return init;}
    $fetch("/review");
    '''
    candidates = [row for row in findings(source) if row.value_type == "request_site_candidate"]
    assert len(candidates) == 1 and candidates[0].extracted_value == "/review"
    assert candidates[0].metadata["initialization_basis"] == "guarded_factory_syntax"
    assert candidates[0].meaning.execution == "unverified"
    assert "request_target_unresolved" in candidates[0].meaning.limitations


@pytest.mark.parametrize("setup", [
    'globalThis.$fetch||(globalThis.$fetch=custom);',
    'globalThis.$fetch&&(globalThis.$fetch=factory.create({}));',
    'globalThis.$fetch||(globalThis.$fetch=factory.create({}));globalThis.$fetch=custom;',
    'globalThis.$fetch||(globalThis.$fetch=factory.create({}));delete window.$fetch;',
])
def test_guarded_initialization_does_not_excuse_other_replacements(setup):
    # An explicit in-file replacement or removal of the client is a proven negative.
    assert not [row for row in findings(setup + '$fetch("/fake");')
                if row.value_type in {"request_site_candidate", "api_endpoint"}]


@pytest.mark.parametrize("setup", [
    'globalThis.$fetch||(globalThis.$fetch=factory.create({}));window[key]=custom;',
    'globalThis.$fetch||(globalThis.$fetch=factory.create({}));const key=config;window[key]=window[other]||[];',
    'globalThis.$fetch||(globalThis.$fetch=factory.create({}));window[getKey()]=window[getKey()]||[];',
    'globalThis.$fetch||(globalThis.$fetch=factory.create({}));let key=config;if(other)key=other;window[key]=window[key]||[];',
])
def test_computed_global_write_that_may_replace_the_client_keeps_an_unverified_candidate(setup):
    # A computed write may or may not target the client. The call is never promoted to
    # a request, but it is not erased either: it stays a candidate that names the doubt.
    rows = [row for row in findings(setup + '$fetch("/fake");')
            if row.value_type in {"request_site_candidate", "api_endpoint"}]
    assert [(row.value_type, row.extracted_value) for row in rows] == [("request_site_candidate", "/fake")]
    assert rows[0].metadata["projection_assumptions"] == ["callee_replacement_unverified"]
    assert "request_contract" not in rows[0].metadata
    assert not is_network_request_finding(rows[0]) and not is_replayable_http_finding(rows[0])


def test_changed_alias_does_not_claim_initializer_as_target():
    rows = findings('let url="/before";url=unknown;navigator.sendBeacon(url);')
    candidates = [row for row in rows if row.value_type == "request_site_candidate"]
    assert len(candidates) == 1 and candidates[0].extracted_value == "${dynamic}"


def test_authenticated_source_rejects_forged_ir_call():
    source = 'const ordinary="value";'
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "sites.js", "source")
    ir.raw_ast["body"] = parse_js('navigator.sendBeacon("/forged")').ast["body"]
    ctx = AnalysisContext(file_url="sites.js", file_hash="source", source_content=source)
    assert not [row for row in authenticated(EndpointDetector().match(ir, ctx), ctx.source_content) if row.value_type == "request_site_candidate"]


def test_interpreter_abstention_does_not_discard_source_sites(monkeypatch):
    from bundleInspector.rules.detectors.endpoints import _FlowExposureUnresolved

    def abstain(*args, **kwargs):
        raise _FlowExposureUnresolved()

    monkeypatch.setattr(EndpointDetector, "_build_http_provenance", abstain)
    rows = findings('const xhr=new XMLHttpRequest();xhr.open("POST","/guarded");')
    assert any(row.value_type == "request_site_candidate" and row.extracted_value == "/guarded" for row in rows)
    assert not [row for row in rows if row.value_type == "api_endpoint"]
