"""axios base URLs and default headers: what a request joins, and what is not known of it.

The rules were read from axios 0.27.2, 1.6.0 and 1.13.2: `baseURL` of the call's config, else of the
instance (`mergeConfig`), goes before every target that is not absolute (`buildFullPath`), and the
members of `headers.common` and of the method's group are sent with the other headers (`Axios.request`).
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.request_urls import absolutize_findings, user_base_pages
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.client_urls import axios_joins_base
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.request_reconstruction import AXIOS_HEADER_ASSUMPTION
from bundleInspector.storage.models import Finding
from tests.test_correlator.test_member_path_linker import PAGE, A, B, _reconstruction, _Run
from tests.test_correlator.test_member_path_linker import _request as _linked_request

# The page every request is completed for.
_USER_PAGE = "https://app.test/"


def _requests(source: str) -> list[Finding]:
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="a.js", file_hash="h", source_content=source)
    findings = engine.analyze(build_ir(parsed.ast, "a.js", "h"), context)
    absolutize_findings(findings, user_base_pages(_USER_PAGE))
    return [finding for finding in findings if "request_reconstruction" in finding.metadata]


def _request(source: str) -> tuple[Finding, dict[str, Any]]:
    (finding,) = _requests(source)
    return finding, finding.metadata["request_reconstruction"]


def _absolute(request: dict[str, Any]) -> list[str]:
    return [item["url"] for item in request["url"]["absolute"]]


def _headers(request: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [(item["name"], item["value"], item["source"]) for item in request["headers"]]


@pytest.mark.parametrize("target, joined", [
    ("/x", True), ("x", True), ("./x", True), ("?q=1", True), ("a:b", True),
    ("//cdn.example/x", False), ("https://b.example/x", False), ("ws://b.example", False),
    ("${dynamic}/x", False), ("", False),
])
def test_the_join_rule_matches_axios(target: str, joined: bool) -> None:
    assert axios_joins_base(target) is joined


@pytest.mark.parametrize("source, extracted, template, reason", [
    ('const api=axios.create({baseURL:process.env.API}); api.get("/x");',
     "/x", "{{process.env.API}}/x", "environment_value"),
    ('import axios from "axios"; const api=axios.create({baseURL:`${host()}/api/`}); api.get("/x");',
     "${...}/api/x", "{{expr#1}}/api/x", "call_result"),
    ('const h=q(); const api=axios.create({baseURL:h+"/api"}); api.get("x");',
     "${dynamic}/api/x", "{{h}}/api/x", "call_result"),
    ('const h=q(); axios.get("/x",{baseURL:h});', "/x", "{{h}}/x", "call_result"),
    ('axios({url:"/x",baseURL:host()});', "/x", "{{expr#1}}/x", "call_result"),
    ('axios.defaults.baseURL=env(); axios.get("/x");', "/x", "{{expr#1}}/x", "call_result"),
    ('const api=axios.create(cfg); api.get("/x");', "/x", "{{api.defaults.baseURL}}/x", "unresolved_binding"),
    ('const api=axios.create({...o,timeout:1}); api.get("/x");',
     "/x", "{{api.defaults.baseURL}}/x", "unresolved_binding"),
    ('const api=axios.create({baseURL:"https://a.example"}); if(q)api.defaults.baseURL="https://b.example";'
     ' api.get("/x");', "/x", "{{api.defaults.baseURL}}/x", "unresolved_binding"),
    ('function f(b){return axios.create({baseURL:b})} f(host()).get("/x");',
     "/x", "{{client.defaults.baseURL}}/x", "unresolved_binding"),
])
def test_an_unknown_base_is_named_and_never_replaced_by_the_page(
    source: str, extracted: str, template: str, reason: str,
) -> None:
    finding, request = _request(source)
    assert finding.extracted_value == extracted
    assert request["url"]["template"] == template
    assert [item["reason"] for item in request["placeholders"]] == [reason]
    assert not any(url.startswith(_USER_PAGE) for url in _absolute(request))


def test_two_possible_clients_offer_both_hosts_as_candidates() -> None:
    finding, request = _request(
        'import axios from "axios"; const api=k?axios.create({baseURL:"https://a.example"})'
        ':axios.create({baseURL:"https://b.example"}); api.get("/x");'
    )
    assert finding.extracted_value == "/x"
    assert request["url"]["resolution"] == "candidate"
    assert _absolute(request) == ["https://a.example/x", "https://b.example/x"]


@pytest.mark.parametrize("source, url", [
    ('const api=axios.create({baseURL:"https://a.example/v1"}); api.get("x");', "https://a.example/v1/x"),
    ('const api=axios.create({baseURL:"https://a.example/v1/"}); api.get("/x");', "https://a.example/v1/x"),
    ('const api=axios.create({baseURL:"https://a.example"}); api.get("https://b.example/y");', "https://b.example/y"),
    ('const api=axios.create({baseURL:"https://a.example"}); api.post("/z",{a:1},{baseURL:"https://c.example"});',
     "https://c.example/z"),
    ('const api=axios.create({baseURL:"https://a.example"}); api.get("/x",{baseURL:undefined});', "https://a.example/x"),
    ('axios.get("/x",{baseURL:"https://a.example/v1"});', "https://a.example/v1/x"),
    ('axios.request({url:"x",method:"post",baseURL:"https://a.example/v1"});', "https://a.example/v1/x"),
    ('const api=axios.create(); api.defaults.baseURL="https://b.example"; api.get("/x");', "https://b.example/x"),
    ('axios.defaults.baseURL="https://b.example"; axios.get("/x");', "https://b.example/x"),
    ('window.B="q"; axios.create({baseURL:"https://a.example"}).get("/x");', "https://a.example/x"),
    ('window.B="https://a.example"; const api=axios.create({baseURL:window.B}); api.get("x");', "https://a.example/x"),
    ('window.ID="7"; const api=axios.create({baseURL:"https://a.example"}); api.get("/x/"+window.ID);',
     "https://a.example/x/7"),
])
def test_a_known_base_is_joined_as_axios_joins_it(source: str, url: str) -> None:
    finding, request = _request(source)
    assert finding.extracted_value == url
    assert _absolute(request) == [url]


@pytest.mark.parametrize("source, template, url", [
    ('const api=axios.create({baseURL:"/api"}); api.get("/x");', "/api/x", "https://app.test/api/x"),
    ('const B="/api"; const api=axios.create({baseURL:B}); api.get("/x");', "/api/x", "https://app.test/api/x"),
    ('const api=axios.create(); api.get("/x");', "/x", "https://app.test/x"),
    ('const api=axios.create({timeout:1}); api.get("/x");', "/x", "https://app.test/x"),
    ('const api=axios.create({baseURL:undefined}); api.get("/x");', "/x", "https://app.test/x"),
    ('const api=axios.create({baseURL:null}); api.get("/x");', "/x", "https://app.test/x"),
    ('const api=axios.create({baseURL:"https://a.example"}); api.get("/x",{baseURL:""});', "/x", "https://app.test/x"),
    ('import axios from "axios"; const api=axios.create({baseURL:location.origin+"/api"}); api.get("/x");',
     "{{location.origin}}/api/x", "https://app.test/api/x"),
    ('axios.get("x",{baseURL:location.origin});', "{{location.origin}}/x", "https://app.test/x"),
])
def test_a_request_of_the_page_s_own_host_is_completed(source: str, template: str, url: str) -> None:
    _finding, request = _request(source)
    assert request["url"]["template"] == template
    assert _absolute(request) == [url]


def test_a_base_url_another_script_defines_completes_the_request() -> None:
    linked, _events, findings = _Run({
        A: ('window.API_BASE = "https://api.example.com/v1/";', (PAGE,)),
        B: ('const api = axios.create({baseURL: window.API_BASE}); api.get("/orders");', (PAGE,)),
    }).link()
    assert linked == 1
    request = _linked_request(findings)
    assert request.extracted_value == "https://api.example.com/v1/orders"
    assert _absolute(_reconstruction(request)) == ["https://api.example.com/v1/orders"]


@pytest.mark.parametrize("base", [
    'dev()?"https://a.example/":"https://b.example"',
    'dev()?"https://a.example/":test()?"https://b.example":other()',
])
def test_the_branches_of_a_conditional_base_are_candidates(base: str) -> None:
    finding, request = _request("const api=axios.create({baseURL:" + base + '}); api.get("/x");')
    assert finding.extracted_value == "/x"
    assert request["url"]["template"] == "{{expr#1}}/x"
    assert request["url"]["resolution"] == "candidate"
    assert _absolute(request) == ["https://a.example/x", "https://b.example/x"]


def test_instance_headers_follow_the_rule_of_the_call_s_headers() -> None:
    finding, request = _request(
        'const api=axios.create({baseURL:"https://a.example",headers:{"X-N":null,"X-F":false,"X-U":undefined,'
        '"X-T":true,"X-Z":0,"X-S":"s",Authorization:"Bearer "+token()}}); api.get("/x",{headers:{"x-s":"call"}});'
    )
    assert _headers(request) == [
        ("X-T", "true", "default"), ("X-Z", "0", "default"), ("Authorization", "Bearer {{expr#1}}", "default"),
        ("x-s", "call", "literal"),
    ]
    assert AXIOS_HEADER_ASSUMPTION in request["analysis_assumptions"]
    # The contract still lists every entry the code declares.
    assert {"X-N", "X-F", "X-U", "X-T", "X-Z", "Authorization", "x-s"} == set(
        finding.metadata["request_contract"]["headers"]
    )


def test_header_groups_are_sent_as_the_headers_they_hold() -> None:
    get, post = _requests(
        'const api=axios.create({headers:{common:{"X-C":"c","X-O":"1"},get:{"X-G":"g","X-O":"2"},'
        'post:{"X-P":"p"},"X-I":"i"}}); api.get("/g",{headers:{common:{"X-I":"group"}}}); api.post("/p",{});'
    )
    sent = [
        {name: value for name, value, _source in _headers(finding.metadata["request_reconstruction"])}
        for finding in (get, post)
    ]
    # A header outside a group wins over a group's, whichever config holds it.
    assert sent == [
        {"X-C": "c", "X-O": "2", "X-G": "g", "X-I": "i"}, {"X-C": "c", "X-O": "1", "X-P": "p", "X-I": "i"},
    ]
    for finding in (get, post):
        assert not {"common", "get", "post"} & set(finding.metadata["request_contract"]["headers"])


def test_the_call_s_null_removes_the_instance_s_header() -> None:
    _finding, request = _request(
        'const api=axios.create({headers:{"X-A":"1","X-B":"2"}}); api.get("/x",{headers:{"X-A":null}});'
    )
    assert _headers(request) == [("X-B", "2", "default")]


def test_unknown_members_of_a_header_group_lower_the_confidence() -> None:
    _finding, request = _request('const api=axios.create({headers:{common:c(),"X-B":"2"}}); api.get("/x");')
    assert _headers(request) == [("X-B", "2", "default")]
    assert request["confidence"]["headers"] == "medium"
