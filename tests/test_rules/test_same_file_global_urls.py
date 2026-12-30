"""URLs completed from globals of the same file, and one numbering of a request's unknown values."""

from __future__ import annotations

import re
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from tests.fixtures.node_requests import script_requests_in_node

_TOKEN = re.compile(r"\{\{[^{}]+\}\}")
_BASE = 'window.API_BASE="https://api.example.com";'


def _requests(source: str) -> list[Finding]:
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="a.js", file_hash="h", source_content=source)
    findings = engine.analyze(build_ir(parsed.ast, "a.js", "h"), context)
    return [finding for finding in findings if "request_reconstruction" in finding.metadata]


def _request(source: str) -> tuple[Finding, dict[str, Any]]:
    (finding,) = _requests(source)
    return finding, finding.metadata["request_reconstruction"]


def _tokens(value: object) -> list[str]:
    if isinstance(value, str):
        return _TOKEN.findall(value)
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return [token for item in items for token in _tokens(item)]


@pytest.mark.parametrize("source, url, confidence", [
    (_BASE + 'fetch(window.API_BASE+"/v1/orders");', "https://api.example.com/v1/orders", "high"),
    (_BASE + 'fetch(window.API_BASE+"/v1/orders?x="+f());',
     "https://api.example.com/v1/orders?x={{expr#1}}", "medium"),
    (_BASE + 'fetch(window.API_BASE+"/users/"+id());', "https://api.example.com/users/{{expr#1}}", "medium"),
])
def test_a_global_of_the_same_file_completes_the_url(source: str, url: str, confidence: str) -> None:
    finding, request = _request(source)
    assert request["url"]["template"] == url
    assert finding.extracted_value == url.replace("{{", "${").replace("}}", "}")
    # One absolute URL, named once however many ways lead to it.
    assert [(item["url"], item["basis"], item["confidence"]) for item in request["url"]["absolute"]] == [
        (url, "member_path", confidence)
    ]


def test_a_relative_global_is_not_joined_with_another_absolute_one() -> None:
    urls = [
        finding.metadata["request_reconstruction"]["url"]
        for finding in _requests(
            _BASE + 'window.REL="/v1";fetch(window.API_BASE+"/a");fetch(window.REL+"/rel");'
        )
    ]
    assert [(url["template"], len(url["absolute"])) for url in urls] == [
        ("https://api.example.com/a", 1), ("/v1/rel", 0),
    ]


@pytest.mark.parametrize("source, template", [
    ('window.API_N=7;fetch("/a/"+window.API_N);', "/a/{{window.API_N}}"),
    ('window.API_F=make();fetch(window.API_F+"/x");', "{{window.API_F}}/x"),
    ('window.API_BASE="https://api.";fetch(window.API_BASE+region()+".example.com/users");',
     "https://api.{{expr#1}}.example.com/users"),
])
def test_an_unknown_part_is_not_guessed(source: str, template: str) -> None:
    _, request = _request(source)
    assert request["url"]["template"] == template
    assert request["url"]["absolute"] == []


def test_two_possible_values_are_variants() -> None:
    _, request = _request(
        'window.API_T="https://one.example";if(c())window.API_T="https://two.example";fetch(window.API_T+"/x");'
    )
    assert {item["template"] for item in request["url"]["variants"]} == {
        "https://one.example/x", "https://two.example/x",
    }
    assert {item["confidence"] for item in request["url"]["absolute"]} == {"medium"}
    assert "member_path_last_write_unknown" in request["analysis_assumptions"]


@pytest.mark.parametrize("source, expressions", [
    ('window.B=location.origin+"/"+f();fetch(window.B+"/x",{headers:{"X-T":g()}});',
     {"location.origin", "f()", "g()"}),
    ('window.B=location.origin+"/"+f()+"/"+f();'
     'fetch(window.B+"?q="+h(),{method:"POST",body:JSON.stringify({a:g()}),headers:{"X-T":k()}});',
     {"location.origin", "f()", "g()", "h()", "k()"}),
    ('fetch(location.protocol+"//"+location.host+"/a?x="+f(),{headers:{"X-T":g()}});',
     {"location.origin", "f()", "g()"}),
    ('fetch(location.protocol+"//"+location.host+"/a");', {"location.origin"}),
    (_BASE + 'fetch(window.API_BASE+"/users/"+id(),{headers:{"X-T":g()}});', {"id()", "g()"}),
    ('fetch(location.origin+"/a?x="+f()+"&y="+f());', {"location.origin", "f()"}),
])
def test_every_unknown_value_has_its_own_entry(source: str, expressions: set[str]) -> None:
    _, request = _request(source)
    listed = [item["token"] for item in request["placeholders"]]
    used = {token for key, value in request.items() if key != "placeholders" for token in _tokens(value)}
    assert len(listed) == len(set(listed))
    assert set(listed) == used
    assert {item["expr"] for item in request["placeholders"]} == expressions


def test_a_header_does_not_share_the_token_of_the_url() -> None:
    _, request = _request('window.B=location.origin+"/"+f();fetch(window.B+"/x",{headers:{"X-T":g()}});')
    expression = {item["token"]: item["expr"] for item in request["placeholders"]}
    (header,) = request["headers"]
    (path_token,) = [token for token in _tokens(request["url"]["template"]) if "expr#" in token]
    assert (expression[header["value"]], expression[path_token]) == ("g()", "f()")


_TWO = 'window.A="https://a.example";window.B="https://b.example";'


@pytest.mark.parametrize("source, urls", [
    # Two servers, one path: two requests, whatever names the calls use.
    (_TWO + 'fetch(A+"/x");fetch(B+"/x");', ["https://a.example/x", "https://b.example/x"]),
    (_TWO + 'function f(id){return fetch(A+"/u/"+id)}function g(id){return fetch(B+"/u/"+id)}f(1);g(1);',
     ["https://a.example/u/{{id}}", "https://b.example/u/{{id}}"]),
    ('window.C={api:"https://a.example",pay:"https://b.example"};'
     'function f(){var u=C.api+"/x";return fetch(u)}function g(){var u=C.pay+"/x";return fetch(u)}f();g();',
     ["https://a.example/x", "https://b.example/x"]),
    # One server: one request, named by the first call.
    (_TWO + 'function f(id){return fetch(A+"/u/"+id)}function g(user){return fetch(window.A+"/u/"+user)}f(1);g(2);',
     ["https://a.example/u/{{id}}"]),
    ('window.A="https://a.example";window.B="https://a.example";fetch(A+"/x");fetch(B+"/x");',
     ["https://a.example/x"]),
    # One name twice is not two names.
    (_TWO + 'function f(a){return fetch(A+"/"+a+"/"+a)}function g(a,b){return fetch(A+"/"+a+"/"+b)}f(1);g(1,2);',
     ["https://a.example/{{a}}/{{a}}", "https://a.example/{{a}}/{{b}}"]),
])
def test_requests_to_two_servers_are_not_one(source: str, urls: list[str]) -> None:
    found = _requests(source)
    assert [finding.metadata["request_reconstruction"]["url"]["template"] for finding in found] == urls
    sent = set(script_requests_in_node([source])[0])
    shapes = [re.compile(_TOKEN.sub("[0-9]+", url)) for url in urls]
    assert all(any(shape.fullmatch(url) for shape in shapes) for url in sent)
    assert all(any(shape.fullmatch(url) for url in sent) for shape in shapes)


def test_requests_that_read_two_unknown_globals_stay_apart_and_two_parameters_do_not() -> None:
    templates = [
        finding.metadata["request_reconstruction"]["url"]["template"]
        for finding in _requests('window.O=1;fetch(window.A+"/x");fetch(window.B+"/x");')
    ]
    assert templates == ["{{window.A}}/x", "{{window.B}}/x"]
    (request,) = _requests('function f(a){return fetch(a+"/x")}function g(b){return fetch(b+"/x")}')
    assert len(request.metadata["call_sites"]) == 2


def test_page_urls_with_different_bases_and_other_names_are_completed() -> None:
    urls = [
        finding.extracted_value for finding in _requests(
            'function f(p){return fetch(location.origin+"/x/"+p)}'
            'function g(q){return fetch(location.origin+"/x/"+q)}'
            'function h(r){return fetch(location.protocol+"//cdn.example/x/"+r)}'
        )
    ]
    assert urls == ["${location.origin}/x/${p}", "${location.protocol}//cdn.example/x/${r}"]


@pytest.mark.parametrize("source, template, expressions", [
    ('function f(a){var u=a+"/x";return fetch(u)}', "{{a}}/x", {"a"}),
    ('const u=CFG.api+"/x";fetch(u);', "{{CFG.api}}/x", {"CFG.api"}),
    ('function f(id){const u=window.API+"/x/"+id;return fetch(u)}', "{{window.API}}/x/{{id}}", {"window.API", "id"}),
    ('var h=getHost();var u=h+"/x";fetch(u);', "{{expr#1}}/x", {"getHost()"}),
    ('function f(a){const q=new URLSearchParams({a});const u="/x?"+q;return fetch(u)}', "/x?a={{a}}", {"a"}),
])
def test_a_url_held_by_a_variable_keeps_the_names_of_its_parts(
    source: str, template: str, expressions: set[str],
) -> None:
    _, request = _request(source)
    assert request["url"]["template"] == template
    assert {item["expr"] for item in request["placeholders"]} == expressions
    assert [(item["name"], item["value"]) for item in request["query"]] == (
        [("a", "{{a}}")] if "?" in template else []
    )
