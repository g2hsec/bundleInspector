"""Numbers, sums and known values inside a request URL.

`page + 1` is a sum, not joined text; a number next to text is written as JavaScript writes it; a
value the analysis knows is written in the URL unless an absolute URL beside the template holds
it; and an HTTP client joins the values of its base URL and target, not the names that hold them.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.poc import request_model, request_url
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

_TOKEN = re.compile(r"\{\{[^{}]+\}\}")
_HOLE = re.compile(r"\$\{[^{}]*\}")
# With a write to a global object the requests come from the syntax inventory, not the flow walk.
_LANES = ["", "window.OTHER=1;"]
_NAMES = 'const S=20,V="v2",B="/api/",E="",C={n:7};'
_OFETCH = 'import {ofetch} from "ofetch";'
_KY = 'import ky from "ky";'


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


def _url(request: dict[str, Any]) -> str:
    absolute = request["url"]["absolute"]
    return str(absolute[0]["url"] if absolute else request["url"]["template"])


def _placeholders(request: dict[str, Any]) -> dict[str, str]:
    return {item["token"]: item["expr"] for item in request["placeholders"]}


_EXPRESSIONS = [
    '"/x?page="+(p+1)',
    '"/x?page="+(1+p)+"&q="+q',
    '`/x?page=${p+1}&s=${10*p}`',
    '"/x?from="+(p-1)*20+"&to="+(p*20+19)',
    '"/x?from="+(p-1)*S+"&to="+(p*S+S-1)',
    'p+1+"/x"',
    '1+p+"/x/"+1+p',
    '"/x/"+p+1+"/"+-p',
    '1+2+"/x"',
    '"/a"+1+2',
    '1+2+"/x/"+(1+2)+q',
    '"/x?size="+S+"&page="+p',
    '`/x?size=${S}&page=${p}&z=${1.5}`',
    '"/x?n="+C.n+"&q="+q',
    'B+V+"/u/"+q',
    'B+"u/"+q+"?v="+V+S',
    '"/x"+E+"/y"+q+E',
    '"/x?t="+(p+S)+"&u="+(S+p)+"&w="+(V+p)',
    '"/x?big="+1e21+"&small="+1e-7+"&q="+q',
    '"/x?i="+(p+S+1)+"&j="+p*S',
    '"/x?e="+encodeURIComponent(q)+1',
    '"/x/".concat(S,"/",p+1)',
]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required")
@pytest.mark.parametrize("lane", _LANES)
def test_the_url_with_its_placeholders_filled_in_is_the_one_the_code_requests(lane: str) -> None:
    cases = []
    for expression in _EXPRESSIONS:
        _finding, request = _request(f"{lane}{_NAMES}function go(p,q){{return fetch({expression})}}")
        text, listed = _url(request), _placeholders(request)
        assert set(_TOKEN.findall(text)) == set(listed), expression
        cases.append([expression, text, listed])
    completed = subprocess.run(
        ["node", "-e", f"""
        {_NAMES}
        const cases = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
        const value = (expression, p, q) => String(new Function("S","V","B","E","C","p","q",
          "return (" + expression + ")")(S, V, B, E, C, p, q));
        process.stdout.write(JSON.stringify(cases.map(([expression, text, listed]) => [
          value(expression, 3, "k"),
          text.replace(/\\{{\\{{[^{{}}]+\\}}\\}}/g, token => value(listed[token], 3, "k")),
        ])));
        """],
        input=json.dumps(cases), check=True, capture_output=True, encoding="utf-8", timeout=60,
    )
    for case, (sent, filled) in zip(cases, json.loads(completed.stdout), strict=True):
        assert filled == sent, case


@pytest.mark.parametrize("lane", _LANES)
@pytest.mark.parametrize("expression, reported, template", [
    ('"/x?size="+S+"&page="+p', "/x?size=20&page=${...}", "/x?size=20&page={{p}}"),
    ("`/x?size=${S}&page=${p}`", "/x?size=20&page=${...}", "/x?size=20&page={{p}}"),
    ('"/x?n="+C.n+"&page="+p+"&z="+1.5', "/x?n=7&page=${...}&z=1.5", "/x?n=7&page={{p}}&z=1.5"),
    ('"/x?page="+(p+1)', "/x?page=${...}", "/x?page={{expr#1}}"),
    ('B+V+"/u/"+q', "/api/v2/u/${...}", "/api/v2/u/{{q}}"),
])
def test_a_known_value_is_written_in_the_url(
    lane: str, expression: str, reported: str, template: str,
) -> None:
    finding, request = _request(f"{lane}{_NAMES}function go(p,q){{return fetch({expression})}}")
    assert finding.extracted_value == reported
    assert request["url"]["template"] == template
    model = request_model(finding)
    assert model is not None and request_url(model) == "{{origin}}" + template
    assert [item.reason for item in model.placeholders].count("unresolved") == 0


def test_a_fully_known_relative_url_is_written_as_it_is_sent() -> None:
    finding, request = _request('const n=50;fetch("/api/n/"+n+"/x?limit="+n);')
    assert finding.extracted_value == request["url"]["template"] == "/api/n/50/x?limit=50"
    assert [(item["name"], item["value"]) for item in request["query"]] == [("limit", "50")]
    assert request["placeholders"] == []


def test_the_names_of_known_values_stay_beside_an_absolute_url() -> None:
    _finding, request = _request(
        'const H="https://a.example",v="v2";function go(q){return fetch(H+"/"+v+"/x?q="+q)}',
    )
    assert request["url"]["template"] == "{{H}}/{{v}}/x?q={{q}}"
    assert [item["url"] for item in request["url"]["absolute"]] == ["https://a.example/v2/x?q={{q}}"]


@pytest.mark.parametrize("value", ["let n=1;function up(){n++}", "var n=pick();", "let n=1;if(late())n=2;"])
def test_a_number_that_can_change_stays_open(value: str) -> None:
    finding, request = _request(f'{value}function go(q){{return fetch("/x?n="+n+"&q="+q)}}')
    assert finding.extracted_value == "/x?n=${...}&q=${...}"
    assert request["url"]["template"] == "/x?n={{n}}&q={{q}}"


def test_a_sum_in_a_body_and_a_header_is_one_value() -> None:
    _finding, request = _request(
        'function go(p,q){return fetch("/x",{method:"POST",headers:{"X-P":p+1,"X-T":"t"+p+1},'
        'body:JSON.stringify({page:p+1,off:(p-1)*20+q,text:"a"+p+1})})}',
    )
    headers = {item["name"]: item["value"] for item in request["headers"]}
    listed = _placeholders(request)
    assert listed[headers["X-P"]] == "p+1"
    assert headers["X-T"] == "t{{p}}1"
    body = json.loads(request["body"]["text"])
    assert (listed[body["page"]], listed[body["off"]], body["text"]) == ("p+1", "(p-1)*20+q", "a{{p}}1")


@pytest.mark.parametrize("source, url", [
    ('const B="https://a.example/",api=axios.create({baseURL:B});function go(p){return api.get("/u/"+p)}',
     "https://a.example/u/{{p}}"),
    ('const api=axios.create({baseURL:"https://a.example/"}),P="/u/";function go(p){return api.get(P+p)}',
     "https://a.example/u/{{p}}"),
    ('const P="/u/",B="https://a.example/";function go(p){return axios.get(P+p,{baseURL:B})}',
     "https://a.example/u/{{p}}"),
    ('const B="/api/",api=axios.create({baseURL:B});function go(p){return api.get("/u/"+p)}', "/api/u/{{p}}"),
    (_OFETCH + 'const H="https://a.example/",P="/u/";export function go(p){return ofetch(P+p,{baseURL:H})}',
     "https://a.example/u/{{p}}"),
    (_OFETCH + 'const H="/api/",P="/u/";export function go(p){return ofetch(P+p,{baseURL:H})}', "/api/u/{{p}}"),
    (_OFETCH + 'const H="https://a.example/"+window.V+"/";export function go(p){return ofetch("/u/"+p,{baseURL:H})}',
     "https://a.example/{{window.V}}/u/{{p}}"),
    (_KY + 'const H="https://a.example/api/";export function go(p){return ky.get("u/"+p,{prefixUrl:H})}',
     "https://a.example/api/u/{{p}}"),
    (_KY + 'const H="https://a.example/api/",P="u/";export function go(p){return ky.get(P+p,{baseUrl:H})}',
     "https://a.example/api/u/{{p}}"),
])
def test_a_client_joins_the_values_of_its_base_url_and_target(source: str, url: str) -> None:
    finding, request = _request(source)
    assert _url(request) == url
    assert _HOLE.sub("${}", finding.extracted_value) == _TOKEN.sub("${}", url)
    if url.startswith("https:"):
        assert (request["url"]["resolution"], request["url"]["absolute"][0]["basis"]) == ("resolved", "client_config")


@pytest.mark.parametrize("source, records", [
    ('fetch("/x?a=1");', [("a", "1", "literal")]),
    ('const p="/x?a=1";fetch(p);', [("a", "1", "binding")]),
    ('const b=2;fetch("/x?a=1&b="+b);', [("a", "1", "literal"), ("b", "2", "binding")]),
    ('function f(c){return fetch("/x?a=1&c="+c)}', [("a", "1", "literal"), ("c", "{{c}}", "unresolved")]),
])
def test_a_query_pair_tells_whether_the_call_spells_it(source: str, records: list[tuple[str, str, str]]) -> None:
    _, request = _request(source)
    assert [(item["name"], item["value"], item["source"]) for item in request["query"]] == records
