"""The text of a number in a request, and a page address a request sends as an encoded value."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.request_urls import absolutize_findings, user_base_pages
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import LanguageHint
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding

# The source of a number and `String(number)` of it (checked with node).
_NUMBERS = [
    ("1e-7", "1e-7"),
    ("1.5e-10", "1.5e-10"),
    ("0.000001", "0.000001"),
    ("1e21", "1e+21"),
    ("123456789012345678", "123456789012345680"),
    ("9007199254740993", "9007199254740992"),
    ("1.0", "1"),
    ("0x10", "16"),
    ("5e-324", "5e-324"),
]
_PARSERS: list[LanguageHint | None] = [None, "javascript"]


def _requests(source: str, hint: LanguageHint | None = None) -> list[Finding]:
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    parsed = parse_js(source, language_hint=hint)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(file_url="https://t.example/a.js", file_hash="h", source_content=source)
    findings = engine.analyze(build_ir(parsed.ast, "https://t.example/a.js", "h"), context)
    return [finding for finding in findings if "request_reconstruction" in finding.metadata]


def _request(source: str, hint: LanguageHint | None = None) -> dict[str, Any]:
    (finding,) = _requests(source, hint)
    return finding.metadata["request_reconstruction"]


def _body(expression: str) -> str:
    return _request(f'fetch("/a",{{method:"POST",body:{expression}}});')["body"]["text"]


@pytest.mark.parametrize("hint", _PARSERS)
@pytest.mark.parametrize("source, text", _NUMBERS)
def test_an_indented_body_spells_a_number_like_the_compact_one(
    source: str, text: str, hint: LanguageHint | None,
) -> None:
    compact, spaced = (
        _request(f'fetch("/a",{{method:"POST",body:JSON.stringify({{b:{source},c:[{source}]}}{rest})}});', hint)
        for rest in ("", ",null,2")
    )
    assert compact["body"]["text"] == f'{{"b":{text},"c":[{text}]}}'
    assert spaced["body"]["text"] == f'{{\n  "b": {text},\n  "c": [\n    {text}\n  ]\n}}'


@pytest.mark.parametrize("hint", _PARSERS)
@pytest.mark.parametrize("source, text", _NUMBERS)
def test_a_number_another_module_exports_is_the_text_javascript_makes_of_it(
    source: str, text: str, hint: LanguageHint | None,
) -> None:
    bundle = (
        '(self.webpackChunk=self.webpackChunk||[]).push([[1],{'
        f'10:(e,t,r)=>{{t.N={source};}},'
        '11:(e,t,r)=>{var c=r(10);fetch("/v/"+c.N+"/x");}'
        "}]);"
    )
    (finding,) = _requests(bundle, hint)
    assert finding.extracted_value == f"/v/{text}/x"


@pytest.mark.parametrize("value, indent", [
    ('{a:{},b:[],c:[[],{d:[1,{e:null}]}]}', 2),
    ('{a:"x,y:{z}[\\"q\\"]\\\\",b:"\\n\\u2028",c:true}', 3),
    ("[]", 2), ("{}", 2), ('"text"', 2), ("[1,2]", 1),
])
def test_an_indented_body_has_the_white_space_of_json(value: str, indent: int) -> None:
    compact = _body(f"JSON.stringify({value})")
    assert _body(f"JSON.stringify({value},null,{indent})") == json.dumps(
        json.loads(compact), ensure_ascii=False, indent=indent,
    )


def test_an_indented_body_keeps_its_unknown_values_and_the_given_indent() -> None:
    value = '{a:x(),b:"p-"+y(),[k()]:1}'
    compact = _body(f"JSON.stringify({value})")
    assert re.sub(r"#[0-9]", "#N", compact) == '{"a":"{{expr#N}}","b":"p-{{expr#N}}","{{expr#N}}":1}'
    assert len(set(re.findall(r"#[0-9]", compact))) == 3
    assert _body(f'JSON.stringify({value},null,"\\t")') == json.dumps(json.loads(compact), indent="\t")


def _absolute(finding: Finding, page: str) -> list[tuple[str, str]]:
    absolutize_findings([finding], user_base_pages(page))
    return [
        (item["url"], item["confidence"])
        for item in finding.metadata["request_reconstruction"]["url"]["absolute"]
    ]


_PAGE = "https://t.example/app/i.html?a=1#top"
_ENCODED = "https%3A%2F%2Ft.example%2Fapp%2Fi.html%3Fa%3D1%23top"


@pytest.mark.parametrize("source, value, url", [
    ('fetch("/x?next="+encodeURIComponent(location.href));', "/x?next=${...}",
     f"https://t.example/x?next={_ENCODED}"),
    ('fetch(`/x?next=${encodeURIComponent(window.location.href)}&a=1`);', "/x?next=${...}&a=1",
     f"https://t.example/x?next={_ENCODED}&a=1"),
    ('fetch("/x?p="+encodeURIComponent(location.pathname+location.search));', "/x?p=${...}",
     "https://t.example/x?p=%2Fapp%2Fi.html%3Fa%3D1"),
    ('axios.get("/x?next="+encodeURIComponent(location.href));', "/x?next=${...}",
     f"https://t.example/x?next={_ENCODED}"),
    ('$.ajax({url:"x/y?next="+encodeURIComponent(location.href)});', "x/y?next=${...}",
     f"https://t.example/app/x/y?next={_ENCODED}"),
    ('var B="/api";fetch(B+"/x?next="+encodeURIComponent(location.href));', "/api/x?next=${...}",
     f"https://t.example/api/x?next={_ENCODED}"),
])
def test_a_request_that_sends_the_encoded_page_address_has_an_absolute_url(
    source: str, value: str, url: str,
) -> None:
    (finding,) = _requests(source)
    assert finding.extracted_value == value
    request = finding.metadata["request_reconstruction"]
    assert request["url"]["resolution"] == "location"
    assert "{{expr#1}}" in request["url"]["template"]
    assert [item["token"] for item in request["placeholders"]] == ["{{expr#1}}"]
    assert [found for found, _ in _absolute(finding, _PAGE)] == [url]


@pytest.mark.parametrize("source, resolution", [
    # Another value of the same URL stays unknown.
    ('fetch("/x?next="+encodeURIComponent(location.href)+"&a="+q());', "page_relative"),
    # The encoded value is not the page address.
    ('fetch("/x?next="+encodeURIComponent(q()));', "page_relative"),
    ('fetch("/x?next="+encodeURIComponent(document.referrer));', "page_relative"),
    # The script names the host: its URL is absolute without a page.
    ('fetch("https://a.example/x?next="+encodeURIComponent(location.href));', "resolved"),
])
def test_other_encoded_values_keep_their_reading(source: str, resolution: str) -> None:
    (finding,) = _requests(source)
    url = finding.metadata["request_reconstruction"]["url"]
    assert url["resolution"] == resolution
    assert all("t.example" not in found for found, _ in _absolute(finding, _PAGE))
