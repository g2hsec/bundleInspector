"""Header, query and body values read from global member paths (F-03 §9.1 item 4).

A request's header, query or body value that reads a global path (``window.APP_ID``) stays the
placeholder ``{{window.APP_ID}}`` in its reconstruction until a script of the page — the same one
or another — is known to write that path. `resolve_request_values` writes the value in.
"""

from __future__ import annotations

import copy
import hashlib
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.url_program import JsArray, JsObject, evaluate_url
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.location_urls import (
    MEMBER_PATH_LAST_WRITE_UNKNOWN,
    MEMBER_PATH_NOT_ALIASED,
    constant_texts,
    constant_values,
    value_read_tokens,
)
from bundleInspector.rules.request_reconstruction import (
    MAX_PLACEHOLDER_CANDIDATES,
    RAW_PREVIEW_LIMIT,
    resolve_request_values,
)
from bundleInspector.storage.models import Finding

ID = "{{window.APP_ID}}"
TENANT = "{{window.APP_TENANT}}"


def _placeholder(token: str, candidates: list[str] | None = None) -> dict[str, Any]:
    return {
        "token": token, "expr": token[2:-2], "reason": "external_value", "candidates": list(candidates or []),
    }


def _metadata(
    *, headers: list[dict[str, Any]] | None = None, query: list[dict[str, Any]] | None = None,
    body: dict[str, Any] | None = None, tokens: tuple[str, ...] = (ID, TENANT), url: str = "/api/orders",
) -> dict[str, Any]:
    body = body if body is not None else {"kind": "none", "text": None, "source": "literal", "variants": [], "truncated": False}
    preview = {"raw_preview": body["text"]} if body["kind"] not in {"none", "unknown"} else {}
    return {
        "request_contract": {
            "method": "POST", "url": url,
            "headers": {item["name"]: "${...}" if "{{" in item["value"] else item["value"] for item in headers or []},
            "query_params": {item["name"]: "${...}" if "{{" in item["value"] else item["value"] for item in query or []},
            "body": {"kind": body["kind"], "shape": {}, **preview},
            "confidence": "medium", "notes": [],
        },
        "request_reconstruction": {
            "version": 1,
            "method": {"value": "POST", "source": "literal"},
            "url": {"template": url, "parts": [{"kind": "literal", "text": url}], "resolution": "page_relative"},
            "query": query or [],
            "headers": headers or [],
            "body": body,
            "placeholders": [_placeholder(token) for token in tokens],
            "options": {},
            "confidence": {"method": "high", "url": "high", "headers": "medium", "body": "medium"},
            "analysis_assumptions": [],
            "limits": {"query_truncated": False, "headers_truncated": False, "placeholders_truncated": False},
        },
    }


def _header(name: str, value: str) -> dict[str, Any]:
    source = "unresolved" if "{{" in value else "literal"
    return {"name": name, "value": value, "source": source}


def test_one_value_fills_headers_query_and_the_contract() -> None:
    metadata = _metadata(
        headers=[_header("Content-Type", "application/json"), _header("X-Client-Id", ID),
                 _header("Authorization", "Bearer " + ID)],
        query=[{"name": "tenant", "value": TENANT, "source": "unresolved"}],
        tokens=(ID, TENANT),
    )

    fill = resolve_request_values(metadata, {ID: ["web-portal"], TENANT: ["acme"]})

    assert dict(fill.filled) == {ID: ("header",), TENANT: ("query",)}
    assert fill.listed == frozenset() and fill.changed
    reconstruction = metadata["request_reconstruction"]
    assert reconstruction["headers"] == [
        {"name": "Content-Type", "value": "application/json", "source": "literal"},
        {"name": "X-Client-Id", "value": "web-portal", "source": "member_path"},
        {"name": "Authorization", "value": "Bearer web-portal", "source": "member_path"},
    ]
    assert reconstruction["query"] == [{"name": "tenant", "value": "acme", "source": "member_path"}]
    assert reconstruction["placeholders"] == []
    contract = metadata["request_contract"]
    assert contract["headers"] == {
        "Content-Type": "application/json", "X-Client-Id": "web-portal", "Authorization": "Bearer web-portal",
    }
    assert contract["query_params"] == {"tenant": "acme"}
    # Confidence levels and the URL stay as they were: the value rests on the page's other scripts.
    assert reconstruction["confidence"]["headers"] == "medium"
    assert reconstruction["url"]["template"] == "/api/orders"


def test_json_body_variants_preview_and_shape_follow() -> None:
    text = '{"tenant":"' + TENANT + '","kind":"x"}'
    metadata = _metadata(body={
        "kind": "json", "text": text, "source": "literal", "truncated": False,
        "variants": [{"text": '{"tenant":"' + TENANT + '","kind":"y"}', "source": "caller_argument",
                      "caller": {"line": 3, "column": 0}, "truncated": False}],
    }, tokens=(TENANT,))
    metadata["request_contract"]["body"]["shape"] = {"tenant": "unknown", "kind": "string"}

    fill = resolve_request_values(metadata, {TENANT: ["acme"]})

    assert dict(fill.filled) == {TENANT: ("body",)}
    body = metadata["request_reconstruction"]["body"]
    assert body["text"] == '{"tenant":"acme","kind":"x"}'
    assert body["variants"][0]["text"] == '{"tenant":"acme","kind":"y"}'
    assert body["source"] == "literal"
    contract_body = metadata["request_contract"]["body"]
    assert contract_body["raw_preview"] == '{"tenant":"acme","kind":"x"}'
    assert "raw_preview_truncated" not in contract_body
    assert contract_body["shape"] == {"tenant": "string", "kind": "string"}
    assert metadata["request_reconstruction"]["placeholders"] == []


def test_a_value_a_json_or_form_body_would_escape_is_only_a_candidate() -> None:
    for kind, text, value in (
        ("json", '{"q":"' + ID + '"}', 'say "hi"'),
        ("json", '{"q":"' + ID + '"}', "back\\slash"),
        ("urlencoded", "q=" + ID, "two words"),
        ("urlencoded", "q=" + ID, "a&b"),
    ):
        metadata = _metadata(body={"kind": kind, "text": text, "source": "literal", "variants": [], "truncated": False}, tokens=(ID,))
        before = copy.deepcopy(metadata["request_contract"])

        fill = resolve_request_values(metadata, {ID: [value]})

        assert dict(fill.filled) == {} and fill.listed == {ID}, (kind, value)
        reconstruction = metadata["request_reconstruction"]
        assert reconstruction["body"]["text"] == text
        assert reconstruction["placeholders"] == [_placeholder(ID, [value])]
        assert metadata["request_contract"] == before


def test_text_and_form_bodies_take_the_value_as_it_is() -> None:
    for kind, text, expected in (
        ("text", "id=" + ID + " & more", "id=a b&c & more"),
        ("form", "id=" + ID + "\nname=x", "id=a b&c\nname=x"),
        ("urlencoded", "id=" + ID, "id=plain-value_1.2"),
    ):
        value = "plain-value_1.2" if kind == "urlencoded" else "a b&c"
        metadata = _metadata(body={"kind": kind, "text": text, "source": "literal", "variants": [], "truncated": False}, tokens=(ID,))

        fill = resolve_request_values(metadata, {ID: [value]})

        assert dict(fill.filled) == {ID: ("body",)}, kind
        assert metadata["request_reconstruction"]["body"]["text"] == expected
        assert metadata["request_contract"]["body"]["raw_preview"] == expected


def test_a_whole_unknown_body_becomes_the_written_string() -> None:
    for value, kind, contract in (
        ('{"a":1}', "json", {"kind": "raw", "shape": {}, "raw_preview": '{"a":1}'}),
        ("a=1&b=2", "urlencoded", {"kind": "urlencoded", "shape": {"a": "string", "b": "string"}, "raw_preview": "a=1&b=2"}),
        ("plain text", "text", {"kind": "raw", "shape": {}, "raw_preview": "plain text"}),
    ):
        metadata = _metadata(body={"kind": "unknown", "text": ID, "source": "unresolved", "variants": [], "truncated": False}, tokens=(ID,))

        fill = resolve_request_values(metadata, {ID: [value]})

        assert dict(fill.filled) == {ID: ("body",)}
        body = metadata["request_reconstruction"]["body"]
        assert (body["kind"], body["text"], body["source"], body["truncated"]) == (kind, value, "member_path", False)
        # The contract describes the body as it describes a string literal body with that text.
        assert metadata["request_contract"]["body"] == contract, value


def test_several_values_are_candidates_and_the_placeholder_stays() -> None:
    values = [f"value-{index}" for index in range(MAX_PLACEHOLDER_CANDIDATES + 2)]
    metadata = _metadata(headers=[_header("X-Client-Id", ID)], tokens=(ID,))
    metadata["request_reconstruction"]["placeholders"] = [_placeholder(ID, ["value-1"])]

    fill = resolve_request_values(metadata, {ID: values})

    assert dict(fill.filled) == {} and fill.listed == {ID}
    reconstruction = metadata["request_reconstruction"]
    assert reconstruction["headers"] == [_header("X-Client-Id", ID)]
    assert reconstruction["placeholders"][0]["candidates"] == values[1:2] + values[:1] + values[2:5]
    assert metadata["request_contract"]["headers"] == {"X-Client-Id": "${...}"}
    # Listing the same candidates again changes nothing.
    assert not resolve_request_values(metadata, {ID: values}).changed


def test_a_token_still_in_the_url_or_another_part_keeps_its_placeholder() -> None:
    metadata = _metadata(
        headers=[_header("X-Client-Id", ID)], tokens=(ID,), url="/api/" + ID,
        body={"kind": "json", "text": '{"q":"' + ID + '"}', "source": "literal", "variants": [], "truncated": False},
    )

    fill = resolve_request_values(metadata, {ID: ['quote"d']})

    # The header takes the value; the JSON body would escape it; the URL is not changed here.
    assert dict(fill.filled) == {ID: ("header",)} and fill.listed == {ID}
    reconstruction = metadata["request_reconstruction"]
    assert reconstruction["headers"][0]["value"] == 'quote"d'
    assert reconstruction["body"]["text"] == '{"q":"' + ID + '"}'
    assert reconstruction["placeholders"] == [_placeholder(ID, ['quote"d'])]


def test_long_values_respect_the_body_and_preview_limits() -> None:
    value = "x" * (RAW_PREVIEW_LIMIT + 10)
    metadata = _metadata(body={"kind": "text", "text": "v=" + ID, "source": "literal", "variants": [], "truncated": False}, tokens=(ID,))

    resolve_request_values(metadata, {ID: [value]})

    assert metadata["request_reconstruction"]["body"]["text"] == "v=" + value
    contract_body = metadata["request_contract"]["body"]
    assert contract_body["raw_preview"] == ("v=" + value)[:RAW_PREVIEW_LIMIT]
    assert contract_body["raw_preview_truncated"] is True


def test_values_that_look_like_tokens_and_missing_reconstructions_change_nothing() -> None:
    metadata = _metadata(headers=[_header("X-Client-Id", ID)], tokens=(ID,))
    fill = resolve_request_values(metadata, {ID: ["{{other}}"]})
    assert dict(fill.filled) == {} and fill.listed == {ID}
    assert metadata["request_reconstruction"]["headers"][0]["value"] == ID

    assert not resolve_request_values({"request_contract": {}}, {ID: ["x"]}).changed
    untouched = _metadata(headers=[_header("X-Other", "{{window.OTHER}}")], tokens=("{{window.OTHER}}",))
    before = copy.deepcopy(untouched)
    assert not resolve_request_values(untouched, {ID: ["x"]}).changed
    assert untouched == before


# ------------------------------------------------------------------ values the same script writes


def _analyze(source: str) -> list[Finding]:
    analyzer = _build_analyzer(Config())
    file = "file:///dist/index.js"
    context = AnalysisContext(file, hashlib.sha256(source.encode()).hexdigest(), source)
    ir = analyzer.ir_builder.build(analyzer.parser.parse(source).ast, file, context.file_hash)
    return analyzer.analyze_prebuilt_ir(ir, context)


def _request(source: str) -> Finding:
    (finding,) = [item for item in _analyze(source) if item.value_type == "api_endpoint"]
    return finding


HEADER_READ = 'fetch("/api/x", {headers: {"X-Client-Id": window.APP_ID}});'


def test_a_global_the_script_writes_fills_header_and_body() -> None:
    # No page-location code: the lane runs for the request values alone.
    finding = _request(
        'window.APP_ID = "web-portal"; window.APP_TENANT = "acme";\n'
        'fetch("/api/orders", {method: "POST", headers: {"X-Client-Id": window.APP_ID, '
        '"Content-Type": "application/json"}, body: JSON.stringify({tenant: window.APP_TENANT})});',
    )

    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["headers"][0] == {
        "name": "X-Client-Id", "value": "web-portal", "source": "member_path", "expr": "window.APP_ID",
    }
    assert reconstruction["body"]["text"] == '{"tenant":"acme"}'
    assert reconstruction["placeholders"] == []
    contract = finding.metadata["request_contract"]
    assert contract["headers"]["X-Client-Id"] == "web-portal"
    assert contract["body"]["raw_preview"] == '{"tenant":"acme"}'
    assert contract["body"]["shape"] == {"tenant": "string"}
    assert finding.extracted_value == "/api/orders"


def test_writes_in_a_called_function_and_constant_concatenations_resolve() -> None:
    for source, value in (
        ('function init() { window.APP_ID = "in-fn"; }\ninit();\n' + HEADER_READ, "in-fn"),
        ('window.APP_ID = "a" + "-" + "b";\n' + HEADER_READ, "a-b"),
        ('APP_ID = "bare";\nfetch("/api/x", {headers: {"X-Client-Id": window.APP_ID}});', "bare"),
    ):
        header = _request(source).metadata["request_reconstruction"]["headers"][0]
        assert (header["value"], header["source"]) == (value, "member_path"), source


def test_writes_of_unknown_order_are_candidates() -> None:
    for source in (
        'window.APP_ID = "first";\nwindow.APP_ID = "second";\n' + HEADER_READ,
        'if (flag) { window.APP_ID = "first"; } else { window.APP_ID = "second"; }\n' + HEADER_READ,
    ):
        reconstruction = _request(source).metadata["request_reconstruction"]
        assert reconstruction["headers"][0]["value"] == "{{window.APP_ID}}"
        (placeholder,) = reconstruction["placeholders"]
        assert sorted(placeholder["candidates"]) == ["first", "second"]


def test_location_unknown_values_and_local_bindings_stay_placeholders() -> None:
    for source, token in (
        ('window.APP_ID = location.host;\n' + HEADER_READ, "{{window.APP_ID}}"),
        ('window.APP_ID = 10n;\n' + HEADER_READ, "{{window.APP_ID}}"),
        ('window.APP_ID = readConfig();\n' + HEADER_READ, "{{window.APP_ID}}"),
        (HEADER_READ, "{{window.APP_ID}}"),
        ('window.APP_ID = "x";\nfunction f(APP_ID) { fetch("/api/x", {headers: {"X-Client-Id": APP_ID}}); }',
         "{{APP_ID}}"),
    ):
        reconstruction = _request(source).metadata["request_reconstruction"]
        assert reconstruction["headers"][0]["value"] == token, source
        assert [item["token"] for item in reconstruction["placeholders"]] == [token]
        assert reconstruction["placeholders"][0]["candidates"] == []


def test_a_read_spelled_two_ways_in_the_file_is_not_resolved() -> None:
    # `APP_ID` is a parameter in one place and the global elsewhere: the token cannot say which.
    source = (
        'window.APP_ID = "x";\n'
        'function f(APP_ID) { return APP_ID; }\n'
        'fetch("/api/x", {headers: {"X-Client-Id": APP_ID}});'
    )
    reconstruction = _request(source).metadata["request_reconstruction"]
    assert reconstruction["headers"][0]["value"] == "{{APP_ID}}"
    assert reconstruction["placeholders"][0]["candidates"] == []
    # Spelled one way only, the bare global name resolves like `window.APP_ID`.
    alone = _request('window.APP_ID = "x";\nfetch("/api/x", {headers: {"X-Client-Id": APP_ID}});')
    header = alone.metadata["request_reconstruction"]["headers"][0]
    assert (header["value"], header["source"]) == ("x", "member_path")


def test_a_whole_body_read_from_a_global_takes_its_kind() -> None:
    finding = _request('window.BODY = "a=1&b=2";\nfetch("/api/x", {method: "POST", body: window.BODY});')
    body = finding.metadata["request_reconstruction"]["body"]
    assert (body["kind"], body["text"], body["source"]) == ("urlencoded", "a=1&b=2", "member_path")


def test_a_value_json_stringify_escapes_is_written_escaped() -> None:
    finding = _request(
        'window.APP_ID = "q\\"x";\n'
        'fetch("/api/x", {method: "POST", body: JSON.stringify({id: window.APP_ID})});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == '{"id":"q\\"x"}'
    assert reconstruction["placeholders"] == []
    assert finding.metadata["request_contract"]["body"]["shape"] == {"id": "string"}


def test_a_value_concatenated_into_a_json_looking_body_is_a_candidate_when_it_needs_escaping() -> None:
    # Written as it is into text that looks like JSON: the kind cannot say which spelling is meant.
    finding = _request(
        'window.APP_ID = "q\\"x";\n'
        'fetch("/api/x", {method: "POST", body: \'{"id":"\' + window.APP_ID + \'"}\'});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert "{{window.APP_ID}}" in reconstruction["body"]["text"]
    assert reconstruction["placeholders"][0]["candidates"] == ['q"x']


def test_value_read_tokens_and_constant_texts() -> None:
    finding = _request(HEADER_READ)
    assert value_read_tokens(finding) == {"{{window.APP_ID}}": "window.APP_ID"}
    resolved = _request('window.APP_ID = "x";\n' + HEADER_READ)
    assert value_read_tokens(resolved) == {}
    assert constant_texts({"op": "lit", "text": "x"}) == ("x",)
    assert constant_texts({"op": "concat", "items": [{"op": "lit", "text": "a"}, {"op": "loc", "part": "host"}]}) is None
    assert constant_texts({"op": "placeholder", "reason": "unresolved"}) is None


# --- encodings and values that are not strings ------------------------------------------------

BS = chr(92)


def _encoded_metadata(token: str, encodings: object, **parts: Any) -> dict[str, Any]:
    metadata = _metadata(tokens=(token,), **parts)
    metadata["request_reconstruction"]["placeholders"][0]["encodings"] = encodings
    return metadata


def _body(kind: str, text: str) -> dict[str, Any]:
    return {"kind": kind, "text": text, "source": "literal", "variants": [], "truncated": False}


def test_numbers_and_booleans_fill_each_part_as_the_script_writes_it() -> None:
    finding = _request(
        'window.APP_SIZE = 50; window.APP_DEBUG = true;\n'
        'fetch("/api/x", {method: "POST", headers: {"X-Size": window.APP_SIZE, '
        '"X-Data": JSON.stringify({d: window.APP_DEBUG})}, '
        'body: JSON.stringify({size: window.APP_SIZE, debug: window.APP_DEBUG})});',
    )

    reconstruction = finding.metadata["request_reconstruction"]
    assert [(item["name"], item["value"], item["source"]) for item in reconstruction["headers"]] == [
        ("X-Size", "50", "member_path"), ("X-Data", '{"d":true}', "member_path"),
    ]
    # A number or boolean member of a JSON text is written unquoted.
    assert reconstruction["body"]["text"] == '{"size":50,"debug":true}'
    assert reconstruction["placeholders"] == []
    contract = finding.metadata["request_contract"]
    assert contract["headers"] == {"X-Size": "50", "X-Data": '{"d":true}'}
    assert contract["body"]["raw_preview"] == '{"size":50,"debug":true}'
    assert contract["body"]["shape"] == {"size": "number", "debug": "boolean"}


def test_a_number_converted_to_a_string_stays_quoted_in_json() -> None:
    finding = _request(
        'window.APP_SIZE = 50;\n'
        'fetch("/api/x", {method: "POST", body: JSON.stringify('
        '{a: String(window.APP_SIZE), b: `${window.APP_SIZE}`, c: "n=" + window.APP_SIZE})});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == '{"a":"50","b":"50","c":"n=50"}'
    assert reconstruction["placeholders"] == []


def test_a_number_spelled_two_ways_in_one_part_is_a_candidate() -> None:
    finding = _request(
        'window.APP_SIZE = 50;\n'
        'fetch("/api/x", {method: "POST", headers: {"X-Size": window.APP_SIZE}, '
        'body: JSON.stringify({size: window.APP_SIZE, label: "n=" + window.APP_SIZE})});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    # The header has one spelling; the body's text does not tell `50` and `"n=50"` apart.
    assert reconstruction["headers"][0]["value"] == "50"
    assert reconstruction["body"]["text"] == '{"size":"{{window.APP_SIZE}}","label":"n={{window.APP_SIZE}}"}'
    (placeholder,) = reconstruction["placeholders"]
    assert placeholder["candidates"] == ["50"]
    assert placeholder["encodings"] == {"body": [["json_string"], ["json_value"]]}


def test_encoded_and_stringified_globals_are_spelled_exactly() -> None:
    finding = _request(
        'window.APP_TENANT = "acme corp/1"; window.APP_PATH = "acme corp/1"; window.APP_NAME = "acme";\n'
        'fetch("/api/x", {method: "POST", headers: {"X-Tenant": encodeURIComponent(window.APP_TENANT), '
        '"X-Path": encodeURI(window.APP_PATH)}, body: JSON.stringify(window.APP_NAME)});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert [(item["name"], item["value"]) for item in reconstruction["headers"]] == [
        ("X-Tenant", "acme%20corp%2F1"), ("X-Path", "acme%20corp/1"),
    ]
    assert (reconstruction["body"]["kind"], reconstruction["body"]["text"]) == ("json", '"acme"')
    assert reconstruction["placeholders"] == []
    assert finding.metadata["request_contract"]["body"]["raw_preview"] == '"acme"'


def test_a_form_field_and_an_encoded_concatenation_are_encoded() -> None:
    form = _request(
        'window.APP_Q = "a b&c";\n'
        'fetch("/api/x", {method: "POST", body: new URLSearchParams({q: window.APP_Q})});',
    )
    assert form.metadata["request_reconstruction"]["body"]["text"] == "q=a+b%26c"
    text = _request(
        'window.APP_Q = "a b&c"; window.APP_SIZE = 7;\n'
        'fetch("/api/x", {method: "POST", body: "q=" + encodeURIComponent(window.APP_Q) + "&size=" + window.APP_SIZE});',
    )
    body = text.metadata["request_reconstruction"]["body"]
    assert (body["kind"], body["text"]) == ("urlencoded", "q=a%20b%26c&size=7")


def test_a_whole_body_number_is_its_string() -> None:
    finding = _request('window.APP_SIZE = 50;\nfetch("/api/x", {method: "POST", body: window.APP_SIZE});')
    body = finding.metadata["request_reconstruction"]["body"]
    assert (body["text"], body["source"]) == ("50", "member_path")
    assert finding.metadata["request_contract"]["body"] == {"kind": "raw", "shape": {}, "raw_preview": "50"}


def test_encodings_record_the_parts_but_not_the_url() -> None:
    finding = _request(
        'fetch("/api/" + window.APP_ID, {method: "POST", headers: {"X-Id": encodeURIComponent(window.APP_ID)}, '
        'body: JSON.stringify({id: window.APP_ID, n: [window.APP_ID]})});',
    )
    (placeholder,) = finding.metadata["request_reconstruction"]["placeholders"]
    assert placeholder["encodings"] == {"body": [["json_value"]], "header": [["encodeURIComponent"]]}
    written_as_is = _request(HEADER_READ)
    assert "encodings" not in written_as_is.metadata["request_reconstruction"]["placeholders"][0]


def test_an_indented_json_body_keeps_each_place_encoding() -> None:
    finding = _request(
        'window.APP_SIZE = 50;\n'
        'fetch("/api/x", {method: "POST", body: JSON.stringify({size: window.APP_SIZE}, null, 2)});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == "{\n" + '  "size": 50' + "\n}"
    assert reconstruction["placeholders"] == []


def test_recorded_encodings_spell_one_value() -> None:
    quote_mark = '"'
    for encodings, kind, text, value, expected in (
        ({"body": [["json_value"]]}, "json", '{"n":"' + ID + '"}', 7, '{"n":7}'),
        ({"body": [["json_value"]]}, "json", '{"n":"' + ID + '"}', False, '{"n":false}'),
        ({"body": [["json_value"]]}, "json", '{"n":"' + ID + '"}', 'q"x', '{"n":"q' + BS + '"x"}'),
        ({"body": [["json"]]}, "json", ID, 5, "5"),
        ({"body": [["json"]]}, "json", ID, "x", '"x"'),
        ({"body": [["json_string"]]}, "json", '{"n":"v=' + ID + '"}', 'a' + quote_mark, '{"n":"v=a' + BS + '""}'),
        ({"body": [["form"]]}, "urlencoded", "q=" + ID, "a b", "q=a+b"),
        ({"body": [["json_value", "json_string"]]}, "text", "x" + ID, "ab", "xab"),
        ({"body": [["encodeURIComponent", "json_string"]]}, "json", '{"n":"' + ID + '"}', "a b", '{"n":"a%20b"}'),
    ):
        metadata = _encoded_metadata(ID, encodings, body=_body(kind, text))
        fill = resolve_request_values(metadata, {ID: [value]})
        assert dict(fill.filled) == {ID: ("body",)}, (encodings, value)
        assert metadata["request_reconstruction"]["body"]["text"] == expected, (encodings, value)
        assert metadata["request_reconstruction"]["placeholders"] == []


def test_values_recorded_encodings_cannot_spell_are_candidates() -> None:
    lone = chr(0xD800)
    for encodings, kind, text, value in (
        ({"body": [["opaque"]]}, "json", '{"...' + ID + '":"' + ID + '"}', "x"),
        ({"body": [["json_value", "json_string"]]}, "json", '"' + ID + '"', 5),
        ({"body": [["json_value"]]}, "json", '{"n":"' + ID + '","m":' + ID + "}", 5),
        ({"body": [["json_value"]]}, "json", '{"n":"' + ID + '"}', lone),
        ({"body": [[], ["encodeURIComponent"]]}, "text", ID + ID, "a b"),
        ({"body": [["unknown_step"]]}, "text", ID, "x"),
        ({"body": "json"}, "text", ID, "x"),
        ({"cookie": [["json"]]}, "text", ID, "x"),
        ([["json"]], "text", ID, "x"),
        ({}, "text", ID, "x"),
    ):
        metadata = _encoded_metadata(ID, encodings, body=_body(kind, text))
        fill = resolve_request_values(metadata, {ID: [value]})
        assert dict(fill.filled) == {}, (encodings, value)
        assert metadata["request_reconstruction"]["body"]["text"] == text
        assert fill.listed == frozenset({ID})
        assert metadata["request_reconstruction"]["placeholders"][0]["candidates"] == [
            "5" if value == 5 else value,
        ], (encodings, value)


def test_encodings_of_one_part_do_not_hold_back_another() -> None:
    metadata = _encoded_metadata(
        ID, {"body": [["json_value"]]},
        headers=[_header("X-Id", ID)], body=_body("json", '{"n":"' + ID + '"}'),
    )
    fill = resolve_request_values(metadata, {ID: [3]})
    assert dict(fill.filled) == {ID: ("body", "header")}
    reconstruction = metadata["request_reconstruction"]
    assert (reconstruction["headers"][0]["value"], reconstruction["body"]["text"]) == ("3", '{"n":3}')
    # Both places spell `ab` alike; `a b` is encoded in one of them only.
    for value, filled in (("ab", True), ("a b", False)):
        metadata = _encoded_metadata(
            ID, {"header": [[], ["encodeURIComponent"]]}, headers=[_header("X-Id", ID), _header("X-Q", ID)],
        )
        fill = resolve_request_values(metadata, {ID: [value]})
        assert bool(fill.filled) is filled, value


def test_a_whole_body_contract_preview_is_bounded_and_variants_typed() -> None:
    value = "x" * (RAW_PREVIEW_LIMIT + 5)
    metadata = _metadata(body=_body("unknown", ID), tokens=(ID,))
    resolve_request_values(metadata, {ID: [value]})
    assert metadata["request_contract"]["body"] == {
        "kind": "raw", "shape": {}, "raw_preview": value[:RAW_PREVIEW_LIMIT], "raw_preview_truncated": True,
    }
    # Several values (`5` and `"5"` are two) list their strings once.
    metadata = _metadata(headers=[_header("X-Id", ID)], tokens=(ID,))
    fill = resolve_request_values(metadata, {ID: [5, "5", True]})
    assert fill.listed == frozenset({ID})
    assert metadata["request_reconstruction"]["placeholders"][0]["candidates"] == ["5", "true"]


def test_constant_values_keep_types_apart() -> None:
    unknown_order = {"op": "placeholder", "token": "", "reason": MEMBER_PATH_LAST_WRITE_UNKNOWN, "expr": "w"}
    assert constant_values({"op": "num", "value": 50}) == (50,)
    assert constant_values({"op": "not", "of": {"op": "num", "value": 1}}) == (False,)
    assert constant_values({"op": "lit", "text": "x"}) == ("x",)
    variants = constant_values({
        "op": "cond", "test": unknown_order,
        "then": {"op": "num", "value": 1}, "else": {"op": "not", "of": {"op": "num", "value": 0}},
    })
    assert variants is not None and sorted(map(repr, variants)) == ["1", "True"]
    assert constant_values({"op": "loc", "part": "host"}) is None
    assert constant_values({"op": "placeholder", "token": "", "reason": "unresolved", "expr": "x"}) is None
    # An array is a value (`"a,b".split(",")`); a URL object is not.
    assert constant_values({"op": "split", "of": {"op": "lit", "text": "a,b"}, "sep": ","}) == (JsArray(("a", "b")),)
    assert constant_values({"op": "url", "rel": {"op": "lit", "text": "https://a.test/"}}) is None
    assert constant_values({"op": "null"}) == (None,)
    assert constant_values({"op": "num", "value": 0.5}) == (0.5,)


def test_an_axios_param_completes_its_contract_entry() -> None:
    finding = _request(
        'window.APP_SIZE = 50; window.APP_TENANT = "acme";\n'
        'axios.get("/api/x", {params: {size: window.APP_SIZE, tenant: window.APP_TENANT}});',
    )
    query = finding.metadata["request_reconstruction"]["query"]
    assert [(item["name"], item["value"], item["source"]) for item in query] == [
        ("size", "50", "member_path"), ("tenant", "acme", "member_path"),
    ]
    # The contract spelled each unresolved param `unknown`; the completed values replace it.
    assert finding.metadata["request_contract"]["query_params"] == {"size": "50", "tenant": "acme"}


# --- fractions, null, objects and arrays ------------------------------------------------------


def test_fractions_null_objects_and_arrays_fill_each_part() -> None:
    finding = _request(
        'window.APP_R = 0.00005; window.APP_N = null; window.APP_O = {b: 1, a: [1, "x", null], 1: true};\n'
        'fetch("/api/x", {method: "POST", headers: {"X-R": window.APP_R, "X-N": window.APP_N, '
        '"X-O": JSON.stringify(window.APP_O)}, '
        'body: JSON.stringify({r: window.APP_R, n: window.APP_N, o: window.APP_O})});',
    )

    reconstruction = finding.metadata["request_reconstruction"]
    assert [(item["name"], item["value"], item["source"]) for item in reconstruction["headers"]] == [
        ("X-R", "0.00005", "member_path"), ("X-N", "null", "member_path"),
        # Array-index keys first, then creation order (JSON.stringify's property order).
        ("X-O", '{"1":true,"b":1,"a":[1,"x",null]}', "member_path"),
    ]
    assert reconstruction["body"]["text"] == '{"r":0.00005,"n":null,"o":{"1":true,"b":1,"a":[1,"x",null]}}'
    assert reconstruction["placeholders"] == []
    contract = finding.metadata["request_contract"]
    assert contract["body"]["shape"] == {"r": "number", "n": "null", "o": "object"}
    # An object may change through another reference to it.
    assert finding.metadata["analysis_assumptions"] == [MEMBER_PATH_NOT_ALIASED]


def test_an_object_converted_to_a_string_is_its_string_form() -> None:
    finding = _request(
        'window.APP_O = {a: 1}; window.APP_L = [1, null, "x"];\n'
        'fetch("/api/x", {headers: {"X-S": String(window.APP_O), "X-L": `${window.APP_L}`}});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert [(item["name"], item["value"]) for item in reconstruction["headers"]] == [
        ("X-S", "[object Object]"), ("X-L", "1,,x"),
    ]


def test_an_object_spelled_two_ways_in_one_part_is_listed_as_json() -> None:
    reconstruction = _request(
        'window.APP_O = {a: 1};\n'
        'fetch("/api/x", {headers: {"X-J": JSON.stringify(window.APP_O), "X-S": String(window.APP_O)}});',
    ).metadata["request_reconstruction"]
    assert [item["value"] for item in reconstruction["headers"]] == ["{{window.APP_O}}", "{{window.APP_O}}"]
    (placeholder,) = reconstruction["placeholders"]
    assert placeholder["candidates"] == ['{"a":1}']


def test_a_json_body_that_is_one_object_lists_its_members() -> None:
    finding = _request(
        'window.APP_O = {name: "acme", size: 5, tags: ["a"], on: true, z: null, o: {}};'
        'fetch("/api/x", {method: "POST", body: JSON.stringify(window.APP_O)});',
    )
    assert finding.metadata["request_reconstruction"]["body"]["text"] == (
        '{"name":"acme","size":5,"tags":["a"],"on":true,"z":null,"o":{}}'
    )
    assert finding.metadata["request_contract"]["body"]["shape"] == {
        "name": "string", "size": "number", "tags": "array", "on": "boolean", "z": "null", "o": "object",
    }
    # An array is not an object: its body has no members to list.
    finding = _request('window.APP_L = [1]; fetch("/api/x", {method: "POST", body: JSON.stringify(window.APP_L)});')
    assert finding.metadata["request_reconstruction"]["body"]["text"] == "[1]"
    assert finding.metadata["request_contract"]["body"]["shape"] == {}


def test_a_json_body_object_lists_fifty_members() -> None:
    members = ", ".join(f"k{index}: {index}" for index in range(51))
    finding = _request(
        "window.APP_O = {" + members + "};"
        'fetch("/api/x", {method: "POST", body: JSON.stringify(window.APP_O)});',
    )
    shape = finding.metadata["request_contract"]["body"]["shape"]
    assert list(shape) == [f"k{index}" for index in range(50)] + ["__truncated__"]
    assert shape["k49"] == "number" and shape["__truncated__"] is True


def test_object_members_and_split_arrays_are_values() -> None:
    finding = _request(
        'window.APP_O = {a: {b: "x"}}; window.APP_L = "p,q".split(",");\n'
        'fetch("/api/x", {method: "POST", headers: {"X-L": window.APP_L}, '
        'body: JSON.stringify({o: window.APP_O.a, s: window.APP_O.a.b, l: window.APP_L})});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["headers"][0]["value"] == "p,q"
    assert reconstruction["body"]["text"] == '{"o":{"b":"x"},"s":"x","l":["p","q"]}'
    assert finding.metadata["request_contract"]["body"]["shape"] == {"o": "object", "s": "string", "l": "array"}


@pytest.mark.parametrize(
    "change",
    [
        "window.APP_O.b = 2;",
        "Object.assign(window.APP_O, {b: 2});",
        "Object.assign(window.APP_O, extra);",
        "window.APP_O[key] = 2;",
        "delete window.APP_O.a;",
        "window.APP_O.a++;",
        'Object.defineProperty(window.APP_O, "b", {value: 2});',
        "window.APP_O.t.push(2);",
        "window.APP_O.t.sort();",
    ],
)
def test_an_object_the_file_changes_after_writing_it_stays_a_placeholder(change: str) -> None:
    finding = _request(
        'window.APP_O = {a: 1, t: [1]};\n' + change + '\n'
        'fetch("/api/x", {method: "POST", body: JSON.stringify({o: window.APP_O})});',
    )
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == '{"o":"{{window.APP_O}}"}', change
    assert [item["token"] for item in reconstruction["placeholders"]] == ["{{window.APP_O}}"]


@pytest.mark.parametrize(
    "writer",
    [
        "const o = {a: 1};\nwindow.APP_O = o;",
        "window.APP_O = {get a() { return 1; }};",
        "window.APP_O = {a() { return 1; }};",
        "window.APP_O = {...base, a: 1};",
        "window.APP_O = {toJSON: 1};",
        "window.APP_O = {[key]: 1};",
        "window.APP_O = [1, , 2];",
        "window.APP_O = [...base];",
        "window.APP_O = {a: readConfig()};",
        "window.APP_O = {a: location.host};",
        "window.APP_O = 10n;",
        "window.APP_O = 1e999;",
    ],
)
def test_values_that_are_not_reproduced_stay_placeholders(writer: str) -> None:
    finding = _request(writer + '\nfetch("/api/x", {method: "POST", body: JSON.stringify({o: window.APP_O})});')
    reconstruction = finding.metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == '{"o":"{{window.APP_O}}"}', writer
    assert reconstruction["placeholders"][0]["candidates"] == []


def test_unsafe_integers_are_the_double_javascript_holds() -> None:
    finding = _request('window.APP_ID = 9007199254740993;\n' + HEADER_READ)
    assert finding.metadata["request_reconstruction"]["headers"][0]["value"] == "9007199254740992"


def test_object_and_mixed_variants_are_candidates_as_json() -> None:
    reconstruction = _request(
        'if (flag) { window.APP_ID = {a: 1}; } else { window.APP_ID = null; }\n' + HEADER_READ,
    ).metadata["request_reconstruction"]
    assert reconstruction["headers"][0]["value"] == "{{window.APP_ID}}"
    assert sorted(reconstruction["placeholders"][0]["candidates"]) == ['null', '{"a":1}']


def test_structured_values_are_spelled_per_encoding() -> None:
    value = JsObject((("a", "x y"), ("l", JsArray((1, None, 0.5)))))
    metadata = _encoded_metadata(
        ID, {"header": [["json", "encodeURIComponent"]], "query": [["form"]], "body": [["json_string"]]},
        headers=[_header("X-O", ID)], query=[_header("o", ID)], body=_body("json", '{"s":"' + ID + '"}'),
    )
    fill = resolve_request_values(metadata, {ID: (value,)})
    reconstruction = metadata["request_reconstruction"]
    assert fill.filled == {ID: ("body", "header", "query")}
    assert reconstruction["headers"][0]["value"] == "%7B%22a%22%3A%22x%20y%22%2C%22l%22%3A%5B1%2Cnull%2C0.5%5D%7D"
    assert reconstruction["query"][0]["value"] == "%5Bobject+Object%5D"
    assert reconstruction["body"]["text"] == '{"s":"[object Object]"}'


def test_null_doubles_and_arrays_written_as_json_members() -> None:
    metadata = _encoded_metadata(
        ID, {"body": [["json_value"]]}, body=_body("json", '{"v":"' + ID + '","w":1}'),
    )
    metadata["request_contract"]["body"]["shape"] = {"v": "unknown", "w": "number"}
    resolve_request_values(metadata, {ID: (JsArray(("a", None, 1e21)),)})
    assert metadata["request_reconstruction"]["body"]["text"] == '{"v":["a",null,1e+21],"w":1}'
    assert metadata["request_contract"]["body"]["shape"] == {"v": "array", "w": "number"}
    for value, text, shape in ((None, "null", "null"), (0.5, "0.5", "number"), (1e-07, "1e-7", "number")):
        metadata = _encoded_metadata(ID, {"body": [["json_value"]]}, body=_body("json", '{"v":"' + ID + '"}'))
        metadata["request_contract"]["body"]["shape"] = {"v": "unknown"}
        resolve_request_values(metadata, {ID: (value,)})
        assert metadata["request_reconstruction"]["body"]["text"] == '{"v":' + text + "}"
        assert metadata["request_contract"]["body"]["shape"] == {"v": shape}


def test_a_value_with_a_lone_surrogate_is_not_written_as_json() -> None:
    metadata = _encoded_metadata(ID, {"body": [["json_value"]]}, body=_body("json", '{"v":"' + ID + '"}'))
    resolve_request_values(metadata, {ID: (JsObject((("k", "\ud800"),)),)})
    reconstruction = metadata["request_reconstruction"]
    assert reconstruction["body"]["text"] == '{"v":"' + ID + '"}'


# --- URL-level encoding -----------------------------------------------------------------------


def test_an_encoded_constant_in_a_location_url_is_literal_text() -> None:
    finding = _request(
        'window.APP_Q = "a b";\n'
        'fetch(location.origin + "/s?q=" + encodeURIComponent(window.APP_Q) + "&c=" + encodeURI("x y/é"));',
    )
    resolution = finding.metadata["url_resolution"]
    assert resolution["template"] == "{{location.origin}}/s?q=a%20b&c=x%20y/%C3%A9"
    assert finding.extracted_value == "${location.origin}/s?q=a%20b&c=x%20y/%C3%A9"


def test_an_encoded_location_part_is_concretized_per_page() -> None:
    finding = _request('fetch(location.origin + "/login?next=" + encodeURIComponent(location.href));')
    resolution = finding.metadata["url_resolution"]
    assert resolution["resolution"] == "location"
    assert resolution["template"] == "{{location.origin}}/login?next={{expr#1}}"
    (placeholder,) = [item for item in resolution["placeholders"] if item["token"] == "{{expr#1}}"]
    assert placeholder["expr"] == "encodeURIComponent(location.href)"
    assert placeholder["reason"] == "location_expression"
    assert evaluate_url(resolution["program"], "https://app.test/a?b=1") == (
        "https://app.test/login?next=https%3A%2F%2Fapp.test%2Fa%3Fb%3D1"
    )


def test_null_never_completes_a_url() -> None:
    finding = _request('window.APP_N = null;\nfetch(location.origin + "/a/" + window.APP_N);')
    assert finding.metadata["url_resolution"]["template"] == "{{location.origin}}/a/{{window.APP_N}}"
