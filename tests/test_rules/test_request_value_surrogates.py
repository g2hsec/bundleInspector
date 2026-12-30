"""Request values with escaped emoji: written as JavaScript writes them, and never an erased file.

The parser of a scan without a language hint keeps ``"\\ud83d\\ude00"`` as two surrogate code
points. Encoding such a text strictly raised out of the endpoint rule and removed every endpoint of
the file.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.rules.request_reconstruction import RequestSite
from tests.fixtures.node_requests import requests_in_node
from tests.fixtures.wpa_lane_support import analyze

PAIR = r"\ud83d\ude00"
LONE = r"\ud83d"
OTHER = 'fetch("/api/other");'


def _rows(source: str) -> tuple[dict[str, Any], Any]:
    results, context = analyze(OTHER + source, file_url="https://app.example/a.js")
    rows = {item.extracted_value: item for item in results if item.value_type == "api_endpoint"}
    assert "/api/other" in rows
    return rows, context


def _lost(context: Any) -> list[Any]:
    """Events of lost coverage, and any event of the request reconstruction."""
    return [
        event for event in context.metadata.get("analysis_incomplete", [])
        if not event.get("coverage_preserved") or event["phase"] == "request_reconstruction"
    ]


def _body(source: str) -> Any:
    rows, context = _rows(source)
    assert not _lost(context)
    return rows["/api/x"].metadata["request_reconstruction"]["body"]["text"]


def _post(body: str) -> str:
    return f'fetch("/api/x",{{method:"POST",body:{body}}});'


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (_post(f'JSON.stringify({{mood:"{PAIR}",ok:true}})'), '{"mood":"\U0001f600","ok":true}'),
        (_post(r'JSON.stringify({mood:"\ud83d"+"\ude00"})'), '{"mood":"\U0001f600"}'),
        (_post(f'JSON.stringify({{mood:"{LONE}"}})'), r'{"mood":"\ud83d"}'),
        (_post(f'JSON.stringify({{mood:"{LONE}"}},null,2)'), '{\n  "mood": "\\ud83d"\n}'),
        (_post(f'JSON.stringify({{mood:"{PAIR}"}},null,2)'), '{\n  "mood": "\U0001f600"\n}'),
        (_post(f'"mood {PAIR}"'), "mood \U0001f600"),
        (_post(f'new URLSearchParams({{m:"{PAIR}"}})'), "m=%F0%9F%98%80"),
        (_post(f'new URLSearchParams({{m:"{LONE}"}})'), "m=%EF%BF%BD"),
        (_post(f'encodeURIComponent("{PAIR}")'), "%F0%9F%98%80"),
        (_post(f'encodeURI("/{PAIR}")'), "/%F0%9F%98%80"),
        (_post(f'"n"+"{PAIR}".length'), "n2"),
        (_post(f'"n"+"{LONE}".length'), "n1"),
    ],
)
def test_the_body_is_the_text_the_script_sends(source: str, expected: str) -> None:
    assert _body(source) == expected
    ((_, _, sent),) = requests_in_node([source])[0]
    assert sent == expected


def test_a_lone_surrogate_in_a_text_body_is_the_replacement_character() -> None:
    # `fetch` converts the string to a USVString when it sends it.
    assert _body(_post(f'"mood {LONE}"')) == "mood \ufffd"


def test_encoding_a_lone_surrogate_throws_so_no_text_is_claimed() -> None:
    rows, _context = _rows(f'function f(){{fetch("/api/x",{{method:"POST",body:encodeURIComponent("{LONE}")}})}}')
    body = rows["/api/x"].metadata["request_reconstruction"]["body"]
    assert "%" not in (body["text"] or "")
    assert requests_in_node([f'fetch("/api/x",{{body:encodeURIComponent("{LONE}")}});']) == [[]]


@pytest.mark.parametrize("value", [PAIR, LONE])
@pytest.mark.parametrize(
    "client",
    [
        'axios.post("/api/x",{{m:"{0}"}});',
        'axios.post("/api/x",new URLSearchParams({{m:"{0}"}}));',
        'var x=new XMLHttpRequest();x.open("POST","/api/x");x.send(JSON.stringify({{m:"{0}"}}));',
        '$.ajax({{url:"/api/x",type:"POST",data:{{m:"{0}"}}}});',
        'fetch("/api/x",{{headers:{{"X-M":"{0}"}}}});',
        'fetch("/api/x",{{method:"POST",body:new URLSearchParams([["m","{0}"]])}});',
        '$fetch("/api/x",{{method:"POST",body:{{m:"{0}"}},query:{{q:"{0}"}}}});',
        'axios.get("/api/x",{{params:{{m:"{0}"}}}});',
    ],
)
def test_no_client_erases_the_file(client: str, value: str) -> None:
    rows, context = _rows(client.format(value))
    assert any(key.startswith("/api/x") for key in rows)
    assert not _lost(context)
    for row in rows.values():
        repr(row.metadata).encode("utf-8")


def test_a_ky_json_body_with_an_escaped_emoji() -> None:
    rows, _context = _rows(f'import ky from "ky";ky.post("/api/x",{{json:{{m:"{PAIR}"}}}});')
    assert rows["/api/x"].metadata["request_reconstruction"]["body"]["text"] == '{"m":"\U0001f600"}'


def test_one_component_that_fails_costs_only_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    original = RequestSite._build_body

    def failing(self: RequestSite) -> Any:
        if self.facts.url == "/api/x":
            "\ud83d".encode()
        return original(self)

    monkeypatch.setattr(RequestSite, "_build_body", failing)
    rows, context = _rows(_post('"a"') + _post('"b"').replace("/api/x", "/api/y"))
    assert set(rows) == {"/api/other", "/api/x", "/api/y"}
    assert rows["/api/x"].metadata["request_contract"]["method"] == "POST"
    assert rows["/api/x"].metadata["request_reconstruction"]["body"]["text"] == "{{expr#1}}"
    assert rows["/api/y"].metadata["request_reconstruction"]["body"]["text"] == "b"
    events = context.metadata["analysis_incomplete"]
    assert [
        (event["phase"], event["reason"], event["error_type"]) for event in events
    ] == [("request_reconstruction", "request_reconstruction_component_failed", "UnicodeEncodeError")]
