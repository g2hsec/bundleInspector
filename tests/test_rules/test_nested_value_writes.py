"""A value written into a nested object or array after its creation is the value that is sent.

`config.headers.accept = x`, `rows[0].n = 2` and `body.list.push(item)` change a literal inside
another one. Reading only the outer literal reported the first spelling with high confidence. The
expected bodies and headers are the ones Node sends for the same source.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.fixtures.node_requests import requests_in_node
from tests.fixtures.wpa_lane_support import analyze

BODIES = [
    'var a=[{n:"x"}];a[0].n="new";axios.post("/api/x",a);',
    'var a={v:{n:"x"}};a.v.n="new";axios.post("/api/x",a);',
    'var a={v:["x"]};a.v[0]="new";axios.post("/api/x",a);',
    'var a={v:["x"]};a.v.push("new");axios.post("/api/x",a);',
    'var a=[["x"]];a[0].push("new");axios.post("/api/x",a);',
    'var a={v:{n:"x"}};var b=a.v;b.n="new";axios.post("/api/x",a);',
    'var a={list:[1]};Object.assign(a.list,[2]);axios.post("/api/x",a);',
    'var a={u:{t:[{q:1}]}};a.u.t[0].q=2;axios.post("/api/x",a);',
    'var a=[{v:{id:"x"}}];a[0].v.id="new";axios.post("/api/x",a);',
    'var o={id:"x"};var a=[o,o];o.id="new";axios.post("/api/x",a);',
    'var a={a:{b:{c:{d:{e:{f:{g:{h:{i:{j:{k:"x"}}}}}}}}}}};a.a.b.c.d.e.f.g.h.i.j.k="new";axios.post("/api/x",a);',
    'var a={v:{n:"x"}};a.v={n:"y"};a.v.n="new";axios.post("/api/x",a);',
    'var a={v:{n:"x"}};delete a.v.n;axios.post("/api/x",a);',
    'var a={v:{n:"x"},w:1};axios.post("/api/x",a);a.v.n="late";',
]

HEADERS = [
    ('var c={headers:{A:"1"}};c.headers.A="2";fetch("/api/x",c);', [("A", "2")]),
    ('var c={headers:{A:"1"}};c.headers.B="2";fetch("/api/x",c);', [("A", "1"), ("B", "2")]),
    ('var h={A:"1"};h.A="2";fetch("/api/x",{headers:h});', [("A", "2")]),
    ('var c={headers:{A:"1"}};c.headers={A:"2"};fetch("/api/x",c);', [("A", "2")]),
    ('var c={headers:{A:"1"}};c.headers.A="2";axios.get("/api/x",c);', [("A", "2")]),
    ('var c={url:"/api/x",method:"POST",headers:{A:"1"},data:{x:1}};c.data.x=2;c.headers.A="2";axios(c);', [("A", "2")]),
]


def _reconstruction(source: str) -> tuple[dict[str, Any], str]:
    results, _context = analyze(source, file_url="https://app.example/a.js")
    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.extracted_value == "/api/x"
    return row.metadata["request_reconstruction"], row.confidence.value


def test_nested_writes_reach_the_body_node_sends() -> None:
    observed = requests_in_node(BODIES)
    for source, rows in zip(BODIES, observed, strict=True):
        request, confidence = _reconstruction(source)
        assert ([("POST", "/api/x", request["body"]["text"])], confidence) == (rows, "high"), source


@pytest.mark.parametrize(("source", "expected"), HEADERS)
def test_nested_writes_reach_the_headers(source: str, expected: list[tuple[str, str]]) -> None:
    request, _confidence = _reconstruction(source)
    spelled = [(item["name"], item["value"]) for item in request["headers"] if item["source"] != "default"]
    assert spelled == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('var a=[{n:"x"}];a[i].n="new";axios.post("/api/x",a);', "{{a}}"),
        ('var a={v:g()};a.v.n="new";axios.post("/api/x",a);', '{"v":"{{expr#1}}"}'),
        ('var a={v:{}};a.v.me=a;axios.post("/api/x",a);', '{"v":{"me":"{{expr#1}}"}}'),
        # the same literal, never changed: spelled as it is
        ('var a=[{id:p,n:1}];axios.post("/api/x",a);', '[{"id":"{{p}}","n":1}]'),
    ],
)
def test_an_unknown_nested_write_is_a_placeholder(source: str, expected: str) -> None:
    request, _confidence = _reconstruction(source)
    assert request["body"]["text"] == expected


def test_a_document_nested_deeper_than_ordinary_data_stays_exact() -> None:
    depth = 14
    source = "var a=" + '{"v":' * depth + "1" + "}" * depth + ';axios.post("/api/x",a);'
    request, confidence = _reconstruction(source)
    assert (request["body"]["text"], confidence) == ('{"v":' * depth + "1" + "}" * depth, "high")


def test_a_listener_that_changes_a_nested_url_keeps_the_assumed_one() -> None:
    # The nested object is changed by a listener that may not have run: the spelled URL stays the
    # assumption it was, at medium confidence.
    source = (
        "class C{}const send=fetch;const box={child:{url:'/api/x'}};"
        "document.addEventListener('tick',()=>{box.child.url='/api/after'});"
        "function run(o){opaque();send(box.child.url)}run(new C());"
    )
    results, _context = analyze(source, file_url="https://app.example/a.js")
    assert [
        (item.extracted_value, item.confidence.value) for item in results if item.value_type == "api_endpoint"
    ] == [("/api/x", "medium")]
