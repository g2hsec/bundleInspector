"""FIX-RX: one over-long integer never rejects a target-served JSON document.

Python refuses to convert an integer of more than `sys.get_int_max_str_digits()` (4300) digits and
`json.loads` lets that ValueError through as a plain ValueError, not a JSONDecodeError. Before FIX-RX
(reproduced with these tests on the pre-edit snapshot):
* the manifest collector caught only JSONDecodeError/RecursionError: a manifest served with such a
  number raised out of `collect()`, and the orchestrator's `_run_phase` re-raises, so the crawl
  stage failed and every later manifest path and chunk-directory probe was skipped;
* the source-map normalizer, the `__NEXT_DATA__` build-id reader and the parser's JSON-in-a-string
  recovery caught the ValueError and silently dropped the whole document: every original source of
  the map, the Next.js build manifest, every string of the JSON value.
`JSON.parse` reads such a number as a double; `loads_json_text` does the same.

Hermetic: name resolution is replaced by a failing fake and HTTP goes to `httpx.MockTransport`.
"""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any

import httpx
import pytest
from bs4 import BeautifulSoup

from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import _next_build_manifest_url
from bundleInspector.config import CrawlerConfig
from bundleInspector.core.text_decode import json_integer_value, loads_json_text
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.parser.js_parser import JSParser
from tests.fixtures.runtime_traits import at_the_usual_recursion_limit

_HUGE = "1" * 5000
_HUGE_NEGATIVE = "-" + "9" * 5000


@pytest.fixture(autouse=True)
def _no_name_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(f"unexpected DNS query for {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


def test_plain_json_loads_rejects_the_document() -> None:
    with pytest.raises(ValueError) as caught:
        json.loads("[" + _HUGE + "]")

    assert not isinstance(caught.value, json.JSONDecodeError)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(_HUGE, float("inf"), id="huge_positive"),
        pytest.param(_HUGE_NEGATIVE, float("-inf"), id="huge_negative"),
        pytest.param("4" * 4300, int("4" * 4300), id="at_the_limit_exact"),
        pytest.param("-0", 0, id="negative_zero"),
        pytest.param("12", 12, id="ordinary"),
    ],
)
def test_json_integer_value_reads_integers_as_json_parse(text: str, expected: Any) -> None:
    value = json_integer_value(text)

    assert value == expected
    assert type(value) is type(expected)


def test_loads_json_text_keeps_the_document_and_every_other_value() -> None:
    document = (
        '{"a": ' + _HUGE + ', "b": "/static/app.js", "c": ' + _HUGE_NEGATIVE
        + ', "d": 12, "e": [1.5, 1e999, null, true]}'
    )

    assert loads_json_text(document) == {
        "a": float("inf"),
        "b": "/static/app.js",
        "c": float("-inf"),
        "d": 12,
        "e": [1.5, float("inf"), None, True],
    }


@pytest.mark.parametrize(
    "text",
    ['{"a": 1, "b": [true, null, "x"]}', "[" + "7" * 4300 + "]", '"\\ud800"', "3"],
)
def test_loads_json_text_matches_json_loads_on_every_document_it_accepts(text: str) -> None:
    assert loads_json_text(text) == json.loads(text)


def test_loads_json_text_still_rejects_syntax_errors_and_unbounded_nesting() -> None:
    with pytest.raises(json.JSONDecodeError):
        loads_json_text('{"a": ' + _HUGE + ", }")
    with pytest.raises(RecursionError):
        at_the_usual_recursion_limit(lambda: loads_json_text("[" * 100_000 + "]" * 100_000))


def test_manifest_collector_keeps_collecting_past_a_manifest_with_an_overlong_number() -> None:
    first = json.dumps({"main.js": "/static/js/main.abc.js"})[:-1] + ', "size": ' + _HUGE + "}"
    second = json.dumps({"vendor.js": "/static/js/vendor.def.js"})
    bodies = {
        "https://example.com/asset-manifest.json": first,
        "https://example.com/manifest.json": second,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = bodies.get(str(request.url))
        if body is None:
            return httpx.Response(404, request=request)
        headers = {"content-type": "application/json"}
        return httpx.Response(200, headers=headers, content=body.encode(), request=request)

    collector = ManifestCollector(CrawlerConfig(max_retries=0, probe_chunk_directories=False))
    collector._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def collect() -> list[str]:
        scope = ScopePolicy.from_seed_urls(["https://example.com/"])
        try:
            return [ref.url async for ref in collector.collect("https://example.com/", scope)]
        finally:
            await collector._client.aclose()

    urls = asyncio.run(collect())

    assert urls == [
        "https://example.com/static/js/main.abc.js",
        "https://example.com/static/js/vendor.def.js",
    ]


@pytest.mark.parametrize(
    "field",
    [
        pytest.param('"x_google_ignoreList": [' + _HUGE + "]", id="ignore_list"),
        pytest.param('"x_build": {"stamp": ' + _HUGE_NEGATIVE + "}", id="vendor_field"),
    ],
)
def test_source_map_with_an_overlong_number_keeps_its_original_sources(field: str) -> None:
    content = (
        '{"version": 3, "file": "app.js", "sources": ["webpack://app/src/a.ts"], '
        '"sourcesContent": ["export const key = 1;"], "names": [], "mappings": "AAAA", '
        + field
        + "}"
    )

    info = SourceMapResolver()._parse_sourcemap_json(content, False, "https://example.com/app.js.map")

    assert info is not None
    assert info.sources == ["webpack://app/src/a.ts"]
    assert info.sources_content == ["export const key = 1;"]


def test_source_map_section_offset_beyond_int_text_limit_is_still_rejected() -> None:
    content = (
        '{"version": 3, "sections": [{"offset": {"line": ' + _HUGE + ', "column": 0}, '
        '"map": {"version": 3, "sources": ["a.ts"], "names": [], "mappings": "AAAA"}}]}'
    )

    assert SourceMapResolver()._parse_sourcemap_json(content, False, None) is None


def test_next_data_with_an_overlong_number_keeps_the_build_manifest() -> None:
    next_data = '{"buildId": "b1d", "props": {"pageProps": {"count": ' + _HUGE + "}}}"
    soup = BeautifulSoup(
        '<html><body><script id="__NEXT_DATA__" type="application/json">'
        + next_data
        + "</script></body></html>",
        "lxml",
    )

    assert _next_build_manifest_url(soup, "https://example.com/page") == (
        "https://example.com/_next/static/b1d/_buildManifest.js"
    )


def test_json_in_a_js_string_with_an_overlong_number_keeps_its_strings() -> None:
    value = '{"endpoint": "/api/v1/users", "n": ' + _HUGE + ', "list": ["/api/v1/orders"]}'

    assert list(JSParser._json_string_values(value)) == [
        "endpoint",
        "/api/v1/users",
        "n",
        "list",
        "/api/v1/orders",
    ]
