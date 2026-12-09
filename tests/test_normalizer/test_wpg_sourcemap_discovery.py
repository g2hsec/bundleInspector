"""WP-G (COL-03): source maps linked by response header or found at the conventional sibling."""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.core.rate_limiter import RateLimiter
from bundleInspector.normalizer.sourcemap import (
    SourceMapResolver,
    sourcemap_header_reference,
    sourcemap_probe_url,
)

VALID_MAP = (
    '{"version":3,"file":"main.js","sources":["webpack://app/./src/config.ts"],'
    '"sourcesContent":["export const TOKEN = 1;"],"names":[],"mappings":"AAAA"}'
)
SCRIPT_URL = "https://app.example.com/static/js/main.3f2a.js"


class _Response:
    def __init__(self, text: str = "", status: int = 200, headers: dict[str, str] | None = None):
        self.text = text
        self.status_code = status
        self.headers = headers or {}


class _Client:
    """Scripted client: one response per URL, every request recorded."""

    def __init__(self, responses: dict[str, _Response] | None = None, default: _Response | None = None):
        self.responses = responses or {}
        self.default = default or _Response(status=404)
        self.calls: list[str] = []

    async def get(self, url: str, headers: dict[str, str] | None = None) -> _Response:
        self.calls.append(url)
        return self.responses.get(url, self.default)

    async def aclose(self) -> None:
        return None


def _resolver(client: _Client, **kwargs: Any) -> SourceMapResolver:
    resolver = SourceMapResolver(**kwargs)
    resolver._client = client
    return resolver


# ------------------------------------------------------------------------------ header parsing


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"SourceMap": "main.3f2a.js.map"}, "main.3f2a.js.map"),
        ({"sourcemap": " /maps/main.js.map "}, "/maps/main.js.map"),
        ({"X-SourceMap": "https://maps.example.com/main.js.map"}, "https://maps.example.com/main.js.map"),
        ({"x-sourcemap": "legacy.map", "SOURCEMAP": "standard.map"}, "standard.map"),
        ({"content-type": "text/javascript", "X-SOURCEMAP": "//cdn.example.com/a.map"}, "//cdn.example.com/a.map"),
        # an unusable standard header does not hide a usable legacy one
        ({"sourcemap": "has space.map", "x-sourcemap": "ok.map"}, "ok.map"),
    ],
)
def test_header_reference_is_read_case_insensitively(headers: dict[str, str], expected: str) -> None:
    assert sourcemap_header_reference(headers) == expected


@pytest.mark.parametrize(
    "headers",
    [
        None,
        {},
        {"content-type": "text/javascript"},
        {"sourcemap": ""},
        {"sourcemap": "   "},
        {"sourcemap": "has space.map"},
        {"sourcemap": "line\nbreak.map"},
        {"sourcemap": "nul\x00.map"},
        {"sourcemap": "data:application/json;base64,e30="},
        {"sourcemap": "javascript:alert(1)"},
        {"sourcemap": "file:///etc/passwd"},
        {"sourcemap": "ftp://example.com/a.map"},
        {"sourcemap": "a" * 4097},
        {"sourcemap": 7},
        {7: "main.js.map"},
        {"sourcemap-extra": "main.js.map"},
    ],
)
def test_unusable_header_values_are_ignored(headers: Any) -> None:
    assert sourcemap_header_reference(headers) is None


@pytest.mark.parametrize(
    ("script_url", "expected"),
    [
        (SCRIPT_URL, "https://app.example.com/static/js/main.3f2a.js.map"),
        ("https://app.example.com/a.mjs?v=3#frag", "https://app.example.com/a.mjs.map?v=3"),
        ("http://app.example.com:8080/w.CJS", "http://app.example.com:8080/w.CJS.map"),
    ],
)
def test_probe_url_is_the_sibling_map_with_the_query_kept(script_url: str, expected: str) -> None:
    assert sourcemap_probe_url(script_url) == expected


@pytest.mark.parametrize(
    "script_url",
    [
        "https://app.example.com/",
        "https://app.example.com/page",
        "https://app.example.com/api/data.json",
        "https://app.example.com/main.js.map",
        "https://app.example.com/app.js/",
        "https://app.example.com/?__bi_inline=0&__bi_h=abc",
        "file:///c:/app/main.js",
        "//app.example.com/main.js",
        "main.js",
        "http://[::1/main.js",
    ],
)
def test_only_script_urls_have_a_probe_target(script_url: str) -> None:
    assert sourcemap_probe_url(script_url) is None


# ---------------------------------------------------------------------- header-declared maps


async def test_header_reference_is_resolved_relative_to_the_script() -> None:
    target = "https://app.example.com/static/js/main.3f2a.js.map"
    client = _Client({target: _Response(VALID_MAP)})
    resolver = _resolver(client)

    info = await resolver.resolve_reference("main.3f2a.js.map", SCRIPT_URL)

    assert info is not None and info.url == target
    assert client.calls == [target]
    assert resolver.get_original_sources(info) == {
        "webpack://app/./src/config.ts": "export const TOKEN = 1;"
    }
    assert resolver.last_diagnostic.status == "resolved"


async def test_missing_header_declared_map_is_a_reported_failure() -> None:
    client = _Client()
    resolver = _resolver(client)

    assert await resolver.resolve_reference("main.3f2a.js.map", SCRIPT_URL) is None
    assert resolver.last_diagnostic.status == "failed"
    assert resolver.last_diagnostic.discovered is True
    assert resolver.last_diagnostic.reason == "http_status"
    assert resolver.last_diagnostic.http_status == 404


async def test_header_declared_map_stays_behind_scope_and_url_guards() -> None:
    client = _Client(default=_Response(VALID_MAP))
    scoped = _resolver(client, is_allowed=lambda url: url.startswith("https://app.example.com/"))

    assert await scoped.resolve_reference("https://other.example.net/a.map", SCRIPT_URL) is None
    assert scoped.last_diagnostic.reason == "out_of_scope_url"
    unsupported = _resolver(client)
    assert await unsupported.resolve_reference("ftp://maps.example.com/a.map", SCRIPT_URL) is None
    assert unsupported.last_diagnostic.reason == "unsafe_url"
    assert client.calls == []


async def test_header_declared_map_on_an_internal_host_is_fetched() -> None:
    references = ["http://169.254.169.254/latest.map", "http://127.0.0.1/a.map", "http://10.0.0.5/a.map"]
    client = _Client(default=_Response(VALID_MAP))

    for reference in references:
        resolver = _resolver(client)
        assert await resolver.resolve_reference(reference, SCRIPT_URL) is not None
        assert resolver.last_diagnostic.status == "resolved"
    assert client.calls == references


async def test_directive_resolution_is_unchanged_by_the_shared_reference_path() -> None:
    target = "https://app.example.com/static/js/out.map"
    client = _Client({target: _Response(VALID_MAP)})
    resolver = _resolver(client)

    info = await resolver.resolve("x=1;\n//# sourceMappingURL=out.map", SCRIPT_URL)
    absent = await resolver.resolve("x=1;", SCRIPT_URL)

    assert info is not None and info.url == target
    assert absent is None and resolver.last_diagnostic.status == "not_found"
    assert client.calls == [target]  # a script without a directive causes no request


# ------------------------------------------------------------------------------------ probing


async def test_probe_finds_a_published_sibling_map() -> None:
    target = f"{SCRIPT_URL}.map"
    client = _Client({target: _Response(VALID_MAP)})
    resolver = _resolver(client)

    info = await resolver.probe(SCRIPT_URL)

    assert info is not None and info.url == target
    assert client.calls == [target]
    assert resolver.last_diagnostic.status == "resolved"
    assert resolver.last_diagnostic.discovered is True


@pytest.mark.parametrize(
    "response",
    [
        _Response(status=404),
        _Response(status=403),
        _Response(status=401),
        _Response(status=500),
        _Response(status=429),
        # catch-all SPA route answering 200 for every path
        _Response("<!doctype html><html><body>app shell</body></html>"),
        _Response('{"error":"not found"}'),
        _Response('{"version":3}'),
        _Response('{"version":2,"mappings":"AAAA","sources":[]}'),
        _Response('["mappings"]'),
        _Response('{"mappings": not json'),
        _Response(""),
    ],
    ids=[
        "404", "403", "401", "500", "429", "html-shell", "json-error", "bare-version",
        "wrong-version", "json-array", "broken-json", "empty",
    ],
)
async def test_probe_miss_is_never_a_failure(response: _Response) -> None:
    client = _Client(default=response)
    resolver = _resolver(client, max_retries=3, retry_delay=0)

    assert await resolver.probe(SCRIPT_URL) is None
    # Nothing announced a map: the outcome is "not found", and the probe was sent exactly once
    # even though retries are configured for declared maps.
    assert resolver.last_diagnostic.status == "not_found"
    assert resolver.last_diagnostic.discovered is False
    assert resolver.last_diagnostic.reason is None
    assert client.calls == [f"{SCRIPT_URL}.map"]


async def test_probe_follows_a_redirect_only_to_a_real_map() -> None:
    target = f"{SCRIPT_URL}.map"
    login = "https://app.example.com/login"
    to_login = _Client({
        target: _Response(status=302, headers={"location": login}),
        login: _Response("<html>sign in</html>"),
    })
    resolver = _resolver(to_login)

    assert await resolver.probe(SCRIPT_URL) is None
    assert resolver.last_diagnostic.status == "not_found"
    assert to_login.calls == [target, login]


async def test_probe_stays_behind_scope_url_size_and_rate_limit_policy(monkeypatch) -> None:
    client = _Client(default=_Response(VALID_MAP))
    out_of_scope = _resolver(client, is_allowed=lambda url: False)
    assert await out_of_scope.probe(SCRIPT_URL) is None
    assert out_of_scope.last_diagnostic.status == "not_found"
    unsupported = _resolver(client)
    assert await unsupported.probe("ftp://cdn.example.com/app.js") is None
    assert unsupported.last_diagnostic.status == "not_found"
    assert client.calls == []  # none of the above reached the network

    internal = ["http://127.0.0.1/app.js", "http://10.0.0.5/app.js", "http://169.254.169.254/a.js"]
    for script in internal:
        assert await _resolver(client).probe(script) is not None
    assert client.calls == [f"{script}.map" for script in internal]

    acquired: list[str] = []

    class Limiter(RateLimiter):
        async def acquire(self, url: str) -> None:
            acquired.append(url)

    limited = _resolver(client, rate_limiter=Limiter())
    assert await limited.probe(SCRIPT_URL) is not None
    assert acquired == [f"{SCRIPT_URL}.map"]

    monkeypatch.setattr(SourceMapResolver, "MAX_SOURCEMAP_BYTES", 16)
    oversized = _resolver(_Client(default=_Response(VALID_MAP)))
    assert await oversized.probe(SCRIPT_URL) is None
    assert oversized.last_diagnostic.status == "not_found"


async def test_probe_network_error_is_a_single_silent_miss() -> None:
    class FailingClient:
        calls = 0

        async def get(self, url: str, headers: dict[str, str] | None = None) -> _Response:
            type(self).calls += 1
            raise OSError("connection reset")

    resolver = SourceMapResolver(max_retries=5, retry_delay=0)
    resolver._client = FailingClient()

    assert await resolver.probe(SCRIPT_URL) is None
    assert resolver.last_diagnostic.status == "not_found"
    assert FailingClient.calls == 1


async def test_non_script_url_is_not_probed_at_all() -> None:
    client = _Client(default=_Response(VALID_MAP))
    resolver = _resolver(client)

    assert await resolver.probe("https://app.example.com/dashboard") is None
    assert await resolver.probe_sourcemap_content("https://app.example.com/?__bi_inline=0") is None
    assert client.calls == []
    assert resolver.last_diagnostic.status == "not_found"


# ------------------------------------------------------------------- maps as published in the wild

_BYTE_ORDER_MARK = chr(0xFEFF)
_RAW_NEWLINE_MAP = (
    '{"version":3,"file":"main.js","sources":["webpack://app/./src/config.ts"],'
    '"sourcesContent":["export const A = 1;\nexport const B = 2;\n\tconst c = 3;\n"],'
    '"names":[],"mappings":"AAAA"}'
)
_EXPECTED_SOURCE = {"webpack://app/./src/config.ts": "export const A = 1;\nexport const B = 2;\n\tconst c = 3;\n"}


@pytest.mark.parametrize(
    "content",
    [
        _RAW_NEWLINE_MAP,  # raw line breaks / tabs inside a string (not valid JSON)
        ")]}'\n" + VALID_MAP,  # the XSSI guard line the specification tells consumers to skip
        ")]}\n" + VALID_MAP,
        "  )]}' xssi guard\r\n" + VALID_MAP,
        _BYTE_ORDER_MARK + VALID_MAP,
        _BYTE_ORDER_MARK + ")]}'\n" + _RAW_NEWLINE_MAP,
    ],
    ids=["raw-control-characters", "xssi", "xssi-short", "xssi-crlf", "bom", "bom-xssi-raw"],
)
def test_map_with_a_harmless_json_deviation_is_still_read(content: str) -> None:
    resolver = SourceMapResolver()

    info = resolver.parse_content(content, url="https://app.example.com/main.js.map")

    assert info is not None
    assert resolver.last_diagnostic.status == "resolved"
    assert resolver.get_original_sources(info) in (
        _EXPECTED_SOURCE,
        {"webpack://app/./src/config.ts": "export const TOKEN = 1;"},
    )


@pytest.mark.parametrize(
    "content",
    [
        ")]}'\nnot a map",
        ")]}'" + VALID_MAP,  # no line break: skipping the guard line leaves nothing
        ")]}'\n[" + VALID_MAP + "]",
        _RAW_NEWLINE_MAP[:-1],  # truncated
        _RAW_NEWLINE_MAP.replace('"version":3', '"version":2'),
        '{"version":3,"mappings":"AAAA","sources":["a.ts"],"sourcesContent":["unterminated]}',
        "<html>\n)]}'\n" + VALID_MAP,
    ],
)
def test_tolerance_does_not_turn_other_content_into_a_map(content: str) -> None:
    resolver = SourceMapResolver()

    assert resolver.parse_content(content, url="https://app.example.com/main.js.map") is None
    assert resolver.last_diagnostic.status == "failed"
    assert resolver.last_diagnostic.reason == "malformed_sourcemap"


async def test_header_linked_and_probed_maps_tolerate_the_same_deviations() -> None:
    target = f"{SCRIPT_URL}.map"
    declared = _resolver(_Client({target: _Response(_RAW_NEWLINE_MAP)}))
    info = await declared.resolve_reference("main.3f2a.js.map", SCRIPT_URL)
    assert info is not None and declared.get_original_sources(info) == _EXPECTED_SOURCE

    guarded = _resolver(_Client({target: _Response(")]}'\n" + _RAW_NEWLINE_MAP)}))
    probed = await guarded.probe(SCRIPT_URL)
    assert probed is not None and guarded.get_original_sources(probed) == _EXPECTED_SOURCE
    assert guarded.last_diagnostic.status == "resolved"
