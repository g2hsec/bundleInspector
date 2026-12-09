"""Response-budget and resolver-deadline regressions for the pinned HTTP transport."""

from __future__ import annotations

import asyncio
import gzip
import time
import zlib

import httpx
import pytest

from bundleInspector.core import safe_http


class _StreamResponse:
    def __init__(self, status: int, chunks: list[bytes], *, location: str | None = None):
        self.status_code = status
        self.headers = {"location": location} if location else {}
        self.extensions: dict[str, object] = {}
        self._chunks = chunks
        self.chunks_read = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def aiter_bytes(self):
        for chunk in self._chunks:
            self.chunks_read += 1
            yield chunk


class _StreamClient:
    def __init__(self, responses: list[_StreamResponse]):
        self.responses = responses
        self.calls: list[str] = []

    def stream(self, _method: str, url: str, **_kwargs):
        self.calls.append(url)
        return self.responses[len(self.calls) - 1]


class _WireStream(httpx.AsyncByteStream):
    def __init__(self, content):
        self.content = content
        self.read = False
        self.closed = False

    async def __aiter__(self):
        self.read = True
        yield self.content[:7]
        yield self.content[7:]

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize(("locations", "reason", "calls"), [
    (["/other", "https://EXAMPLE.com:443/start#new"], "redirect_loop", 2),
    ([f"/step/{i}" for i in range(21)], "redirect_ceiling", 21),
])
async def test_redirect_guard_stops_before_reissuing_a_get(locations, reason, calls):
    client = _StreamClient([_StreamResponse(302, [], location=loc) for loc in locations])
    with pytest.raises(httpx.TooManyRedirects, match=reason):
        await safe_http.get_with_safe_redirects(
            client, "https://example.com/start", follow_redirects=True,
            max_redirects=100, max_response_bytes=1,
        )
    assert len(client.calls) == calls


@pytest.mark.parametrize(('coding', 'compress'), [('gzip', gzip.compress), ('deflate', zlib.compress)])
@pytest.mark.parametrize('limit', [4, 1024])
@pytest.mark.asyncio
async def test_bounded_response_decodes_once_and_preserves_wire_headers(coding, compress, limit):
    source = b'1+1;'
    encoded = compress(source)
    stream = _WireStream(encoded)
    headers = {'content-encoding': coding, 'content-length': str(len(encoded)),
               'content-type': 'application/javascript; charset=utf-8', 'etag': '"wire-version"'}
    transport = httpx.MockTransport(lambda request: httpx.Response(200, headers=headers, stream=stream, request=request))
    async with httpx.AsyncClient(transport=transport) as client:
        response = await safe_http.get_with_safe_redirects(
            client, 'https://example.com/asset.js',
            follow_redirects=False, max_redirects=0, max_response_bytes=limit,
        )
    assert response.content == source
    assert response.text == '1+1;'
    assert b''.join(response.iter_bytes()) == source
    assert response.headers == httpx.Headers(headers)
    assert stream.closed


@pytest.mark.asyncio
async def test_compressed_response_limit_counts_decoded_bytes():
    source = b'a' * 4096
    encoded = gzip.compress(source)
    stream = _WireStream(encoded)
    transport = httpx.MockTransport(lambda request: httpx.Response(
        200, headers={'content-encoding': 'gzip', 'content-length': str(len(encoded))},
        stream=stream, request=request,
    ))
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(safe_http.ResponseTooLarge):
            await safe_http.get_with_safe_redirects(
                client, 'https://example.com/asset.js',
                follow_redirects=False, max_redirects=0, max_response_bytes=128,
            )
    assert stream.closed


@pytest.mark.asyncio
async def test_compressed_redirect_body_stays_unread():
    stream = _WireStream(b'not-valid-gzip')
    transport = httpx.MockTransport(lambda request: httpx.Response(
        302, headers={'content-encoding': 'gzip', 'location': '/destination'}, stream=stream, request=request,
    ))
    async with httpx.AsyncClient(transport=transport) as client:
        response = await safe_http.get_with_safe_redirects(
            client, 'https://example.com/asset.js',
            follow_redirects=False, max_redirects=0, max_response_bytes=128,
        )
    assert response.status_code == 302
    assert response.content == b''
    assert response.headers['content-encoding'] == 'gzip'
    assert not stream.read
    assert stream.closed


@pytest.mark.asyncio
async def test_redirect_body_is_unread_and_final_decoded_body_is_capped(monkeypatch) -> None:
    monkeypatch.setattr(safe_http, "is_url_safe", lambda *_args, **_kwargs: (True, "OK"))
    redirect = _StreamResponse(302, [b"redirect-body"], location="/final")
    final = _StreamResponse(200, [b"1234", b"5678"])
    client = _StreamClient([redirect, final])

    with pytest.raises(safe_http.ResponseTooLarge):
        await safe_http.get_with_safe_redirects(
            client,
            "https://example.com/start",
            follow_redirects=True,
            max_redirects=2,
            max_response_bytes=5,
        )

    assert client.calls == ["https://example.com/start", "https://example.com/final"]
    assert redirect.chunks_read == 0
    assert final.chunks_read == 2


@pytest.mark.asyncio
async def test_dns_resolution_obeys_timeout_without_unbounded_wait(monkeypatch) -> None:
    def slow_resolver(_host: str, _port: int) -> list[str]:
        time.sleep(0.15)
        return ["203.0.113.10"]

    monkeypatch.setattr(safe_http, "_resolve_validated_addresses", slow_resolver)
    started = time.perf_counter()
    with pytest.raises(TimeoutError):
        await safe_http.resolve_validated_addresses(
            "slow.example",
            443,
            timeout=0.01,
        )
    assert time.perf_counter() - started < 0.1
    # Let the non-cancellable resolver thread finish; its retained semaphore slot is released by
    # the worker callback rather than by the timed-out caller.
    await asyncio.sleep(0.2)
