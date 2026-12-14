"""FIX-G R2-06: source-map requests follow redirects only as the crawler's policy allows.

`crawler.follow_redirects` / `crawler.max_redirects` bound every map request - declared,
header-linked and probed - and never raise the resolver's own bound (`MAX_REDIRECTS`). Every hop
that is followed is still scope- and request-URL-checked. The isolated preparation path takes the
policy from the configuration; an in-process resolver takes it from its constructor.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage.models import JSAsset

ORIGIN = "https://example.test"
MAP = json.dumps({"version": 3, "sources": ["src/x.ts"], "sourcesContent": ["var x = 1;"], "mappings": "AAAA"})


class _Response:
    def __init__(self, status: int, *, location: str | None = None, text: str = "") -> None:
        self.status_code = status
        self.headers = {"location": location} if location else {}
        self.text = text


class _Client:
    """Answers from a URL table; every request is recorded."""

    def __init__(self, responses: dict[str, _Response]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    async def get(self, url: str, **_kwargs: Any) -> _Response:
        self.calls.append(url)
        return self.responses.get(url, _Response(404))


def _chain(length: int) -> dict[str, _Response]:
    """``/m0.map`` redirects to ``/m1.map`` ... ``/m<length>.map``, which is the map."""
    responses = {
        f"{ORIGIN}/m{index}.map": _Response(302, location=f"/m{index + 1}.map") for index in range(length)
    }
    responses[f"{ORIGIN}/m{length}.map"] = _Response(200, text=MAP)
    return responses


def _resolver(client: _Client, **policy: Any) -> SourceMapResolver:
    resolver = SourceMapResolver(**policy)
    resolver._client = client
    return resolver


async def test_disabled_redirects_stop_at_the_first_redirect() -> None:
    client = _Client(_chain(1))
    resolver = _resolver(client, follow_redirects=False)

    assert await resolver.resolve_reference("m0.map", f"{ORIGIN}/app.js") is None
    assert client.calls == [f"{ORIGIN}/m0.map"]
    assert resolver.last_diagnostic.status == "failed"
    assert resolver.last_diagnostic.reason == "redirect_not_followed"


@pytest.mark.parametrize(("max_redirects", "followed"), [(0, 0), (1, 1), (3, 3), (5, 5), (10, 5)])
async def test_redirect_limit_is_the_smaller_of_the_policy_and_the_resolver_bound(
    max_redirects: int, followed: int
) -> None:
    client = _Client(_chain(6))
    resolver = _resolver(client, max_redirects=max_redirects)

    assert await resolver.resolve_reference("m0.map", f"{ORIGIN}/app.js") is None
    assert client.calls == [f"{ORIGIN}/m{index}.map" for index in range(followed + 1)]
    assert resolver.last_diagnostic.reason == "redirect_limit"


async def test_policy_that_allows_the_chain_resolves_the_final_map() -> None:
    client = _Client(_chain(2))
    resolver = _resolver(client, follow_redirects=True, max_redirects=2)

    info = await resolver.resolve_reference("m0.map", f"{ORIGIN}/app.js")

    assert info is not None and info.url == f"{ORIGIN}/m2.map"
    assert len(client.calls) == 3


async def test_default_resolver_keeps_its_previous_redirect_bound() -> None:
    client = _Client(_chain(6))
    resolver = _resolver(client)

    assert (resolver.follow_redirects, resolver.max_redirects) == (True, SourceMapResolver.MAX_REDIRECTS)
    assert await resolver.resolve_reference("m0.map", f"{ORIGIN}/app.js") is None
    assert len(client.calls) == SourceMapResolver.MAX_REDIRECTS + 1


async def test_a_request_can_tighten_but_never_loosen_the_resolver_policy() -> None:
    tightened = _Client(_chain(1))
    resolver = _resolver(tightened)
    assert await resolver._fetch_sourcemap_content(f"{ORIGIN}/m0.map", follow_redirects=False) is None
    assert tightened.calls == [f"{ORIGIN}/m0.map"]
    assert resolver.last_diagnostic.reason == "redirect_not_followed"

    strict = _Client(_chain(1))
    resolver = _resolver(strict, follow_redirects=False, max_redirects=0)
    assert (
        await resolver._fetch_sourcemap_content(f"{ORIGIN}/m0.map", follow_redirects=True, max_redirects=5)
        is None
    )
    assert strict.calls == [f"{ORIGIN}/m0.map"]


async def test_probe_under_a_disabled_redirect_policy_is_a_plain_miss() -> None:
    client = _Client({f"{ORIGIN}/static/app.js.map": _Response(302, location="/maps/final.map"),
                      f"{ORIGIN}/maps/final.map": _Response(200, text=MAP)})
    resolver = _resolver(client)

    assert await resolver.probe_sourcemap_content(f"{ORIGIN}/static/app.js", follow_redirects=False) is None
    assert client.calls == [f"{ORIGIN}/static/app.js.map"]
    assert resolver.last_diagnostic.status == "not_found"

    followed = await resolver.probe_sourcemap_content(f"{ORIGIN}/static/app.js")
    assert followed is not None and followed[1] == f"{ORIGIN}/maps/final.map"


async def test_every_followed_hop_is_still_url_checked() -> None:
    client = _Client({f"{ORIGIN}/m0.map": _Response(302, location="ftp://maps.example.test/m1.map")})
    resolver = _resolver(client, follow_redirects=True, max_redirects=5)

    assert await resolver.resolve_reference("m0.map", f"{ORIGIN}/app.js") is None
    assert client.calls == [f"{ORIGIN}/m0.map"]
    assert resolver.last_diagnostic.reason == "unsafe_redirect"


async def test_a_followed_hop_to_an_internal_address_is_requested() -> None:
    metadata = "http://169.254.169.254/latest/meta-data/app.js.map"
    client = _Client({
        f"{ORIGIN}/m0.map": _Response(302, location=metadata),
        metadata: _Response(200, text=MAP),
    })
    resolver = _resolver(client, follow_redirects=True, max_redirects=5)

    info = await resolver.resolve_reference("m0.map", f"{ORIGIN}/app.js")

    assert info is not None and info.url == metadata
    assert client.calls == [f"{ORIGIN}/m0.map", metadata]


# ------------------------------------------------------- isolated normalize stage (worker path)


class _Network:
    def __init__(self, monkeypatch, responses: dict[str, httpx.Response]) -> None:
        self.responses = responses
        self.calls: list[str] = []
        original = httpx.AsyncClient

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            self.calls.append(url)
            response = self.responses.get(url)
            if response is None:
                return httpx.Response(404, request=request)
            return httpx.Response(response.status_code, headers=response.headers,
                                  content=response.content, request=request)

        def client(**kwargs: Any) -> httpx.AsyncClient:
            kwargs["transport"] = httpx.MockTransport(handler)
            return original(**kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", client)


def _asset(path: str, body: str, headers: dict[str, str]) -> JSAsset:
    content = body.encode()
    return JSAsset(
        id=f"fixg-map-{hashlib.sha256(path.encode()).hexdigest()[:12]}",
        url=f"{ORIGIN}{path}",
        content=content,
        size=len(content),
        content_hash=hashlib.sha256(content).hexdigest(),
        headers={"content-type": "application/javascript", **headers},
        is_first_party=True,
        status_code=200,
    )


@pytest.mark.parametrize(
    ("crawler", "reason"),
    [
        ({"follow_redirects": False}, "redirect_not_followed"),
        # F-05 §6.2: first-party hops are uncounted by default; this pins the bounded redirect limit.
        ({"max_redirects": 0, "first_party_unbounded": False}, "redirect_limit"),
    ],
)
async def test_isolated_preparation_applies_the_crawler_redirect_policy_to_every_map_request(
    tmp_path, monkeypatch, crawler: dict[str, Any], reason: str
) -> None:
    redirect = {"location": f"{ORIGIN}/maps/final.map"}
    network = _Network(monkeypatch, {
        f"{ORIGIN}/maps/declared.map": httpx.Response(302, headers=redirect),
        f"{ORIGIN}/maps/header.map": httpx.Response(302, headers=redirect),
        f"{ORIGIN}/static/plain.js.map": httpx.Response(302, headers=redirect),
        f"{ORIGIN}/maps/final.map": httpx.Response(200, text=MAP),
    })
    declared = _asset("/static/declared.js", "var d=1;\n//# sourceMappingURL=/maps/declared.map\n", {})
    header = _asset("/static/header.js", "var h=1;", {"sourcemap": "/maps/header.map"})
    plain = _asset("/static/plain.js", "var p=1;", {})
    owner = Orchestrator(Config(
        cache_dir=tmp_path / "cache",
        job_id=f"fixg-redirect-{reason}",
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"use_headless": False, "rate_limit": 0, "max_retries": 0, **crawler},
        parser={"beautify": False, "resolve_sourcemaps": True},
        performance={"execution": "isolated", "workers": 1},
    ))
    for asset in (declared, header, plain):
        assert await owner._persist_asset(asset)

    await owner._stage_normalize([declared, header, plain])

    assert f"{ORIGIN}/maps/final.map" not in network.calls
    assert sorted(network.calls) == sorted([
        f"{ORIGIN}/maps/declared.map", f"{ORIGIN}/maps/header.map", f"{ORIGIN}/static/plain.js.map",
    ])
    assert not any(asset.has_sourcemap for asset in (declared, header, plain))
    failures = [issue for issue in owner._completeness_issues if issue.code == "sourcemap_resolution_failed"]
    # The declared and the header-linked map were announced and could not be followed; the
    # probe was speculative, so its redirect is a plain miss.
    assert sum(issue.affected_count for issue in failures) == 2
    assert {issue.details["reason"] for issue in failures} == {reason}
    assert all(issue.retryable is False for issue in failures)
