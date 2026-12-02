"""WP-G (COL-04): manifest probes target real paths; Next.js manifests come from the document."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import (
    MultiPageStaticCollector,
    StaticCollector,
    _next_build_manifest_url,
)
from bundleInspector.config import CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.storage.models import LoadMethod

ORIGIN = "https://example.com"
BUILD_ID = "Xy9_build-ID.42"


def _scope(policy: ThirdPartyPolicy = ThirdPartyPolicy.SKIP) -> ScopePolicy:
    config = ScopeConfig(third_party_policy=policy)
    config.add_seed_domain(f"{ORIGIN}/")
    return ScopePolicy(config)


class _RecordingClient:
    """Answers 404 for everything and records what was requested."""

    def __init__(self, responses: dict[str, httpx.Response] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[str] = []

    async def get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response:
        self.calls.append(url)
        request = httpx.Request("GET", url)
        response = self.responses.get(url)
        if response is None:
            return httpx.Response(404, request=request)
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            content=response.content,
            request=request,
        )

    async def aclose(self) -> None:
        return None


def _next_page(
    *,
    build_id: Any = BUILD_ID,
    asset_prefix: str | None = None,
    script_prefix: str = "",
    manifest_tags: bool = False,
    extra: str = "",
) -> str:
    data: dict[str, Any] = {"props": {"pageProps": {"buildId": "nested-not-the-build"}}, "page": "/"}
    if build_id is not None:
        data["buildId"] = build_id
    if asset_prefix is not None:
        data["assetPrefix"] = asset_prefix
    tags = [
        f'<script src="{script_prefix}/_next/static/chunks/webpack-0a1b.js" defer></script>',
        f'<script src="{script_prefix}/_next/static/chunks/main-2c3d.js" defer></script>',
    ]
    if manifest_tags:
        tags.append(
            f'<script src="{script_prefix}/_next/static/{BUILD_ID}/_buildManifest.js" defer></script>'
        )
        tags.append(
            f'<script src="{script_prefix}/_next/static/{BUILD_ID}/_ssgManifest.js" defer></script>'
        )
    return (
        "<!doctype html><html><head>"
        + "".join(tags)
        + extra
        + '</head><body><div id="__next"></div>'
        + f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(data)}</script>'
        + "</body></html>"
    )


async def _static_refs(html: str, url: str = f"{ORIGIN}/dashboard") -> list[Any]:
    collector = StaticCollector(CrawlerConfig())
    request = httpx.Request("GET", url)

    async def request_page(_url: str, _scope: ScopePolicy) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            content=html.encode("utf-8"),
            request=request,
        )

    collector._client = object()
    collector._request = request_page
    return [ref async for ref in collector.collect(url, _scope())]


# ----------------------------------------------------------------------------- manifest probes


def test_never_valid_next_paths_are_no_longer_probed() -> None:
    paths = set(ManifestCollector.MANIFEST_PATHS)

    assert not {"/_buildManifest.js", "/_ssgManifest.js", "/_next/static/chunks/webpack.js"} & paths
    # CRA / webpack / Vite manifest probes are kept.
    assert {
        "/asset-manifest.json",
        "/manifest.json",
        "/webpack-manifest.json",
        "/static/asset-manifest.json",
        "/build/asset-manifest.json",
        "/.vite/manifest.json",
    } <= paths


async def test_manifest_phase_requests_only_real_manifest_paths_and_chunk_directories() -> None:
    collector = ManifestCollector(CrawlerConfig(max_retries=0))
    client = _RecordingClient()
    collector._client = client

    refs = [ref async for ref in collector.collect(f"{ORIGIN}/app", _scope())]

    assert refs == []
    requested = {url.removeprefix(ORIGIN) for url in client.calls}
    assert not any("_buildManifest" in path or "_ssgManifest" in path for path in requested)
    assert "/_next/static/chunks/webpack.js" not in requested
    assert requested == {*ManifestCollector.MANIFEST_PATHS, *ManifestCollector.CHUNK_DIRS}
    assert len(client.calls) == len(requested)  # each probe is sent once


async def test_chunk_directory_probes_can_be_disabled() -> None:
    collector = ManifestCollector(CrawlerConfig(max_retries=0, probe_chunk_directories=False))
    client = _RecordingClient(
        {
            f"{ORIGIN}/asset-manifest.json": httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=b'{"files":{"main.js":"/static/js/main.3f2a.js"}}',
            ),
            # A listing that would be parsed if the directory were requested.
            f"{ORIGIN}/static/js/": httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b'<a href="listed.js">listed.js</a>',
            ),
        }
    )
    collector._client = client

    refs = [ref async for ref in collector.collect(f"{ORIGIN}/app", _scope())]

    assert [ref.url for ref in refs] == [f"{ORIGIN}/static/js/main.3f2a.js"]
    assert {url.removeprefix(ORIGIN) for url in client.calls} == set(ManifestCollector.MANIFEST_PATHS)


async def test_chunk_directory_listing_is_still_used_by_default() -> None:
    collector = ManifestCollector(CrawlerConfig(max_retries=0))
    client = _RecordingClient(
        {
            f"{ORIGIN}/static/js/": httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b'<a href="listed.js">listed.js</a>',
            ),
        }
    )
    collector._client = client

    refs = [ref async for ref in collector.collect(f"{ORIGIN}/app", _scope())]

    assert [(ref.url, ref.method) for ref in refs] == [
        (f"{ORIGIN}/static/js/listed.js", LoadMethod.MANIFEST)
    ]


# ------------------------------------------------------------------ Next.js manifest derivation


async def test_next_build_manifest_is_derived_from_next_data_build_id() -> None:
    refs = await _static_refs(_next_page())
    manifest = [ref for ref in refs if ref.method == LoadMethod.MANIFEST]

    assert [ref.url for ref in manifest] == [
        f"{ORIGIN}/_next/static/{BUILD_ID}/_buildManifest.js"
    ]
    assert manifest[0].initiator == manifest[0].load_context == f"{ORIGIN}/dashboard"
    # Script tags are still collected as before.
    assert f"{ORIGIN}/_next/static/chunks/main-2c3d.js" in {ref.url for ref in refs}


async def test_next_manifest_follows_asset_prefix_and_base_path_of_the_script_tags() -> None:
    cdn = await _static_refs(_next_page(script_prefix="https://cdn.example.com/site-a"))
    base_path = await _static_refs(_next_page(script_prefix="/docs"))

    assert f"https://cdn.example.com/site-a/_next/static/{BUILD_ID}/_buildManifest.js" in {
        ref.url for ref in cdn
    }
    assert f"{ORIGIN}/docs/_next/static/{BUILD_ID}/_buildManifest.js" in {
        ref.url for ref in base_path
    }


async def test_next_manifest_uses_declared_asset_prefix_without_script_tags() -> None:
    html = (
        '<html><body><script id="__NEXT_DATA__" type="application/json">'
        + json.dumps({"buildId": BUILD_ID, "assetPrefix": "/static-root/"})
        + "</script></body></html>"
    )
    plain = (
        '<html><body><script id="__NEXT_DATA__" type="application/json">'
        + json.dumps({"buildId": BUILD_ID})
        + "</script></body></html>"
    )

    assert [ref.url for ref in await _static_refs(html)] == [
        f"{ORIGIN}/static-root/_next/static/{BUILD_ID}/_buildManifest.js"
    ]
    assert [ref.url for ref in await _static_refs(plain)] == [
        f"{ORIGIN}/_next/static/{BUILD_ID}/_buildManifest.js"
    ]


async def test_existing_manifest_script_tag_is_not_duplicated() -> None:
    refs = await _static_refs(_next_page(manifest_tags=True))
    manifest_url = f"{ORIGIN}/_next/static/{BUILD_ID}/_buildManifest.js"
    matching = [ref for ref in refs if ref.url == manifest_url]

    # One reference per discovery path of the same resource (script tag + derived manifest).
    assert sorted(ref.method.value for ref in matching) == ["manifest", "script_tag"]


async def test_build_id_is_recovered_from_a_sibling_ssg_manifest_tag() -> None:
    html = (
        "<html><head>"
        f'<script src="/_next/static/{BUILD_ID}/_ssgManifest.js" defer></script>'
        "</head><body></body></html>"
    )
    refs = await _static_refs(html)

    assert f"{ORIGIN}/_next/static/{BUILD_ID}/_buildManifest.js" in {ref.url for ref in refs}


@pytest.mark.parametrize(
    "build_id",
    [None, "", 7, ["x"], "..", ".", "a/b", "../../etc", "has space", "x" * 129, "%2e%2e", "a?b"],
)
async def test_unusable_build_ids_never_produce_a_request_target(build_id: Any) -> None:
    refs = await _static_refs(_next_page(build_id=build_id))

    assert not any(ref.method == LoadMethod.MANIFEST for ref in refs)
    assert not any("_buildManifest" in ref.url for ref in refs)


@pytest.mark.parametrize(
    "document",
    [
        # no Next.js markers at all
        '<html><head><script src="/static/js/main.js"></script></head></html>',
        # a nested `buildId` is application data, not the build id
        '<html><body><script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"buildId":"nested"}}</script></body></html>',
        # malformed / non-object / pathological payloads
        '<html><body><script id="__NEXT_DATA__" type="application/json">{not json</script></body></html>',
        '<html><body><script id="__NEXT_DATA__" type="application/json">["buildId","x"]</script></body></html>',
        '<html><body><script id="__NEXT_DATA__" type="application/json">'
        + "[" * 20000
        + "</script></body></html>",
        # a different element that merely mentions the id
        '<html><body><div id="__NEXT_DATA__">{"buildId":"abc"}</div></body></html>',
    ],
)
async def test_documents_without_a_real_build_id_derive_nothing(document: str) -> None:
    refs = await _static_refs(document)

    assert not any("_buildManifest" in ref.url for ref in refs)


async def test_out_of_scope_manifest_target_is_not_emitted() -> None:
    refs = await _static_refs(_next_page(script_prefix="https://cdn.other-tenant.net"))

    assert not any("_buildManifest" in ref.url for ref in refs)


def test_manifest_url_derivation_is_pure_and_honors_base_href() -> None:
    from bs4 import BeautifulSoup

    html = (
        '<html><head><base href="https://example.com/app/">'
        '<script src="_next/static/chunks/main.js"></script></head><body>'
        '<script id="__NEXT_DATA__" type="application/json">{"buildId":"b1"}</script>'
        "</body></html>"
    )
    soup = BeautifulSoup(html, "lxml")

    assert (
        _next_build_manifest_url(soup, "https://example.com/other/page")
        == "https://example.com/app/_next/static/b1/_buildManifest.js"
    )


async def test_multipage_static_crawl_emits_and_resumes_the_derived_manifest() -> None:
    config = CrawlerConfig(max_depth=1, max_pages=5)
    pages = {
        f"{ORIGIN}/": _next_page(extra='<a href="/about">About</a>'),
        f"{ORIGIN}/about": _next_page(),
    }

    def build() -> MultiPageStaticCollector:
        collector = MultiPageStaticCollector(config)

        async def request_page(url: str, _scope: ScopePolicy) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=pages[url].encode("utf-8"),
                request=httpx.Request("GET", url),
            )

        collector._collector._client = object()
        collector._collector._request = request_page
        return collector

    first = build()
    states: list[dict[str, Any]] = []
    first.on_page_complete = states.append
    refs = [ref async for ref in first.collect(f"{ORIGIN}/", _scope())]
    manifest_url = f"{ORIGIN}/_next/static/{BUILD_ID}/_buildManifest.js"
    manifests = [ref for ref in refs if ref.url == manifest_url]

    # Emitted once per page that implies it; the orchestrator coalesces them into one download.
    assert [ref.initiator for ref in manifests] == [f"{ORIGIN}/", f"{ORIGIN}/about"]
    assert all(ref.method == LoadMethod.MANIFEST for ref in manifests)

    # A checkpoint taken while the landing page was in flight restores the derived reference.
    inflight = next(state for state in states if "inflight_page" in state and state["inflight_page"].get("refs_complete"))
    resumed = build()
    resumed.load_resume_state(inflight)
    resumed_refs = [ref async for ref in resumed.collect(f"{ORIGIN}/", _scope())]
    assert manifest_url in {ref.url for ref in resumed_refs}
