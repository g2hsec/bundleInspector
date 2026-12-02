"""Production-shape acceptance tests for initial collection (WP-M, GOV-01; issues COL-01..COL-04).

These tests are the end-to-end oracle for the collection work package (WP-G). They are written
test-first: against the pre-upgrade source most of them fail, each for the issue named in its test
name. They deliberately drive the collection pipeline through the seams the existing suite already
uses (``Orchestrator._stage_parse`` + ``Orchestrator._expand_dependency_frontier`` with a stubbed
``_download_js``, ``Orchestrator._download_js`` + ``_stage_normalize`` with an ``httpx.MockTransport``,
and ``ManifestCollector`` / ``StaticCollector`` with an injected client), so the assertions do not
depend on the internal API that WP-G chooses for ``parser/bundle_runtime.py``.

No test performs network I/O: every HTTP exchange is answered by an in-memory handler. Fixture
assets live in ``tests/fixtures/production_shapes/site`` and contain synthetic values only.
Headless route exploration (COL-05) and re-download avoidance (COL-06) need a real browser and are
covered by WP-G's own suite; they are intentionally not part of this module.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
import pytest
from pydantic import ValidationError

from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import StaticCollector
from bundleInspector.config import Config, CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.models import Category, JSAsset, JSReference

SITE = Path(__file__).resolve().parents[1] / "fixtures" / "production_shapes" / "site"
HOST = "static.northwind-shop.com"
ORIGIN = f"https://{HOST}"


def _site_text(name: str) -> str:
    return (SITE / name).read_text(encoding="utf-8")


def _normalized(url: str) -> str:
    """Compare URLs independent of percent-encoding of characters such as ``[``/``]``."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{unquote(parts.path)}"


def _orchestrator_config(tmp_path: Path, job_id: str, **parser: Any) -> Config:
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=job_id,
        scope={"allowed_domains": [HOST]},
        crawler={"max_js_files": 100, "max_retries": 0, "rate_limit": 0, "use_headless": False},
        parser={"beautify": False, "resolve_sourcemaps": False, **parser},
        performance={"execution": "legacy", "workers": 1},
    )


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


async def _expand_frontier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    root_url: str,
    root_source: str,
    served: Mapping[str, str],
) -> list[str]:
    """Run the real parse + dependency-frontier stages and return every URL the frontier fetched.

    ``served`` maps absolute URLs to JavaScript bodies; any other URL behaves like a missing file.
    """
    orchestrator = Orchestrator(_orchestrator_config(tmp_path, f"wpm-frontier-{len(served)}"))
    orchestrator._seed_urls = [root_url]
    monkeypatch.setattr(orchestrator, "_persist_asset", _noop)
    monkeypatch.setattr(orchestrator, "_persist_ast", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)
    monkeypatch.setattr(orchestrator.rate_limiter, "acquire", _noop)
    requested: list[str] = []
    served_by_url = {_normalized(url): body for url, body in served.items()}

    async def download(ref: JSReference) -> JSAsset | None:
        requested.append(ref.url)
        body = served_by_url.get(_normalized(ref.url))
        if body is None:
            return None
        asset = JSAsset(
            url=ref.url,
            content=body.encode("utf-8"),
            provenance=orchestrator._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset

    monkeypatch.setattr(orchestrator, "_download_js", download)
    root = JSAsset(url=root_url, content=root_source.encode("utf-8"))
    root.compute_hash()
    await orchestrator._stage_parse([root])
    await orchestrator._expand_dependency_frontier([JSReference(url=root_url)], [root])
    return [_normalized(url) for url in requested]


def _missing(expected: list[str], requested: list[str]) -> list[str]:
    return [url for url in expected if _normalized(url) not in requested]


# --------------------------------------------------------------------------------------------
# COL-01: webpack runtime chunk maps are evaluated statically
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("runtime_name", "runtime_url", "expected_chunks"),
    [
        pytest.param(
            "runtime.4a1b.js",
            f"{ORIGIN}/static/js/runtime.4a1b.js",
            [
                f"{ORIGIN}/static/js/admin.1111aaaa.chunk.js",
                f"{ORIGIN}/static/js/billing.2222bbbb.chunk.js",
                f"{ORIGIN}/static/js/592.3333cccc.chunk.js",
            ],
            id="cra-runtime-named-and-numeric-chunks",
        ),
        pytest.param(
            "../runtime_chunk_map.js",
            f"{ORIGIN}/static/js/runtime-main.77ab.js",
            [
                f"{ORIGIN}/static/js/admin-panel.8f3a2b1c.chunk.js",
                f"{ORIGIN}/static/js/billing.4d5e6f70.chunk.js",
                f"{ORIGIN}/static/js/internal-tools.a9b8c7d6.chunk.js",
                f"{ORIGIN}/static/js/733.11223344.chunk.js",
            ],
            id="webpack5-function-call-runtime",
        ),
    ],
)
async def test_col01_webpack5_runtime_chunk_map_enqueues_every_lazy_chunk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    runtime_name: str,
    runtime_url: str,
    expected_chunks: list[str],
) -> None:
    served = {
        f"{ORIGIN}/static/js/admin.1111aaaa.chunk.js": _site_text("admin.1111aaaa.chunk.js"),
        f"{ORIGIN}/static/js/billing.2222bbbb.chunk.js": _site_text("billing.2222bbbb.chunk.js"),
        f"{ORIGIN}/static/js/592.3333cccc.chunk.js": _site_text("592.3333cccc.chunk.js"),
    }
    requested = await _expand_frontier(
        tmp_path, monkeypatch, runtime_url, _site_text(runtime_name), served,
    )
    missing = _missing(expected_chunks, requested)
    assert not missing, (
        f"COL-01: webpack runtime chunk map was not evaluated; missing chunk URLs {missing}; "
        f"frontier requested {requested}"
    )


async def test_col01_webpack4_jsonp_script_src_enqueues_chunks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/static/js/runtime-main.4b5a.js",
        _site_text("runtime_webpack4.js"),
        {},
    )
    expected = [
        f"{ORIGIN}/static/js/3.9c1d2e3f.chunk.js",
        f"{ORIGIN}/static/js/7.4b5a6c7d.chunk.js",
    ]
    missing = _missing(expected, requested)
    assert not missing, (
        f"COL-01: webpack 4 jsonpScriptSrc chunk map was not evaluated; missing {missing}; "
        f"frontier requested {requested}"
    )


async def test_col01_auto_public_path_resolves_against_runtime_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/assets/runtime~app.9f1e.js",
        _site_text("runtime_auto_public_path.js"),
        {},
    )
    expected = [f"{ORIGIN}/assets/js/reports.5a5a5a5a.js", f"{ORIGIN}/assets/js/77.6b6b6b6b.js"]
    missing = _missing(expected, requested)
    assert not missing, (
        f"COL-01: publicPath 'auto' must resolve against the runtime script directory; missing "
        f"{missing}; frontier requested {requested}"
    )


async def test_col01_css_chunk_map_is_never_enqueued_as_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Precision guard: ``miniCssF`` stylesheet chunks are not JavaScript dependencies."""
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/static/js/runtime-main.77ab.js",
        (SITE.parent / "runtime_chunk_map.js").read_text(encoding="utf-8"),
        {},
    )
    stylesheets = [url for url in requested if url.endswith(".css")]
    assert not stylesheets, f"COL-01: CSS chunks must not be fetched as scripts: {stylesheets}"


# --------------------------------------------------------------------------------------------
# COL-02: non-import dependencies (workers, service workers, importScripts, Vite deps, Next)
# --------------------------------------------------------------------------------------------


async def test_col02_worker_and_service_worker_registrations_are_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/static/js/main.3f2a.js",
        _site_text("main.3f2a.js"),
        {
            f"{ORIGIN}/sw.js": _site_text("sw.js"),
            f"{ORIGIN}/static/js/worker.7a7a.js": _site_text("worker.7a7a.js"),
        },
    )
    expected = [f"{ORIGIN}/sw.js", f"{ORIGIN}/static/js/worker.7a7a.js"]
    missing = _missing(expected, requested)
    assert not missing, (
        f"COL-02: Worker / serviceWorker.register targets were not followed; missing {missing}; "
        f"frontier requested {requested}"
    )


async def test_col02_module_worker_shared_worker_and_import_scripts_are_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/assets/app-1f2e.mjs",
        _site_text("worker_bootstrap.js"),
        {f"{ORIGIN}/sw-with-imports.js": _site_text("sw_with_imports.js")},
    )
    expected = [
        f"{ORIGIN}/assets/search.worker-1c2d3e4f.js",
        f"{ORIGIN}/static/js/presence.shared-77aa88bb.js",
        f"{ORIGIN}/sw-with-imports.js",
        f"{ORIGIN}/static/js/workbox-core-9f8e7d6c.js",
        f"{ORIGIN}/static/js/sw-routes-1a2b3c4d.js",
    ]
    missing = _missing(expected, requested)
    assert not missing, (
        f"COL-02: new Worker(new URL(..., import.meta.url)) / SharedWorker / service worker "
        f"importScripts were not followed; missing {missing}; frontier requested {requested}"
    )


async def test_col02_vite_map_deps_dependencies_are_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/assets/index-2b3c4d5e.js",
        _site_text("vite_entry_map_deps.js"),
        {},
    )
    missing = _missing([f"{ORIGIN}/assets/vendor-charts-0a1b2c3d.js"], requested)
    assert not missing, (
        f"COL-02: __vite__mapDeps dependency arrays were not followed; missing {missing}; "
        f"frontier requested {requested}"
    )


async def test_col02_vite_dynamic_import_control_and_stylesheet_dependency_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control + precision guard: the existing dynamic-import edge keeps working, CSS never fetched."""
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/assets/index-2b3c4d5e.js",
        _site_text("vite_entry_map_deps.js"),
        {},
    )
    assert _normalized(f"{ORIGIN}/assets/AdminPanel-7c1d2e3f.js") in requested, (
        f"COL-02 control: dynamic import() edge must keep being followed; requested {requested}"
    )
    stylesheets = [url for url in requested if url.endswith(".css")]
    assert not stylesheets, f"COL-02: mapDeps stylesheets must not be fetched as scripts: {stylesheets}"


async def test_col02_next_build_manifest_page_chunks_are_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = await _expand_frontier(
        tmp_path,
        monkeypatch,
        f"{ORIGIN}/_next/static/K2a9x7Qe1Lm/_buildManifest.js",
        _site_text("next_build_manifest_asset.js"),
        {},
    )
    expected = [
        f"{ORIGIN}/_next/static/chunks/pages/admin/users-4d5e6f7a8b9c.js",
        f"{ORIGIN}/_next/static/chunks/pages/account/[id]/billing-7a8b9c0d1e2f.js",
        f"{ORIGIN}/_next/static/chunks/675-ccc333ddd444.js",
    ]
    missing = _missing(expected, requested)
    assert not missing, (
        f"COL-02: Next.js _buildManifest.js page chunks (resolved against /_next/) were not "
        f"followed; missing {missing}; frontier requested {requested}"
    )


# --------------------------------------------------------------------------------------------
# COL-03: SourceMap / X-SourceMap response headers and <script>.map probing
# --------------------------------------------------------------------------------------------

_MAIN_URL = f"{ORIGIN}/static/js/main.3f2a.js"
_MAP_URL = f"{ORIGIN}/static/js/main.3f2a.js.map"


def _decoded_map_token() -> str:
    """The synthetic GitHub token embedded in the fixture map's ``sourcesContent``."""
    sources = json.loads(_site_text("main.3f2a.js.map.json"))["sourcesContent"][0]
    marker = 'token: "'
    start = sources.index(marker) + len(marker)
    return sources[start:sources.index('"', start)]


async def _download_and_normalize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    js_headers: Mapping[str, str],
    job_id: str,
    parser: Mapping[str, Any],
) -> tuple[Orchestrator, JSAsset, list[str]]:
    """Download ``main.3f2a.js`` through the real downloader and run the real normalize stage."""
    body = _site_text("main.3f2a.js")
    assert "sourceMappingURL" not in body, "fixture must not carry a sourceMappingURL directive"
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requests.append(url)
        if url == _MAIN_URL:
            return httpx.Response(
                200,
                content=body.encode("utf-8"),
                headers={"content-type": "application/javascript", **js_headers},
                request=request,
            )
        if url == _MAP_URL:
            return httpx.Response(
                200,
                content=_site_text("main.3f2a.js.map.json").encode("utf-8"),
                headers={"content-type": "application/json"},
                request=request,
            )
        return httpx.Response(404, request=request)

    original_client = httpx.AsyncClient

    def client(**kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(handler)
        return original_client(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    orchestrator = Orchestrator(
        _orchestrator_config(tmp_path, job_id, resolve_sourcemaps=True, **parser),
    )
    monkeypatch.setattr(orchestrator.rate_limiter, "acquire", _noop)
    orchestrator._download_client = httpx.AsyncClient(follow_redirects=False)
    try:
        asset = await orchestrator._download_js(JSReference(url=_MAIN_URL))
        assert asset is not None, f"fixture download failed; requests {requests}"
        assert await orchestrator._persist_asset(asset)
        await orchestrator._stage_normalize([asset])
    finally:
        await orchestrator._download_client.aclose()
    return orchestrator, asset, requests


async def _sourcemap_findings(orchestrator: Orchestrator, asset: JSAsset) -> list[str]:
    await orchestrator._stage_parse([asset])
    findings = await orchestrator._stage_analyze([asset])
    return [f.extracted_value for f in findings if f.category is Category.SECRET]


@pytest.mark.parametrize("header", ["SourceMap", "X-SourceMap"])
async def test_col03_sourcemap_response_header_is_honored_and_sources_analyzed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str,
) -> None:
    orchestrator, asset, requests = await _download_and_normalize(
        tmp_path,
        monkeypatch,
        js_headers={header: "main.3f2a.js.map"},
        job_id=f"wpm-map-header-{header.lower()}",
        parser={},
    )
    assert _MAP_URL in requests, (
        f"COL-03: the {header} response header was ignored; HTTP requests were {requests}"
    )
    secrets = await _sourcemap_findings(orchestrator, asset)
    assert _decoded_map_token() in secrets, (
        f"COL-03: sourcesContent of the header-referenced map was not analyzed; secrets {secrets}"
    )


async def test_col03_sourcemap_is_probed_when_no_directive_or_header_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator, asset, requests = await _download_and_normalize(
        tmp_path, monkeypatch, js_headers={}, job_id="wpm-map-probe", parser={},
    )
    assert _MAP_URL in requests, (
        f"COL-03: '<script>.map' was not probed although neither a directive nor a header "
        f"exists; HTTP requests were {requests}"
    )
    secrets = await _sourcemap_findings(orchestrator, asset)
    assert _decoded_map_token() in secrets, (
        f"COL-03: sourcesContent of the probed map was not analyzed; secrets {secrets}"
    )


async def test_col03_sourcemap_probe_respects_disabled_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    try:
        _orchestrator_config(tmp_path, "wpm-map-probe-option", probe_sourcemaps=False)
    except ValidationError as error:
        pytest.fail(f"COL-03: parser.probe_sourcemaps option is not supported: {error}")
    _orchestrator, _asset, requests = await _download_and_normalize(
        tmp_path,
        monkeypatch,
        js_headers={},
        job_id="wpm-map-probe-off",
        parser={"probe_sourcemaps": False},
    )
    assert _MAP_URL not in requests, (
        f"COL-03: parser.probe_sourcemaps=false must not probe '<script>.map'; requests {requests}"
    )


# --------------------------------------------------------------------------------------------
# COL-04: manifest probes (Next.js buildId-derived manifest, no blind fixed paths)
# --------------------------------------------------------------------------------------------


class _RecordingClient:
    """Minimal ``get``-only client double (the safe-HTTP helper accepts it, see test_manifest)."""

    def __init__(self, pages: Mapping[str, tuple[str, str]]) -> None:
        self._pages = dict(pages)
        self.requested: list[str] = []

    async def get(self, url: str, headers: Mapping[str, str] | None = None) -> httpx.Response:
        self.requested.append(url)
        request = httpx.Request("GET", url, headers=dict(headers or {}))
        page = self._pages.get(url)
        if page is None:
            return httpx.Response(404, text="", headers={"content-type": "text/plain"}, request=request)
        content_type, text = page
        return httpx.Response(200, text=text, headers={"content-type": content_type}, request=request)

    async def aclose(self) -> None:
        return None


def _analyze_scope() -> ScopePolicy:
    return ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE))


async def _manifest_requests(config: CrawlerConfig) -> list[str]:
    collector = ManifestCollector(config)
    client = _RecordingClient({})
    collector._client = client
    async for _ref in collector.collect(f"{ORIGIN}/", _analyze_scope()):
        pass
    return client.requested


async def test_col04_never_valid_next_fixed_manifest_probes_are_removed() -> None:
    requested = await _manifest_requests(CrawlerConfig())
    blind = sorted(
        url for url in requested
        if urlsplit(url).path in {"/_buildManifest.js", "/_ssgManifest.js", "/_next/static/chunks/webpack.js"}
    )
    assert not blind, f"COL-04: never-valid fixed Next.js probes are still requested: {blind}"


async def test_col04_cra_and_vite_manifest_probes_are_kept() -> None:
    """Control: removing the wrong Next.js probes must keep the valid CRA / Vite manifest probes."""
    paths = {urlsplit(url).path for url in await _manifest_requests(CrawlerConfig())}
    assert {"/asset-manifest.json", "/.vite/manifest.json"} <= paths, (
        f"COL-04 control: CRA/Vite manifest probes must remain; requested paths {sorted(paths)}"
    )


async def test_col04_chunk_directory_listing_probes_are_configurable() -> None:
    try:
        config = CrawlerConfig(probe_chunk_directories=False)
    except ValidationError as error:
        pytest.fail(f"COL-04: crawler.probe_chunk_directories option is not supported: {error}")
    paths = {urlsplit(url).path for url in await _manifest_requests(config)}
    listings = sorted(path for path in paths if path in set(ManifestCollector.CHUNK_DIRS))
    assert not listings, (
        f"COL-04: crawler.probe_chunk_directories=false must not probe directory listings: {listings}"
    )


async def test_col04_next_build_id_manifest_is_derived_from_landing_html() -> None:
    landing = _site_text("next_landing.html.txt")
    pages = {f"{ORIGIN}/": ("text/html; charset=utf-8", landing)}
    expected = f"{ORIGIN}/_next/static/K2a9x7Qe1Lm/_buildManifest.js"
    observed: set[str] = set()
    # Either collector may own buildId derivation; the oracle is the union of both.
    collectors: tuple[Callable[[], StaticCollector | ManifestCollector], ...] = (
        lambda: StaticCollector(CrawlerConfig()),
        lambda: ManifestCollector(CrawlerConfig()),
    )
    for factory in collectors:
        collector = factory()
        client = _RecordingClient(pages)
        collector._client = client
        async for ref in collector.collect(f"{ORIGIN}/", _analyze_scope()):
            observed.add(ref.url)
        observed.update(client.requested)
    assert expected in observed, (
        f"COL-04: the buildId-derived Next.js manifest {expected} was neither requested nor "
        f"enqueued; observed {sorted(observed)}"
    )
