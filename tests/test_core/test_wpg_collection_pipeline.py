"""WP-G: end-to-end collection of a production-shaped webpack site with the real collectors.

The site is served from memory through httpx's mock transport (no sockets, no DNS). It mirrors a
real deployment: a runtime chunk whose chunk map is the only place the lazy chunks are named, a
worker and a service worker registered from the entry chunk, and a source map that is linked
only by a response header.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.models import LoadMethod

ORIGIN = "https://portal.example.test"
# Assembled at runtime so no credential-shaped literal is stored in the repository.
FAKE_GITHUB_TOKEN = "ghp_" + "R8xvT2mQ9pL4kZ7wY3nB6cF1hJ5sD0aG2eUi"
INTERNAL_HOST = "jenkins.acme-corp.internal"

INDEX_HTML = (
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>Portal</title>"
    '<link rel="modulepreload" href="/assets/vendor.mjs">'
    '<script>window.__CONFIG__={apiBase:"/api/v2"};</script>'
    '</head><body><div id="root"></div>'
    '<script src="/static/js/runtime.4a1b.js"></script>'
    '<script src="/static/js/main.3f2a.js"></script>'
    "</body></html>"
)
RUNTIME_JS = (
    '(()=>{"use strict";var e={},r={};function t(o){var n=r[o];if(void 0!==n)return n.exports;'
    "var a=r[o]={exports:{}};return e[o](a,a.exports,t),a.exports}t.m=e,"
    't.u=e=>"static/js/"+({217:"admin",399:"billing"}[e]||e)+"."'
    '+{217:"1111aaaa",399:"2222bbbb",592:"3333cccc"}[e]+".chunk.js",t.p="/";self.__wr=t})();'
)
MAIN_JS = (
    "(self.webpackChunkacme=self.webpackChunkacme||[]).push([[179],{100:function(e,t,n){"
    'fetch("/api/v1/me").then(function(e){return e.json()});'
    'var r=[{path:"/",c:0},{path:"/admin",lazy:function(){return n.e(217).then(n.bind(n,217))}}];'
    '"serviceWorker"in navigator&&navigator.serviceWorker.register("/sw.js");'
    'var w=new Worker("/static/js/worker.7a7a.js");window.__routes=r}}]);'
)


def _chunk(chunk_id: int, endpoint: str) -> str:
    return (
        f"(self.webpackChunkacme=self.webpackChunkacme||[]).push([[{chunk_id}],"
        f'{{{chunk_id}:function(e,t,n){{fetch("{endpoint}",{{method:"POST"}})}}}}]);'
    )


def _site() -> dict[str, tuple[str, str, dict[str, str]]]:
    source_map = json.dumps({
        "version": 3,
        "file": "main.3f2a.js",
        "sources": ["webpack://acme/./src/secret/config.ts"],
        "sourcesContent": [
            f'export const ADMIN_TOKEN = "{FAKE_GITHUB_TOKEN}";\n'
            f'export const INTERNAL = "https://{INTERNAL_HOST}/job/deploy";\n'
        ],
        "names": [],
        "mappings": "AAAA",
    })
    # Served the way hand-rolled build tooling writes it: raw line breaks inside the
    # `sourcesContent` string. That is not strict JSON, and the sources must still be read.
    source_map = source_map.replace(chr(92) + "n", chr(10))
    javascript = "application/javascript"
    return {
        "/": ("text/html; charset=utf-8", INDEX_HTML, {}),
        "/asset-manifest.json": (
            "application/json",
            json.dumps({
                "files": {
                    "main.js": "/static/js/main.3f2a.js",
                    "static/js/billing.2222bbbb.chunk.js": "/static/js/billing.2222bbbb.chunk.js",
                },
                "entrypoints": ["static/js/runtime.4a1b.js", "static/js/main.3f2a.js"],
            }),
            {},
        ),
        "/assets/vendor.mjs": (javascript, 'export const v="1.0.0";fetch("/api/v1/vendor/ping");', {}),
        "/static/js/runtime.4a1b.js": (javascript, RUNTIME_JS, {}),
        "/static/js/main.3f2a.js": (javascript, MAIN_JS, {"SourceMap": "main.3f2a.js.map"}),
        "/static/js/main.3f2a.js.map": ("application/json", source_map, {}),
        "/static/js/admin.1111aaaa.chunk.js": (javascript, _chunk(217, "/api/v1/admin/users/delete"), {}),
        "/static/js/billing.2222bbbb.chunk.js": (javascript, _chunk(399, "/api/v1/billing/refund"), {}),
        "/static/js/592.3333cccc.chunk.js": (javascript, _chunk(592, "/api/v1/internal/toggles"), {}),
        "/static/js/worker.7a7a.js": (
            javascript,
            'self.onmessage=function(e){fetch("/api/v1/worker/compute",{method:"POST",body:e.data})};',
            {},
        ),
        "/sw.js": (javascript, 'self.addEventListener("fetch",function(e){});fetch("/api/v1/sw/register");', {}),
    }


SCRIPT_PATHS = (
    "/assets/vendor.mjs",
    "/static/js/592.3333cccc.chunk.js",
    "/static/js/admin.1111aaaa.chunk.js",
    "/static/js/billing.2222bbbb.chunk.js",
    "/static/js/main.3f2a.js",
    "/static/js/runtime.4a1b.js",
    "/static/js/worker.7a7a.js",
    "/sw.js",
)


class _MemorySite:
    def __init__(self, monkeypatch) -> None:
        self.files = _site()
        self.requests: list[str] = []
        original = httpx.AsyncClient

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == "GET"  # collection never issues a state-changing request
            assert request.url.host == "portal.example.test"
            path = request.url.raw_path.decode("ascii")
            self.requests.append(path)
            entry = self.files.get(path)
            if entry is None:
                return httpx.Response(404, request=request)
            content_type, body, headers = entry
            return httpx.Response(
                200,
                headers={"content-type": content_type, **headers},
                content=body.encode("utf-8"),
                request=request,
            )

        def client(**kwargs: Any) -> httpx.AsyncClient:
            kwargs["transport"] = httpx.MockTransport(handler)
            return original(**kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", client)
        monkeypatch.setattr(orchestrator_module, "is_url_safe", lambda *_a, **_k: (True, "OK"))


def _config(tmp_path, name: str, *, isolated: bool, **overrides: Any) -> Config:
    crawler = {
        "use_headless": False,
        "max_depth": 0,
        "rate_limit": 0,
        "max_retries": 0,
        **overrides.pop("crawler", {}),
    }
    parser = {"beautify": False, **overrides.pop("parser", {})}
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=name,
        scope={"third_party_policy": "skip"},
        crawler=crawler,
        parser=parser,
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_static_scan_collects_every_script_and_the_header_linked_source_map(
    tmp_path, monkeypatch, isolated: bool
) -> None:
    site = _MemorySite(monkeypatch)
    owner = Orchestrator(_config(tmp_path, f"site-{int(isolated)}", isolated=isolated))

    report = await owner.run([f"{ORIGIN}/"])

    collected = {asset.url for asset in report.assets}
    expected = {f"{ORIGIN}{path}" for path in SCRIPT_PATHS}
    assert expected <= collected
    assert len(collected - expected) == 1  # plus the page's inline configuration script
    methods = {asset.url: {entry.method for entry in asset.provenance} for asset in report.assets}
    # Named only by the runtime chunk map (no manifest lists them).
    assert methods[f"{ORIGIN}/static/js/admin.1111aaaa.chunk.js"] == {LoadMethod.DYNAMIC_IMPORT}
    assert methods[f"{ORIGIN}/static/js/592.3333cccc.chunk.js"] == {LoadMethod.DYNAMIC_IMPORT}
    # Worker scripts load as LoadMethod.WORKER so their URLs resolve against themselves (F02 §13.2).
    assert LoadMethod.WORKER in methods[f"{ORIGIN}/static/js/worker.7a7a.js"]
    assert LoadMethod.WORKER in methods[f"{ORIGIN}/sw.js"]

    requests = Counter(site.requests)
    # Every script and the declared map travel over the wire exactly once.
    for path in (*SCRIPT_PATHS, "/static/js/main.3f2a.js.map"):
        assert requests[path] == 1, path
    assert not {"/_buildManifest.js", "/_ssgManifest.js", "/_next/static/chunks/webpack.js"} & set(requests)

    main = next(asset for asset in report.assets if asset.url.endswith("/main.3f2a.js"))
    assert main.has_sourcemap and main.sourcemap_url == f"{ORIGIN}/static/js/main.3f2a.js.map"
    virtual = [finding for finding in report.findings if finding.metadata.get("virtual_source")]
    assert any(FAKE_GITHUB_TOKEN in finding.extracted_value for finding in virtual)
    assert any(INTERNAL_HOST in finding.extracted_value for finding in report.findings)

    collection_loss = {
        "download_http_rejected",
        "download_policy_skip",
        "download_transient_failure",
        "dependency_frontier_truncated",
        "dependency_frontier_ir_failed",
        "sourcemap_resolution_failed",
        "max_js_files_reached",
    }
    assert not collection_loss & {issue.code for issue in report.completeness.issues}


async def test_speculative_requests_follow_the_configured_probe_policy(tmp_path, monkeypatch) -> None:
    site = _MemorySite(monkeypatch)
    owner = Orchestrator(
        _config(
            tmp_path,
            "site-quiet",
            isolated=False,
            crawler={"probe_chunk_directories": False},
            parser={"probe_sourcemaps": False},
        )
    )

    report = await owner.run([f"{ORIGIN}/"])

    requests = Counter(site.requests)
    misses = sorted(path for path in requests if path not in site.files)
    # Only the fixed build-manifest paths remain as speculative requests.
    assert misses == [
        "/.vite/manifest.json",
        "/build/asset-manifest.json",
        "/manifest.json",
        "/static/asset-manifest.json",
        "/static/js/main.js",
        "/webpack-manifest.json",
    ]
    # The declared map is still honored; nothing asks for an undeclared one.
    assert [path for path in requests if path.endswith(".map")] == ["/static/js/main.3f2a.js.map"]
    assert {f"{ORIGIN}{path}" for path in SCRIPT_PATHS} <= {asset.url for asset in report.assets}


async def test_default_probes_are_bounded_and_never_reported_as_lost_coverage(tmp_path, monkeypatch) -> None:
    site = _MemorySite(monkeypatch)
    owner = Orchestrator(_config(tmp_path, "site-default", isolated=False))

    report = await owner.run([f"{ORIGIN}/"])

    requests = Counter(site.requests)
    probes = sorted(path for path in requests if path.endswith(".map"))
    # One sibling request per fetched first-party script without a declared map; the inline
    # script and the header-linked entry chunk are not probed.
    assert probes == sorted(
        [f"{path}.map" for path in SCRIPT_PATHS if path != "/static/js/main.3f2a.js"]
        + ["/static/js/main.3f2a.js.map"]
    )
    assert all(count == 1 for count in requests.values())
    assert "sourcemap_resolution_failed" not in {issue.code for issue in report.completeness.issues}


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_request_urls_are_absolute_in_the_page_or_worker_that_ran_them(
    tmp_path, monkeypatch, isolated: bool
) -> None:
    """F02 §13.2: a document script resolves against its page, a worker against itself."""
    _MemorySite(monkeypatch)
    owner = Orchestrator(_config(tmp_path, f"site-urls-{int(isolated)}", isolated=isolated))

    report = await owner.run([f"{ORIGIN}/"])

    # README §4.2 (C1): a request finding's absolute URLs live in `request_reconstruction.url`.
    absolute = {
        finding.extracted_value: [
            (entry["url"], entry["basis"], entry["page_url"])
            for entry in finding.metadata["request_reconstruction"]["url"]["absolute"]
        ]
        for finding in report.findings
        if finding.value_type == "api_endpoint"
        and finding.metadata.get("request_reconstruction", {}).get("url", {}).get("absolute")
    }
    assert absolute["/api/v1/me"] == [(f"{ORIGIN}/api/v1/me", "page_relative", f"{ORIGIN}/")]
    assert absolute["/api/v1/admin/users/delete"] == [
        (f"{ORIGIN}/api/v1/admin/users/delete", "page_relative", f"{ORIGIN}/"),
    ]
    worker = f"{ORIGIN}/static/js/worker.7a7a.js"
    assert absolute["/api/v1/worker/compute"] == [
        (f"{ORIGIN}/api/v1/worker/compute", "worker_relative", worker),
    ]
    assert absolute["/api/v1/sw/register"] == [
        (f"{ORIGIN}/api/v1/sw/register", "worker_relative", f"{ORIGIN}/sw.js"),
    ]
    # Listed only by the build manifest: no document is known to run it, so nothing is guessed.
    assert "/api/v1/billing/refund" not in absolute
    assert all(
        finding.extracted_value.startswith("/api/")
        for finding in report.findings
        if finding.value_type == "api_endpoint"
    )
