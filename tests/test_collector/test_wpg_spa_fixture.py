"""WP-G: the functional fixture application is internally consistent and fully collectable.

The fixture (``tests/fixtures/wpg_spa_site``) is what a manual headless scan runs against; these
tests keep it honest without a browser or a socket: everything its runtime, router and entry
chunk refer to exists, and a static scan through the real collectors finds all of it.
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
from bundleInspector.parser.bundle_runtime import (
    analyze_parsed_bundle,
    extract_route_paths,
    resolve_runtime_urls,
)
from bundleInspector.parser.js_parser import JSParser
from tests.fixtures.fake_secrets import FAKE_GITHUB_PAT
from tests.fixtures.wpg_spa_site import (
    INTERNAL_HOST,
    LAZY_CHUNK_PATHS,
    ROUTES,
    SCRIPT_PATHS,
    SiteLog,
    respond,
    site_files,
    write_site,
)

ORIGIN = "https://fixture.example.test"


def _runtime_urls(path: str) -> set[str]:
    source = site_files()[path].decode("utf-8")
    result = JSParser().parse(source)
    facts = analyze_parsed_bundle(result.ast, source)
    return {
        resolved.url
        for resolved in resolve_runtime_urls(
            facts, script_url=f"{ORIGIN}{path}", document_urls=(f"{ORIGIN}/",)
        )
    }


def test_runtime_chunk_map_names_exactly_the_lazy_chunks_that_exist() -> None:
    assert _runtime_urls("/static/js/runtime.8c1d.js") == {
        f"{ORIGIN}{path}" for path in LAZY_CHUNK_PATHS
    }
    assert set(LAZY_CHUNK_PATHS) <= set(site_files())


def test_entry_chunk_names_its_worker_and_service_worker() -> None:
    assert _runtime_urls("/static/js/main.5e2b.js") == {
        f"{ORIGIN}/static/js/worker.7a7a.js",
        f"{ORIGIN}/sw.js",
    }


def test_route_table_and_nested_route_are_extractable() -> None:
    files = site_files()
    assert extract_route_paths(files["/static/js/main.5e2b.js"].decode()).paths == ROUTES
    assert extract_route_paths(files["/static/js/admin.b2b2b2b2.chunk.js"].decode()).paths == (
        "/admin/audit",
    )


def test_every_listed_script_is_served_and_documents_reference_existing_scripts() -> None:
    files = site_files()
    assert set(SCRIPT_PATHS) <= set(files)
    for document in ("/index.html", "/settings/index.html"):
        html = files[document].decode()
        referenced = [part.split('"', 1)[0] for part in html.split('src="')[1:]]
        assert referenced and all(path in files for path in referenced)
    source_map = json.loads(files["/static/js/main.5e2b.js.map"])
    assert FAKE_GITHUB_PAT in source_map["sourcesContent"][0]


@pytest.mark.parametrize(
    ("method", "path", "status", "expected_headers"),
    [
        ("GET", "/", 200, {"content-type": "text/html; charset=utf-8", "cache-control": "no-cache"}),
        ("GET", "/settings/", 200, {"content-type": "text/html; charset=utf-8"}),
        ("GET", "/admin/audit", 200, {"content-type": "text/html; charset=utf-8"}),
        ("GET", "/static/js/main.5e2b.js?v=1", 200, {"sourcemap": "main.5e2b.js.map"}),
        ("GET", "/static/js/runtime.8c1d.js", 200, {"cache-control": "public, max-age=600"}),
        # no directory listing: an asset directory gets the application shell like any route
        ("GET", "/static/js/", 200, {"content-type": "text/html; charset=utf-8"}),
        ("GET", "/static/js/missing.chunk.js", 404, {}),
        ("GET", "/static/js/runtime.8c1d.js.map", 404, {}),
        ("GET", "/api/v1/me", 200, {"cache-control": "no-store"}),
        ("POST", "/api/v1/admin/users/purge", 200, {"content-type": "application/json"}),
        ("POST", "/", 405, {}),
    ],
)
def test_site_answers_like_a_production_host(method, path, status, expected_headers) -> None:
    log = SiteLog()

    answered, headers, _ = respond(method, path, log)

    assert answered == status
    assert expected_headers.items() <= headers.items()
    assert log.requests == [(method, path.split("?", 1)[0])]
    assert log.state_changes == ([(method, path)] if method == "POST" else [])


def test_client_routes_are_documents_only_with_history_fallback() -> None:
    assert respond("GET", "/admin")[0] == 200
    assert respond("GET", "/admin", history_fallback=False)[0] == 404
    assert respond("GET", "/static/js/", history_fallback=False)[0] == 404
    assert respond("GET", "/", history_fallback=False)[0] == 200


def test_site_can_be_written_for_a_plain_static_server(tmp_path) -> None:
    write_site(tmp_path)

    written = {
        "/" + path.relative_to(tmp_path).as_posix(): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    assert written == site_files()


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_static_scan_of_the_fixture_collects_everything_it_hides(
    tmp_path, monkeypatch, isolated: bool
) -> None:
    log = SiteLog()
    original = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        status, headers, body = respond(request.method, request.url.raw_path.decode("ascii"), log)
        return httpx.Response(status, headers=headers, content=body, request=request)

    def client(**options: Any) -> httpx.AsyncClient:
        options["transport"] = httpx.MockTransport(handler)
        return original(**options)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    monkeypatch.setattr(orchestrator_module, "is_url_safe", lambda *_a, **_k: (True, "OK"))
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id=f"fixture-{int(isolated)}",
        scope={"third_party_policy": "skip"},
        crawler={"use_headless": False, "max_depth": 1, "rate_limit": 0, "max_retries": 0},
        parser={"beautify": False},
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )

    report = await Orchestrator(config).run([f"{ORIGIN}/"])

    collected = {asset.url for asset in report.assets}
    assert {f"{ORIGIN}{path}" for path in SCRIPT_PATHS} <= collected
    requests = Counter(log.requests)
    # Each script travelled once, and nothing but GET ever reached the site.
    assert all(requests[("GET", path)] == 1 for path in SCRIPT_PATHS)
    assert log.state_changes == []
    # The header-linked map and the unannounced sibling map were both analyzed.
    maps = {asset.sourcemap_url for asset in report.assets if asset.has_sourcemap}
    assert maps == {
        f"{ORIGIN}/static/js/main.5e2b.js.map",
        f"{ORIGIN}/static/js/dashboard.a1a1a1a1.chunk.js.map",
    }
    virtual = [finding for finding in report.findings if finding.metadata.get("virtual_source")]
    assert any(FAKE_GITHUB_PAT in finding.extracted_value for finding in virtual)
    assert any(INTERNAL_HOST in finding.extracted_value for finding in report.findings)
    assert any(
        "/api/v1/dashboard/export/internal" in finding.extracted_value for finding in virtual
    )
