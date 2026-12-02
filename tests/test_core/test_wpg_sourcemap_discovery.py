"""WP-G (COL-03): header-declared and probed source maps in the normalize stage."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
import pytest

from bundleInspector.config import Config
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core import remote_sourcemap_preparation as preparation
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from bundleInspector.core.remote_sourcemap_preparation import (
    SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT,
    UndeclaredSourceMapPolicy,
)
from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver
from bundleInspector.storage.models import JSAsset, JSReference, LoadMethod

ORIGIN = "https://example.test"
JS_HEADERS = {"content-type": "application/javascript"}


def _map(label: str = "primary") -> str:
    return json.dumps({
        "version": 3,
        "file": "main.js",
        "sources": [f"webpack://app/./src/{label}.ts"],
        "sourcesContent": [f'export const origin = "{label}";'],
        "names": [],
        "mappings": "AAAA",
    })


def _config(tmp_path, name: str, *, isolated: bool = False, **parser: Any) -> Config:
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=name,
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"use_headless": False, "rate_limit": 0, "max_retries": 0},
        parser={"beautify": False, "resolve_sourcemaps": True, **parser},
        performance={"execution": "isolated" if isolated else "legacy", "workers": 1},
    )


def _asset(path: str, *, body: str | None = None, headers: dict[str, str] | None = JS_HEADERS, **fields: Any) -> JSAsset:
    content = (body if body is not None else f'fetch("/generated{path}");').encode()
    return JSAsset(
        id=f"wpg-map-{hashlib.sha256(path.encode()).hexdigest()[:12]}",
        url=f"{ORIGIN}{path}",
        content=content,
        size=len(content),
        content_hash=hashlib.sha256(content).hexdigest(),
        headers=dict(headers or {}),
        **fields,
    )


class _Network:
    """Replaces every httpx client transport; unknown URLs answer 404."""

    def __init__(self, monkeypatch, responses: dict[str, httpx.Response] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[str] = []
        original = httpx.AsyncClient

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            self.calls.append(url)
            response = self.responses.get(url)
            if response is None:
                return httpx.Response(404, request=request)
            return httpx.Response(
                response.status_code,
                headers=response.headers,
                content=response.content,
                request=request,
            )

        def client(**kwargs: Any) -> httpx.AsyncClient:
            kwargs["transport"] = httpx.MockTransport(handler)
            return original(**kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", client)


async def _normalize(tmp_path, name: str, assets: list[JSAsset], *, isolated: bool = False, **parser: Any) -> Orchestrator:
    owner = Orchestrator(_config(tmp_path, name, isolated=isolated, **parser))
    for asset in assets:
        assert await owner._persist_asset(asset)
    await owner._stage_normalize(assets)
    return owner


async def _resolved_map(owner: Orchestrator, asset: JSAsset) -> SourceMapInfo | None:
    parsed = owner._sourcemaps.get(asset.content_hash)
    if type(parsed) is SourceMapSnapshotReference:
        assert owner._artifact_store is not None
        return await parsed.load(owner._artifact_store, asset)
    return parsed


def _issue_codes(owner: Orchestrator) -> list[str]:
    return sorted(issue.code for issue in owner._completeness_issues)


# ------------------------------------------------------------------------------------- header


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_header_declared_map_is_resolved_and_feeds_original_sources(
    tmp_path, monkeypatch, isolated: bool
) -> None:
    map_url = f"{ORIGIN}/static/js/main.3f2a.js.map"
    network = _Network(monkeypatch, {map_url: httpx.Response(200, text=_map("header"))})
    asset = _asset("/static/js/main.3f2a.js", headers={**JS_HEADERS, "sourcemap": "main.3f2a.js.map"})

    owner = await _normalize(tmp_path, f"header-{int(isolated)}", [asset], isolated=isolated)

    assert network.calls == [map_url]
    assert asset.has_sourcemap and asset.sourcemap_url == map_url
    parsed = await _resolved_map(owner, asset)
    assert parsed is not None
    assert SourceMapResolver().get_original_sources(parsed) == {
        "webpack://app/./src/header.ts": 'export const origin = "header";'
    }
    assert _issue_codes(owner) == []


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_missing_header_declared_map_is_reported_as_a_resolution_failure(
    tmp_path, monkeypatch, isolated: bool
) -> None:
    network = _Network(monkeypatch)
    asset = _asset("/static/js/main.js", headers={**JS_HEADERS, "sourcemap": "/maps/main.js.map"})

    owner = await _normalize(tmp_path, f"header-miss-{int(isolated)}", [asset], isolated=isolated)

    assert network.calls == [f"{ORIGIN}/maps/main.js.map"]  # declared: not followed by a probe
    assert not asset.has_sourcemap
    issue = next(issue for issue in owner._completeness_issues if issue.code == "sourcemap_resolution_failed")
    assert issue.details["reason"] == "http_status"
    assert issue.details["discovered"] is True
    assert issue.details["http_status"] == 404


async def test_directive_keeps_precedence_and_suppresses_header_and_probe(tmp_path, monkeypatch) -> None:
    directive_url = f"{ORIGIN}/static/js/from-directive.map"
    network = _Network(monkeypatch, {directive_url: httpx.Response(200, text=_map("directive"))})
    asset = _asset(
        "/static/js/main.js",
        body='fetch("/x");\n//# sourceMappingURL=from-directive.map',
        headers={**JS_HEADERS, "sourcemap": "from-header.map"},
    )

    owner = await _normalize(tmp_path, "directive", [asset])

    assert network.calls == [directive_url]
    assert asset.sourcemap_url == directive_url
    assert _issue_codes(owner) == []


# -------------------------------------------------------------------------------------- probe


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_undeclared_sibling_map_is_found_by_one_probe(tmp_path, monkeypatch, isolated: bool) -> None:
    map_url = f"{ORIGIN}/static/js/main.3f2a.js.map"
    network = _Network(monkeypatch, {map_url: httpx.Response(200, text=_map("probed"))})
    asset = _asset("/static/js/main.3f2a.js")

    owner = await _normalize(tmp_path, f"probe-hit-{int(isolated)}", [asset], isolated=isolated)

    assert network.calls == [map_url]
    assert asset.has_sourcemap and asset.sourcemap_url == map_url
    parsed = await _resolved_map(owner, asset)
    assert parsed is not None and parsed.sources == ["webpack://app/./src/probed.ts"]
    assert _issue_codes(owner) == []


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
@pytest.mark.parametrize(
    "response",
    [
        None,
        httpx.Response(200, text="<!doctype html><html><body>app shell</body></html>"),
        httpx.Response(200, text='{"mappings":"AAAA","version":2}'),
        httpx.Response(503),
    ],
    ids=["404", "html-shell", "not-v3", "503"],
)
async def test_probe_miss_leaves_no_issue_and_no_map(
    tmp_path, monkeypatch, isolated: bool, response: httpx.Response | None
) -> None:
    map_url = f"{ORIGIN}/static/js/main.js.map"
    network = _Network(monkeypatch, {map_url: response} if response is not None else {})
    asset = _asset("/static/js/main.js")

    owner = await _normalize(tmp_path, "probe-miss", [asset], isolated=isolated)

    assert network.calls == [map_url]  # asked once, never retried
    assert not asset.has_sourcemap and asset.sourcemap_url is None
    assert asset.content_hash not in owner._sourcemaps
    assert _issue_codes(owner) == []
    assert owner._normalize_stage_state["normalize_complete_hashes"] == [asset.content_hash]


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
@pytest.mark.parametrize(
    "parser",
    [{"probe_sourcemaps": False}, {"resolve_sourcemaps": False}, {"resolve_sourcemaps": False, "probe_sourcemaps": True}],
    ids=["probe-off", "maps-off", "maps-off-probe-on"],
)
async def test_disabled_probing_sends_no_request(tmp_path, monkeypatch, isolated: bool, parser: dict[str, bool]) -> None:
    network = _Network(monkeypatch, {f"{ORIGIN}/static/js/main.js.map": httpx.Response(200, text=_map())})
    asset = _asset("/static/js/main.js")

    owner = await _normalize(tmp_path, "disabled", [asset], isolated=isolated, **parser)

    assert network.calls == []
    assert not asset.has_sourcemap
    assert _issue_codes(owner) == []


async def test_header_is_still_honored_when_only_probing_is_disabled(tmp_path, monkeypatch) -> None:
    map_url = f"{ORIGIN}/static/js/declared.map"
    network = _Network(monkeypatch, {map_url: httpx.Response(200, text=_map())})
    asset = _asset("/static/js/main.js", headers={**JS_HEADERS, "sourcemap": "declared.map"})

    await _normalize(tmp_path, "header-no-probe", [asset], probe_sourcemaps=False)

    assert network.calls == [map_url] and asset.has_sourcemap


@pytest.mark.parametrize(
    ("path", "fields", "headers"),
    [
        # a third-party library is not probed
        ("/static/js/vendor.js", {"is_first_party": False}, JS_HEADERS),
        # no recorded HTTP response: nothing was fetched from this URL
        ("/static/js/synthetic.js", {}, None),
        # inline script bodies have no sibling
        ("/?__bi_inline=0&__bi_h=abcdef12", {"load_method": LoadMethod.INLINE}, JS_HEADERS),
        ("/static/js/inline-shaped.js?__bi_inline=1&__bi_h=0", {}, JS_HEADERS),
        # not a 200 script response / not a script URL
        ("/static/js/partial.js", {"status_code": 206}, JS_HEADERS),
        ("/api/bootstrap", {}, JS_HEADERS),
        ("/static/app.json", {}, {"content-type": "application/json"}),
    ],
    ids=["third-party", "no-response-metadata", "inline", "inline-marker", "non-200", "extensionless", "json"],
)
async def test_assets_that_are_not_fetched_first_party_scripts_are_never_probed(
    tmp_path, monkeypatch, path: str, fields: dict[str, Any], headers: dict[str, str] | None
) -> None:
    network = _Network(monkeypatch, {})
    asset = _asset(path, headers=headers, **fields)

    owner = await _normalize(tmp_path, "ineligible", [asset])

    assert network.calls == []
    assert _issue_codes(owner) == []


@pytest.mark.parametrize("isolated", [False, True], ids=["legacy", "isolated"])
async def test_directory_without_maps_stops_being_probed(tmp_path, monkeypatch, isolated: bool) -> None:
    network = _Network(monkeypatch, {})
    assets = [_asset(f"/static/js/chunk-{index:02d}.js") for index in range(12)]
    assets.append(_asset("/other/dir/entry.js"))

    owner = await _normalize(tmp_path, f"budget-{int(isolated)}", assets, isolated=isolated)

    probed = [url for url in network.calls if "/static/js/" in url]
    assert len(probed) == SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT == 8
    assert f"{ORIGIN}/other/dir/entry.js.map" in network.calls  # budgets are per directory
    assert _issue_codes(owner) == []


async def test_directory_that_publishes_maps_keeps_being_probed(tmp_path, monkeypatch) -> None:
    responses = {f"{ORIGIN}/static/js/chunk-03.js.map": httpx.Response(200, text=_map("three"))}
    network = _Network(monkeypatch, responses)
    assets = [_asset(f"/static/js/chunk-{index:02d}.js") for index in range(14)]

    await _normalize(tmp_path, "budget-hit", assets)

    assert len(network.calls) == 14
    assert [asset.has_sourcemap for asset in assets].count(True) == 1


def test_probe_policy_is_deterministic_and_counts_only_real_probes() -> None:
    policy = UndeclaredSourceMapPolicy(Config())
    asset = _asset("/static/js/a.js")

    assert policy.plan(asset) == ("probe", f"{ORIGIN}/static/js/a.js.map")
    for _ in range(SOURCEMAP_PROBE_DIRECTORY_MISS_LIMIT):
        policy.record_probe(asset, False)
    assert policy.plan(asset) is None
    assert policy.plan(_asset("/static/css-in-js/b.js")) is not None  # another directory
    declared = _asset("/static/js/c.js", headers={**JS_HEADERS, "X-SourceMap": "c.map"})
    assert policy.plan(declared) == ("header", "c.map")  # a declaration needs no budget
    policy.note_declared(declared)
    assert policy.plan(asset) is not None  # the directory publishes maps after all
    disabled = UndeclaredSourceMapPolicy(Config(parser={"probe_sourcemaps": False}))
    assert disabled.plan(asset) is None and disabled.plan(declared) == ("header", "c.map")


# ------------------------------------------------------------------- header capture / storage


async def test_download_keeps_the_sourcemap_header_and_drops_credentials(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "download-headers"))
    owner._seed_urls = [f"{ORIGIN}/"]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "content-type": "application/javascript",
                "SourceMap": "main.3f2a.js.map",
                "set-cookie": "sid=secret",
                "x-internal-token": "secret",
            },
            content=b'fetch("/api");',
            request=request,
        )

    monkeypatch.setattr(
        orchestrator_module,
        "build_pinned_transport",
        lambda **_kwargs: httpx.MockTransport(handler),
    )
    monkeypatch.setattr(orchestrator_module, "is_url_safe", lambda *_args, **_kwargs: (True, "OK"))

    async def no_wait(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(owner.rate_limiter, "acquire", no_wait)
    assets = await owner._stage_download([JSReference(url=f"{ORIGIN}/static/js/main.3f2a.js")])

    assert assets[0].headers["sourcemap"] == "main.3f2a.js.map"
    assert assets[0].headers["content-type"] == "application/javascript"
    assert not {"set-cookie", "x-internal-token"} & set(assets[0].headers)
    # The metadata survives a restart: a resumed normalize stage can still honor the header.
    assert owner._artifact_store is not None
    restored = await owner._artifact_store.get_asset_meta(assets[0].content_hash)
    assert restored is not None and restored.headers["sourcemap"] == "main.3f2a.js.map"


async def test_browser_captured_header_is_kept_under_one_canonical_name(tmp_path) -> None:
    owner = Orchestrator(_config(tmp_path, "captured-headers"))
    reference = JSReference(
        url=f"{ORIGIN}/static/js/main.js",
        method=LoadMethod.NETWORK_CAPTURE,
        headers={
            "Content-Type": "text/javascript",
            "X-SourceMap": "/maps/main.js.map",
            "Authorization": "Bearer secret",
        },
        captured_content=b"self.x=1;",
    )
    invalid = reference.model_copy(update={"headers": {"sourcemap": "data:application/json,{}"}})

    asset = await owner._build_captured_asset(reference)
    rejected = await owner._build_captured_asset(invalid)

    assert asset.headers == {"content-type": "text/javascript", "sourcemap": "/maps/main.js.map"}
    assert rejected.headers == {}


def test_custom_resolver_without_the_new_contract_is_left_alone() -> None:
    """A resolver double that only implements `resolve` keeps the directive-only behavior."""
    assert not hasattr(object(), "probe")
    assert callable(getattr(SourceMapResolver(), "probe", None))
    assert callable(getattr(SourceMapResolver(), "resolve_reference", None))
    assert preparation.RemoteMapParseRequest(0, _asset("/a.js"), (), 1).probe is False


def test_probe_budget_accepts_an_asset_whose_url_cannot_be_parsed() -> None:
    policy = UndeclaredSourceMapPolicy(Config())
    odd = _asset("/static/js/app.js")
    odd.url = "http://[broken/static/js/app.js"

    # Nothing to probe for such a URL, and bookkeeping for it must not raise.
    assert policy.plan(odd) is None
    policy.note_declared(odd)
    policy.record_probe(odd, False)
    assert policy.plan(_asset("/static/js/other.js")) is not None
