"""F-05: first-party, in-scope JavaScript is collected without the policy limits.

`core.collection_limits.CollectionLimitPolicy` lifts the redirect count, the body size and the request
spacing for a URL that is in scope and first-party; third-party and out-of-scope URLs keep every
limit. The protections that stay (redirect loops, the 20-hop ceiling, the storage ceiling,
server-directed retries) are reported with a reason and the URL. `--bounded-first-party`
(`crawler.first_party_unbounded = false`) restores every bounded decision. A body above the 64 MiB
single-envelope limit is stored as an authenticated chunked artifact (F05-4).

Hermetic: HTTP goes to `httpx.MockTransport` (or a recorded fake client) and name resolution fails.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import time
import tracemalloc
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner
from cryptography.exceptions import InvalidTag
from pydantic import ValidationError

from bundleInspector.cli import main
from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import HeadlessCollector
from bundleInspector.collector.local import LocalCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import Config, CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.core import collection_limits, execution_policy
from bundleInspector.core import orchestrator as orchestrator_module
from bundleInspector.core.analysis_deadline import effective_work_timeout
from bundleInspector.core.asset_analyzer import virtual_source_limits
from bundleInspector.core.collection_limits import (
    BYPASS_NOTE_CODE,
    STORAGE_CEILING_CODE,
    CollectionLimitPolicy,
    analysis_unbounded,
)
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage import artifact_store as artifact_store_module
from bundleInspector.storage.artifact_store import (
    ArtifactKeyUnavailableError,
    ArtifactStore,
    ExistingArtifactReader,
)
from bundleInspector.storage.models import JSAsset, JSReference, JSReferenceBodyRef
from bundleInspector.storage.source_reference import SourceReference
from tests.test_collector.test_headless import (
    _FakeRequest,
    _FakeRoute,
    _FakeSocksProxy,
    _route_handler_for,
)
from tests.test_core.test_remote_asset_lifetime import _asset as _isolated_asset
from tests.test_core.test_remote_asset_lifetime import _config as _isolated_config

MiB = 1024 * 1024
FIRST = "https://example.com"
THIRD = "https://other.test"
BODY = b"var marker = 1;\n"


@pytest.fixture(autouse=True)
def _no_name_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(f"unexpected DNS query for {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


def _scope_config() -> ScopeConfig:
    # example.com is first-party; other.test is in scope (ANALYZE) but third-party.
    return ScopeConfig(allowed_domains=["example.com"], third_party_policy=ThirdPartyPolicy.ANALYZE)


def _orchestrator(
    handler: Callable[[httpx.Request], httpx.Response] | None = None, **crawler: Any,
) -> Orchestrator:
    orchestrator = Orchestrator(Config(crawler=CrawlerConfig(**crawler), scope=_scope_config()))
    if handler is not None:
        orchestrator._download_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return orchestrator


async def _download(orchestrator: Orchestrator, url: str) -> JSAsset | None:
    try:
        return await orchestrator._download_js(JSReference(url=url))
    finally:
        assert orchestrator._download_client is not None
        await orchestrator._download_client.aclose()


def _issues(orchestrator: Orchestrator, code: str) -> list[Any]:
    return [issue for issue in orchestrator._completeness_issues if issue.code == code]


class _Pieces(httpx.AsyncByteStream):
    """A response body received in 64 KiB pieces, as from a network."""

    def __init__(self, body: bytes) -> None:
        self._body = body

    async def __aiter__(self) -> AsyncIterator[bytes]:
        view = memoryview(self._body)
        for offset in range(0, len(view), 64 * 1024):
            yield bytes(view[offset:offset + 64 * 1024])


def _js(request: httpx.Request, body: bytes = BODY) -> httpx.Response:
    return httpx.Response(
        200, headers={"content-type": "application/javascript"}, stream=_Pieces(body),
        request=request,
    )


def _redirect(request: httpx.Request, location: str) -> httpx.Response:
    return httpx.Response(302, headers={"location": location}, request=request)


def _hops(urls: list[str]) -> Callable[[httpx.Request], httpx.Response]:
    """``urls[i]`` redirects to ``urls[i + 1]``; the last URL is the script."""
    targets = dict(zip(urls[:-1], urls[1:], strict=True))

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        return _redirect(request, targets[url]) if url in targets else _js(request)

    return handler


# --- §5 the decision -------------------------------------------------------------------------


def test_only_in_scope_first_party_urls_are_unbounded() -> None:
    crawler = CrawlerConfig()
    policy = CollectionLimitPolicy(crawler, ScopePolicy(_scope_config()))
    ceiling = collection_limits.FIRST_PARTY_STORAGE_CEILING_BYTES

    assert policy.unbounded(f"{FIRST}/app.js")
    assert not policy.unbounded(f"{THIRD}/lib.js")
    assert not policy.unbounded("ftp://example.com/app.js")
    assert policy.max_body_bytes(f"{FIRST}/app.js") == ceiling
    assert policy.max_body_bytes(f"{THIRD}/lib.js") == crawler.max_file_size
    assert not policy.hop_counts(f"{FIRST}/a", f"{FIRST}/b")
    assert policy.hop_counts(f"{FIRST}/a", f"{THIRD}/b")
    assert policy.hop_counts(f"{THIRD}/a", f"{FIRST}/b")
    assert not policy.paced(f"{FIRST}/a") and policy.paced(f"{THIRD}/a")
    # Without a scope nothing can be judged first-party; local input always is.
    assert not CollectionLimitPolicy(crawler, None).unbounded(f"{FIRST}/app.js")
    assert CollectionLimitPolicy.for_local(crawler).max_local_bytes() == ceiling
    assert analysis_unbounded(crawler, True) and not analysis_unbounded(crawler, False)


def test_bounded_first_party_restores_every_bounded_decision() -> None:
    crawler = CrawlerConfig(first_party_unbounded=False)
    policy = CollectionLimitPolicy(crawler, ScopePolicy(_scope_config()))
    map_limit = SourceMapResolver.MAX_SOURCEMAP_BYTES

    for url in (f"{FIRST}/app.js", f"{THIRD}/lib.js"):
        assert not policy.unbounded(url)
        assert policy.max_body_bytes(url) == crawler.max_file_size
        assert policy.max_sourcemap_bytes(url, map_limit) == map_limit
        assert policy.paced(url)
        assert policy.hop_counts(url, url)
    local = CollectionLimitPolicy.for_local(crawler)
    assert local.max_local_bytes() == crawler.max_file_size
    assert local.max_local_sourcemap_bytes(map_limit) == map_limit
    assert policy.redirect_chain(3)._hop_counts is None
    assert not analysis_unbounded(crawler, True)
    assert virtual_source_limits(analysis_unbounded(crawler, True)) == virtual_source_limits()
    policy.record_body_size(f"{FIRST}/app.js", 64 * MiB)
    assert policy.ledger.note_details() is None


# --- §6 redirects -----------------------------------------------------------------------------


async def test_first_party_redirect_chain_beyond_max_redirects_is_followed() -> None:
    urls = [f"{FIRST}/r{index}.js" for index in range(16)]
    orchestrator = _orchestrator(_hops(urls), max_redirects=10, rate_limit=0)

    asset = await _download(orchestrator, urls[0])

    assert asset is not None and asset.content == BODY
    assert not _issues(orchestrator, "download_policy_skip")
    details = orchestrator._bypass_ledger.note_details()
    assert details is not None and details["redirect_hops_uncounted"] == 15


@pytest.mark.parametrize(
    ("urls", "crawler", "reason", "refused"),
    [
        # A hop with a third-party end counts: three such hops exceed max_redirects=2.
        (
            [f"{FIRST}/r0.js", f"{THIRD}/h1.js", f"{THIRD}/h2.js", f"{THIRD}/h3.js", f"{THIRD}/h4.js"],
            {"max_redirects": 2}, "redirect_limit", f"{THIRD}/h3.js",
        ),
        ([f"{FIRST}/a.js", f"{FIRST}/b.js", f"{FIRST}/a.js"], {}, "redirect_loop", f"{FIRST}/a.js"),
        ([f"{FIRST}/c{index}.js" for index in range(24)], {}, "redirect_ceiling", f"{FIRST}/c21.js"),
        (
            [f"{FIRST}/r{index}.js" for index in range(16)],
            {"first_party_unbounded": False, "max_redirects": 10}, "redirect_limit", f"{FIRST}/r11.js",
        ),
        ([f"{FIRST}/a.js", f"{FIRST}/b.js"], {"follow_redirects": False}, "redirect_not_followed",
         f"{FIRST}/a.js"),
    ],
    ids=["third-party-hops", "loop", "ceiling", "bounded", "not-followed"],
)
async def test_refused_redirect_chains_are_reported_with_reason_and_url(
    urls: list[str], crawler: dict[str, Any], reason: str, refused: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        # The first position of a URL: a loop's repeated URL redirects as it did the first time.
        index = urls.index(str(request.url))
        return _redirect(request, urls[index + 1]) if index + 1 < len(urls) else _js(request)

    orchestrator = _orchestrator(handler, rate_limit=0, **crawler)

    assert await _download(orchestrator, urls[0]) is None
    [issue] = _issues(orchestrator, "download_policy_skip")
    assert issue.details == {"url": refused, "reason": reason}


async def test_first_party_source_map_redirects_are_not_held_to_the_resolver_bound() -> None:
    map_body = json.dumps({
        "version": 3, "sources": ["src/x.ts"], "sourcesContent": ["var x = 1;"], "mappings": "AAAA",
    })

    class Response:
        def __init__(self, status: int, *, location: str | None = None, text: str = "") -> None:
            self.status_code = status
            self.headers = {"location": location} if location else {}
            self.text = text

    class Client:
        def __init__(self, origin: str, length: int) -> None:
            self.table = {
                f"{origin}/m{index}.map": Response(302, location=f"/m{index + 1}.map")
                for index in range(length)
            }
            self.table[f"{origin}/m{length}.map"] = Response(200, text=map_body)

        async def get(self, url: str, **_kwargs: Any) -> Response:
            return self.table.get(url, Response(404))

    policy = CollectionLimitPolicy(CrawlerConfig(), ScopePolicy(_scope_config()))
    first_party = SourceMapResolver(limits=policy)
    first_party._client = Client(FIRST, 8)
    assert await first_party.resolve_reference("m0.map", f"{FIRST}/app.js") is not None

    third_party = SourceMapResolver(limits=policy)
    third_party._client = Client(THIRD, 8)
    assert await third_party.resolve_reference("m0.map", f"{THIRD}/app.js") is None
    assert third_party.last_diagnostic.reason == "redirect_limit"


@pytest.fixture
def enable_headless(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _FakeSocksProxy)
    monkeypatch.setattr(headless_module, "is_url_safe", lambda url: (True, "OK"))
    _FakeSocksProxy.instances.clear()


def _navigation(urls: list[str]) -> _FakeRequest:
    request: _FakeRequest | None = None
    for url in urls:
        request = _FakeRequest(url=url, resource_type="document", redirected_from=request)
    assert request is not None
    return request


@pytest.mark.parametrize(
    ("urls", "crawler", "continued"),
    [
        ([f"{FIRST}/p{index}" for index in range(13)], {}, True),
        ([f"{FIRST}/p0", *[f"{THIRD}/h{index}" for index in range(1, 13)]], {}, False),
        ([f"{FIRST}/p{index}" for index in range(13)], {"first_party_unbounded": False}, False),
        ([f"{FIRST}/p{index}" for index in range(23)], {}, False),
    ],
    ids=["first-party", "third-party", "bounded", "ceiling"],
)
async def test_headless_navigation_hops_follow_the_same_rules(
    enable_headless: None, urls: list[str], crawler: dict[str, Any], continued: bool,
) -> None:
    _, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False, max_redirects=10, **crawler),
        scope=ScopePolicy(_scope_config()),
    )
    route = _FakeRoute()
    await handler(route, _navigation(urls))
    assert (route.continued, route.aborted) == (continued, not continued)


# --- §7 body size -----------------------------------------------------------------------------


@pytest.mark.parametrize("size_mib", [12, 40])
async def test_first_party_download_above_max_file_size_is_collected(size_mib: int) -> None:
    body = b"a" * (size_mib * MiB)
    orchestrator = _orchestrator(lambda request: _js(request, body), rate_limit=0)

    asset = await _download(orchestrator, f"{FIRST}/big.js")

    assert asset is not None and asset.size == len(body)
    assert hashlib.sha256(asset.content).digest() == hashlib.sha256(body).digest()
    assert not _issues(orchestrator, "download_policy_skip")
    details = orchestrator._bypass_ledger.note_details()
    assert details is not None
    assert (details["assets_over_default_size"], details["largest_bytes"]) == (1, len(body))


async def test_third_party_download_keeps_max_file_size() -> None:
    body = b"a" * (12 * MiB)
    orchestrator = _orchestrator(lambda request: _js(request, body), rate_limit=0)

    assert await _download(orchestrator, f"{THIRD}/big.js") is None
    [issue] = _issues(orchestrator, "download_policy_skip")
    assert issue.details == {"url": f"{THIRD}/big.js", "reason": "size"}



@pytest.mark.parametrize("size_mib", [1, 12])
async def test_out_of_scope_script_on_the_first_party_host_is_refused_as_before(size_mib: int) -> None:
    """F05 §13 item 2: a first-party host's script outside the scope (a denied path) stays bounded
    and is refused for scope at any size, exactly as before the first-party limits were lifted."""
    scope = ScopeConfig(
        allowed_domains=["example.com"], denied_paths=["/private"],
        third_party_policy=ThirdPartyPolicy.ANALYZE,
    )
    url = f"{FIRST}/private/big.js"
    policy = CollectionLimitPolicy(CrawlerConfig(), ScopePolicy(scope))
    assert not policy.unbounded(url)
    assert policy.max_body_bytes(url) == CrawlerConfig().max_file_size
    body = b"a" * (size_mib * MiB)
    orchestrator = Orchestrator(Config(crawler=CrawlerConfig(rate_limit=0), scope=scope))
    orchestrator._download_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: _js(request, body)),
    )

    assert await _download(orchestrator, url) is None
    [issue] = _issues(orchestrator, "download_policy_skip")
    assert issue.details == {"url": url, "reason": "scope"}

async def test_large_first_party_download_holds_its_body_about_once() -> None:
    body = b"a" * (40 * MiB)
    orchestrator = _orchestrator(lambda request: _js(request, body), rate_limit=0)

    tracemalloc.start()
    try:
        asset = await _download(orchestrator, f"{FIRST}/big.js")
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert asset is not None and asset.size == len(body)
    assert peak <= 1.25 * len(body)


async def test_first_party_body_above_the_storage_ceiling_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(collection_limits, "FIRST_PARTY_STORAGE_CEILING_BYTES", 12 * MiB)
    body = b"a" * (13 * MiB)
    orchestrator = _orchestrator(lambda request: _js(request, body), rate_limit=0)

    assert await _download(orchestrator, f"{FIRST}/huge.js?v=1") is None
    [issue] = _issues(orchestrator, STORAGE_CEILING_CODE)
    assert issue.details["url"] == f"{FIRST}/huge.js"
    assert issue.details["reason"] == "storage_ceiling"
    assert issue.details["limit"] == 12 * MiB < issue.details["bytes"]
    assert not _issues(orchestrator, "download_policy_skip")


class _CapturedResponse:
    def __init__(self, body: bytes) -> None:
        self.headers = {"content-length": str(len(body))}
        self.status = 200
        self._body = body

    async def body(self) -> bytes:
        return self._body


@pytest.mark.parametrize(
    ("url", "size_mib", "captured"),
    [(f"{FIRST}/app.js", 12, True), (f"{FIRST}/app.js", 40, True), (f"{THIRD}/lib.js", 12, False)],
)
async def test_headless_capture_uses_the_body_limit_of_its_url(
    url: str, size_mib: int, captured: bool,
) -> None:
    body = b"a" * (size_mib * MiB)
    collector = HeadlessCollector(CrawlerConfig())
    collector._limit_scope = ScopePolicy(_scope_config())
    ref = JSReference(url=url)

    assert await collector._capture_response_body(_CapturedResponse(body), ref) is captured
    if captured:
        assert ref.captured_content is body
        assert not collector.terminal_failures
    else:
        assert ref.captured_content is None
        assert [failure["code"] for failure in collector.terminal_failures] == [
            "browser_response_too_large"
        ]


@pytest.mark.parametrize(("unbounded", "collected"), [(True, True), (False, False)])
async def test_local_input_above_max_file_size(tmp_path: Path, unbounded: bool, collected: bool) -> None:
    path = tmp_path / "big.js"
    path.write_bytes(b"a" * (12 * MiB))
    collector = LocalCollector(
        allowed_bases=[tmp_path],
        limits=CollectionLimitPolicy.for_local(CrawlerConfig(first_party_unbounded=unbounded)),
    )

    asset = await collector.collect_file(path)

    assert (asset is not None) is collected
    codes = [diagnostic.code for diagnostic in collector.diagnostics]
    assert codes == ([] if collected else ["local_file_oversized"])


async def test_first_party_source_map_above_the_bounded_limit_is_resolved() -> None:
    content = "var x = 1;" + " " * (12 * MiB)
    map_body = json.dumps({
        "version": 3, "sources": ["src/x.ts"], "sourcesContent": [content], "mappings": "AAAA",
    })

    class Response:
        status_code = 200
        headers: dict[str, str] = {}
        text = map_body

    class Client:
        async def get(self, _url: str, **_kwargs: Any) -> Response:
            return Response()

    policy = CollectionLimitPolicy(CrawlerConfig(), ScopePolicy(_scope_config()))
    first_party = SourceMapResolver(limits=policy)
    first_party._client = Client()
    resolved = await first_party.resolve_reference("app.js.map", f"{FIRST}/app.js")
    assert resolved is not None and resolved.sources_content == [content]

    third_party = SourceMapResolver(limits=policy)
    third_party._client = Client()
    assert await third_party.resolve_reference("app.js.map", f"{THIRD}/app.js") is None
    assert third_party.last_diagnostic.reason == "response_too_large"


# --- §8 chunked storage (F05-4) -----------------------------------------------------------------


async def test_body_above_64_mib_is_stored_and_read_as_a_chunked_artifact(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    body = (BODY * (70 * MiB // len(BODY) + 1))[:70 * MiB + 3]

    content_hash, is_new = await store.store_js(body, f"{FIRST}/big.js")

    assert content_hash == hashlib.sha256(body).hexdigest() and is_new
    assert sorted(path.name for path in (root / "js").iterdir()) == [f"{content_hash}.jsk"]
    assert await store.store_js(body, f"{FIRST}/big.js") == (content_hash, False)
    tracemalloc.start()
    try:
        read = store.get_js_exact_sync(content_hash, len(body))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert read == body
    # The plaintext once, plus at most one chunk (F-05 §8.2).
    assert peak <= len(body) + artifact_store_module._CHUNK_BYTES
    del read
    assert await store.get_js(content_hash) == body
    assert store.has_js(content_hash)
    reader = ExistingArtifactReader(root)
    assert reader._read_js_exact_sync(
        root / "js" / f"{content_hash}.js", expected_size=len(body),
    ) == body
    assert JSReferenceBodyRef(
        kind="captured_bytes", sha256=content_hash, plaintext_size=len(body),
    ).plaintext_size == len(body)
    with pytest.raises(ValidationError):
        JSReferenceBodyRef(kind="captured_bytes", sha256=content_hash, plaintext_size=(1 << 30) + 1)


@pytest.fixture
def small_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Chunk a body above 1 KiB in 256-byte chunks, so the format is exercised at test sizes."""
    monkeypatch.setattr(artifact_store_module, "_MAX_EXACT_JS_BYTES", 1024)
    monkeypatch.setattr(artifact_store_module, "_CHUNK_BYTES", 256)


def _parts(path: Path) -> tuple[bytes, list[bytes]]:
    """The prefix and manifest, and the sealed chunks, of a chunked artifact."""
    payload = path.read_bytes()
    total, chunk_bytes, count = artifact_store_module._CHUNKED_HEADER.unpack(payload[4:20])
    head_size = 20 + 12 + 32 * count + 16
    chunks, offset = [], head_size
    for index in range(count):
        size = 12 + min(chunk_bytes, total - index * chunk_bytes) + 16
        chunks.append(payload[offset:offset + size])
        offset += size
    return payload[:head_size], chunks


@pytest.mark.parametrize("tamper", ["swap", "truncate", "flip", "rename"])
async def test_chunked_artifact_tampering_is_detected_and_repaired(
    tmp_path: Path, small_chunks: None, tamper: str,
) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    body = bytes(range(256)) * 9
    content_hash, _ = await store.store_js(body, f"{FIRST}/app.js")
    path = store.base_path / "js" / f"{content_hash}.jsk"
    head, chunks = _parts(path)
    expected: type[Exception] = InvalidTag
    if tamper == "swap":
        chunks[0], chunks[1] = chunks[1], chunks[0]
        path.write_bytes(head + b"".join(chunks))
    elif tamper == "truncate":
        path.write_bytes(head + b"".join(chunks[:-1]))
        expected = ValueError
    elif tamper == "flip":
        damaged = bytearray(chunks[2])
        damaged[20] ^= 1
        path.write_bytes(head + b"".join([*chunks[:2], bytes(damaged), *chunks[3:]]))
    else:
        other = hashlib.sha256(b"other").hexdigest()
        (path.parent / f"{other}.jsk").write_bytes(path.read_bytes())
        with pytest.raises(InvalidTag):
            store.get_js_exact_sync(other, len(body))
        return

    with pytest.raises(expected):
        store.get_js_exact_sync(content_hash, len(body))
    assert not store.has_js(content_hash)
    assert await store.store_js(body, f"{FIRST}/app.js") == (content_hash, False)
    assert store.get_js_exact_sync(content_hash, len(body)) == body


async def test_chunked_artifacts_join_the_store_lifecycle(tmp_path: Path, small_chunks: None) -> None:
    root = tmp_path / "artifacts"
    store = ArtifactStore(root)
    body = b"x" * 2000
    content_hash, _ = await store.store_js(body, f"{FIRST}/app.js")

    asset = JSAsset(url=f"{FIRST}/app.js", content=body, size=len(body))
    asset.compute_hash()
    reference = SourceReference.from_asset(asset)
    assert await reference.load(store, asset.model_copy(update={"content": b""})) == body

    # A chunked artifact has no legacy plaintext form: a lost key is not silently replaced.
    (root / ".artifact-key").unlink()
    with pytest.raises(ArtifactKeyUnavailableError):
        ArtifactStore(root)
    (root / "js" / f"{content_hash}.jsk").unlink()
    fresh = ArtifactStore(root)
    await fresh.store_js(body, f"{FIRST}/app.js")
    assert await fresh.cleanup(max_age_days=-1) == 1
    assert not any((root / "js").iterdir())


def test_chunked_artifact_flows_through_local_analysis(tmp_path: Path, small_chunks: None) -> None:
    js_path = tmp_path / "bundle.js"
    js_path.write_text(
        'const api = "/api/internal/users";\nfetch(api);\n' + "var filler = 1;\n" * 200, "utf-8",
    )
    report_path = tmp_path / "report.json"
    cache_dir = tmp_path / "cache"
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "output": {"format": "json", "output_file": str(report_path)}, "cache_dir": str(cache_dir),
    }), encoding="utf-8")

    result = CliRunner().invoke(main, ["analyze", str(js_path), "--config", str(config_path), "--quiet"])

    assert result.exit_code == 0, result.output
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert len(report["assets"]) == 1 and report["findings"]
    assert list(cache_dir.rglob("*.jsk")) and not list(cache_dir.rglob("js/*.js"))


# --- §9 request spacing -------------------------------------------------------------------------


async def test_first_party_requests_skip_the_spacing(monkeypatch: pytest.MonkeyPatch) -> None:
    orchestrator = _orchestrator(rate_limit=1.0)
    acquired: list[str] = []

    async def acquire(url: str = "", *, paced: bool = True) -> None:
        acquired.append(url)

    monkeypatch.setattr(orchestrator.rate_limiter, "acquire", acquire)
    await orchestrator._await_pacing(f"{FIRST}/app.js")
    await orchestrator._await_pacing(f"{THIRD}/lib.js")

    assert acquired == [f"{THIRD}/lib.js"]
    details = orchestrator._bypass_ledger.note_details()
    assert details is not None and details["unpaced_requests"] == 1


async def test_unpaced_acquire_returns_at_once() -> None:
    limiter = AdaptiveRateLimiter(base_interval=30.0)
    await limiter.acquire(f"{FIRST}/a.js")
    started = time.monotonic()
    await limiter.acquire(f"{FIRST}/b.js", paced=False)
    assert time.monotonic() - started < 1.0


async def test_headless_requests_wait_for_spacing_only_when_bounded(enable_headless: None) -> None:
    class Limiter:
        def __init__(self) -> None:
            self.urls: list[str] = []

        async def acquire(self, url: str) -> None:
            self.urls.append(url)

    limiter = Limiter()
    _, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False),
        scope=ScopePolicy(_scope_config()), rate_limiter=limiter,
    )
    for url in (f"{FIRST}/app.js", f"{THIRD}/lib.js"):
        route = _FakeRoute()
        await handler(route, _FakeRequest(url=url, resource_type="script"))
        assert route.continued
    assert limiter.urls == [f"{THIRD}/lib.js"]


def _stage_orchestrator(
    monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx.Request], httpx.Response], **crawler: Any,
) -> Orchestrator:
    """An orchestrator whose download stage sends its requests to ``handler``."""
    orchestrator = _orchestrator(**crawler)
    orchestrator._seed_urls = [FIRST]
    monkeypatch.setattr(
        orchestrator_module, "build_pinned_transport",
        lambda **_kwargs: httpx.MockTransport(handler),
    )

    async def noop(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(orchestrator, "_persist_asset", noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", noop)
    return orchestrator


@pytest.mark.parametrize("rate_limit", [1.0, 0.0])
async def test_throttled_download_is_retried_after_the_server_directed_delay(
    monkeypatch: pytest.MonkeyPatch, rate_limit: float,
) -> None:
    calls: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(time.monotonic())
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "2"}, request=request)
        return _js(request)

    orchestrator = _stage_orchestrator(monkeypatch, handler, rate_limit=rate_limit, max_retries=1)
    assets = await orchestrator._stage_download([JSReference(url=f"{FIRST}/app.js")])

    assert [asset.content for asset in assets] == [BODY]
    assert len(calls) == 2 and calls[1] - calls[0] >= 1.9
    details = orchestrator._bypass_ledger.note_details()
    assert details is not None and details["server_throttle_retries"] == 1


async def test_exhausted_throttle_retries_are_reported_with_their_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, headers={"retry-after": "0"}, request=request)

    orchestrator = _stage_orchestrator(monkeypatch, handler, rate_limit=0, max_retries=1)
    assert await orchestrator._stage_download([JSReference(url=f"{FIRST}/app.js")]) == []

    [issue] = _issues(orchestrator, "download_transient_failure")
    assert issue.details == {"status": 503, "attempts": 2, "reason": "server_throttled"}


async def test_fifty_first_party_scripts_download_without_spacing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _js(request, f"var script = {json.dumps(str(request.url))};".encode())

    orchestrator = _stage_orchestrator(monkeypatch, handler, rate_limit=1.0)
    refs = [JSReference(url=f"{FIRST}/s{index}.js") for index in range(50)]
    started = time.monotonic()
    assets = await orchestrator._stage_download(refs)

    assert len(assets) == 50
    assert time.monotonic() - started < 5.0


# --- §12 the summary note -----------------------------------------------------------------------


def test_bypass_note_summarizes_what_the_policy_let_through() -> None:
    orchestrator = _orchestrator()
    limits = orchestrator._limits
    limits.record_body_size(f"{FIRST}/big.js", 12 * MiB)
    limits.record_bypass("redirect_hop", f"{FIRST}/a.js", 3)
    limits.record_bypass("unpaced", "https://cdn.example.com/b.js", 2)
    limits.record_bypass("throttle_retry", f"{FIRST}/a.js", 1)

    [note] = [
        issue for issue in orchestrator._build_completeness().issues if issue.code == BYPASS_NOTE_CODE
    ]

    assert note.details == {
        "assets_over_default_size": 1,
        "largest_bytes": 12 * MiB,
        "redirect_hops_uncounted": 3,
        "unpaced_requests": 2,
        "server_throttle_retries": 1,
        "unbounded_hosts": ["cdn.example.com", "example.com"],
        "unbounded_hosts_total": 2,
        "coverage_preserved": True,
    }
    assert not note.retryable


def _normalized_report(report_path: Path) -> dict[str, Any]:
    volatile = {"id", "job_id", "created_at", "started_at", "completed_at", "duration_seconds",
                "fetch_time", "discovered_at", "generated_at", "timestamp"}

    def strip(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: strip(item) for key, item in value.items() if key not in volatile}
        if isinstance(value, list):
            return [strip(item) for item in value]
        return value

    return strip(json.loads(report_path.read_text(encoding="utf-8")))


@pytest.mark.parametrize("oversized", [False, True])
def test_bounded_first_party_output(tmp_path: Path, oversized: bool) -> None:
    """Within every limit the flag changes nothing; beyond one it restores the bounded outcome."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.js").write_text('fetch("/api/internal/users");\n', encoding="utf-8")
    if oversized:
        (source / "big.js").write_bytes(b'var big = "' + b"a" * (70 * 1024) + b'";\n')
    reports = {}
    # Both runs use the same paths (they are part of the report's configuration).
    report_path = tmp_path / "report.json"
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "crawler": {"max_file_size": 64 * 1024},
        "output": {"format": "json", "output_file": str(report_path)},
        "cache_dir": str(tmp_path / "cache"),
    }), encoding="utf-8")
    for mode, flags in (("default", []), ("bounded", ["--bounded-first-party"])):
        result = CliRunner().invoke(
            main, ["analyze", str(source), "--config", str(config_path), "--quiet", *flags],
        )
        assert result.exit_code == 0, result.output
        reports[mode] = _normalized_report(report_path)

    # The resolved configuration records the flag (sparse: only when it is off), and the resume
    # signature covers it so a run never resumes under the other policy; nothing else in a report
    # changes unless a limit is reached.
    assert reports["bounded"]["config"]["crawler"].pop("first_party_unbounded") is False
    assert "first_party_unbounded" not in reports["default"]["config"]["crawler"]
    signatures = {mode: report["config"].pop("_resume_signature") for mode, report in reports.items()}
    assert signatures["bounded"] != signatures["default"]
    if not oversized:
        assert reports["bounded"] == reports["default"]
        return
    codes = {
        mode: sorted(issue["code"] for issue in report["completeness"]["issues"])
        for mode, report in reports.items()
    }
    assert "local_file_oversized" in codes["bounded"] and BYPASS_NOTE_CODE not in codes["bounded"]
    assert "local_file_oversized" not in codes["default"] and BYPASS_NOTE_CODE in codes["default"]
    assert len(reports["bounded"]["assets"]) == 1 and len(reports["default"]["assets"]) == 2


async def test_first_party_asset_over_the_memory_budget_runs_alone(tmp_path: Path) -> None:
    """F-05 §10: admitted to run alone instead of refused; the bounded run still refuses it."""
    outcomes = {}
    for unbounded in (True, False):
        config = _isolated_config(tmp_path / f"unbounded-{unbounded}", "solo")
        config.performance.controller_reserve_mib = 1
        config.performance.worker_reserve_mib = 1
        config.performance.job_memory_mib = 3
        config.performance.input_memory_multiplier = 32
        config.crawler.first_party_unbounded = unbounded
        owner = Orchestrator(config)
        asset = _isolated_asset(content=b"/*" + b"x" * 100_000 + b"*/const value = 1;")
        assert await owner._persist_asset(asset)
        await owner._stage_parse([asset])
        codes = {issue.code for issue in owner._completeness_issues}
        outcomes[unbounded] = (asset.parse_success, "asset_memory_admission_limit" in codes)

    assert outcomes == {True: (True, False), False: (False, True)}


async def test_an_asset_over_the_automatic_budget_runs_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The budget of the machine orders the work; only a configured budget refuses an asset."""
    monkeypatch.setattr(execution_policy, "_automatic_job_memory", lambda _settings: 3 * MiB)
    config = _isolated_config(tmp_path, "automatic")
    config.performance.controller_reserve_mib = 1
    config.performance.worker_reserve_mib = 1
    config.performance.job_memory_mib = "auto"
    config.performance.input_memory_multiplier = "auto"
    config.crawler.first_party_unbounded = False
    owner = Orchestrator(config)
    asset = _isolated_asset(content=b"/*" + b"x" * 100_000 + b"*/const value = 1;")
    assert await owner._persist_asset(asset)
    await owner._stage_parse([asset])
    assert asset.parse_success
    assert "asset_memory_admission_limit" not in {issue.code for issue in owner._completeness_issues}


def test_first_party_analysis_window_is_held_to_its_own_ceiling() -> None:
    bounded = effective_work_timeout(60.0, 10.0, 200 * MiB)
    assert bounded == 240.0
    assert effective_work_timeout(60.0, 10.0, 200 * MiB, 1800.0) == 1800.0
    assert effective_work_timeout(60.0, 10.0, 1 * MiB, 1800.0) == effective_work_timeout(60.0, 10.0, 1 * MiB)


async def test_concurrent_cancellation_waits_for_the_chunked_write(
    tmp_path: Path, small_chunks: None,
) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    body = b"y" * 5000
    task = asyncio.create_task(store.store_js(body, f"{FIRST}/app.js"))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # The cancelled caller waited for the write it had started: the artifact is whole.
    assert store.get_js_exact_sync(hashlib.sha256(body).hexdigest(), len(body)) == body
