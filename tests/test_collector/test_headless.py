"""Tests for headless collector behavior with mocked browser objects."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from typing import Any
from unittest.mock import MagicMock

import pytest
from playwright.async_api import WebSocket

from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import AuthConfig, CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import (
    AssetProvenance,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
)


class _FakeFrame:
    def __init__(self, url: str):
        self.url = url


class _FakeRequest:
    def __init__(
        self,
        frame_url: str | None = "https://example.com/frame",
        headers: dict[str, str] | None = None,
        method: str = "GET",
        resource_type: str = "document",
        url: str = "https://example.com/api",
        redirected_from: _FakeRequest | None = None,
    ):
        self.frame = _FakeFrame(frame_url) if frame_url else None
        self.headers = headers or {}
        self.method = method
        self.resource_type = resource_type
        self.url = url
        self.redirected_from = redirected_from


class _FakeResponse:
    def __init__(
        self,
        url: str,
        content_type: str = "application/javascript",
        frame_url: str | None = "https://example.com/frame",
        method: str = "GET",
        resource_type: str = "document",
        status: int = 200,
    ):
        self.url = url
        self.status = status
        self.headers = {"content-type": content_type}
        self.request = _FakeRequest(
            frame_url=frame_url, method=method, resource_type=resource_type, url=url
        )


def _invalid_captured_body_ref_cases():
    return [
        pytest.param(
            {
                "version": 1,
                "authority": "job_artifact_store",
                "kind": "captured_bytes",
                "sha256": "not-a-sha256",
                "plaintext_size": 16,
            },
            id="malformed",
        ),
        pytest.param(
            {
                "version": 999,
                "authority": "job_artifact_store",
                "kind": "captured_bytes",
                "sha256": "1" * 64,
                "plaintext_size": 16,
            },
            id="unknown-version",
        ),
    ]


def test_headless_reference_resume_round_trip_preserves_extra_provenance():
    ref = JSReference(
        url="https://example.com/static/app.js",
        initiator="https://example.com/a",
        load_context="https://example.com/a",
        method=LoadMethod.NETWORK_CAPTURE,
        captured_content=b"const value = 1;",
        provenance=[
            AssetProvenance(
                url="https://example.com/static/app.js",
                initiator="https://example.com/b",
                load_context="https://example.com/b",
                method=LoadMethod.MODULE_PRELOAD,
            )
        ],
    )

    restored = headless_module._deserialize_reference(
        headless_module._serialize_reference(ref)
    )

    assert restored is not None
    assert restored.provenance == ref.provenance


def test_headless_reference_resume_round_trip_preserves_body_descriptor():
    body = b"const captured = true;"
    body_ref = JSReferenceBodyRef(
        kind="captured_bytes",
        sha256=hashlib.sha256(body).hexdigest(),
        plaintext_size=len(body),
    )
    ref = JSReference(
        url="https://example.com/static/app.js",
        method=LoadMethod.NETWORK_CAPTURE,
        body_ref=body_ref,
    )

    payload = headless_module._serialize_reference(ref)
    restored = headless_module._deserialize_reference(payload)

    assert payload["body_ref"] == body_ref.model_dump(mode="json")
    assert "captured_content" not in payload
    assert restored is not None
    assert restored.body_ref == body_ref
    assert restored.captured_content is None


def test_headless_reference_resume_rejects_malformed_extra_provenance():
    payload = headless_module._serialize_reference(
        JSReference(url="https://example.com/static/app.js")
    )
    payload["provenance"] = [
        {
            "url": "https://example.com/static/app.js",
            "initiator": "https://example.com/a",
            "load_context": "https://example.com/a",
            "method": LoadMethod.SCRIPT_TAG.value,
        },
        {"url": "", "method": LoadMethod.SCRIPT_TAG.value},
        {"url": "https://example.com/static/app.js", "method": "invalid"},
        "not-a-record",
    ]

    restored = headless_module._deserialize_reference(payload)

    assert restored is not None
    assert restored.provenance == [
        AssetProvenance(
            url="https://example.com/static/app.js",
            initiator="https://example.com/a",
            load_context="https://example.com/a",
            method=LoadMethod.SCRIPT_TAG,
        )
    ]


@pytest.mark.asyncio
async def test_legacy_bodyless_network_ref_does_not_block_live_body_hydration(
    _enable_headless,
):
    url = "https://example.com/static/app.js"
    body = b'const key = "AKIAABCDEFGHIJKLMNOP";'

    class _BodyResponse(_FakeResponse):
        async def body(self):
            return body

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    collector.load_resume_state(
        {
            "discovered_refs": [
                {
                    "url": url,
                    "initiator": "https://example.com",
                    "load_context": "https://example.com/dashboard",
                    "method": LoadMethod.NETWORK_CAPTURE.value,
                }
            ],
            "next_ref_index": 1,
            "refs_complete": True,
        }
    )

    assert collector._discovered_refs == []
    assert collector._discovered_ref_keys == set()
    assert collector.retryable_failures

    collector._on_response(
        _BodyResponse(
            url,
            frame_url="https://example.com/dashboard",
            resource_type="script",
        ),
        "https://example.com",
        _scope(),
    )
    await collector._wait_for_response_bodies()

    assert [ref.captured_content for ref in collector._discovered_refs] == [body]


@pytest.mark.asyncio
async def test_unknown_headless_reference_resume_version_replays_live_capture(
    _enable_headless,
):
    url = "https://example.com/static/app.js"
    body = b"const current = true;"

    class _BodyResponse(_FakeResponse):
        async def body(self):
            return body

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    collector.load_resume_state(
        {
            "reference_resume_version": 999,
            "discovered_refs": [
                {
                    "url": url,
                    "method": LoadMethod.NETWORK_CAPTURE.value,
                    "captured_content": base64.b64encode(b"stale").decode("ascii"),
                }
            ],
            "next_ref_index": 1,
            "refs_complete": True,
        }
    )

    collector._on_response(
        _BodyResponse(url, resource_type="script"),
        "https://example.com",
        _scope(),
    )
    await collector._wait_for_response_bodies()

    assert [ref.captured_content for ref in collector._discovered_refs] == [body]
    assert collector._discovered_ref_index == 0
    assert collector.retryable_failures


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid_body_ref",
    _invalid_captured_body_ref_cases(),
)
async def test_headless_invalid_nested_body_ref_replays_from_failure_cursor(
    _enable_headless,
    invalid_body_ref,
):
    page_url = "https://example.com/app"
    urls = (
        "https://example.com/static/already-published.js",
        "https://example.com/static/invalid-checkpoint.js",
        "https://example.com/static/valid-live-suffix.js",
    )
    bodies = (
        b"const alreadyPublished = true;",
        b"const invalidCheckpointBody = true;",
        b"const validLiveSuffix = true;",
    )

    def _valid_ref(index: int) -> JSReference:
        return JSReference(
            url=urls[index],
            initiator=page_url,
            load_context=page_url,
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=hashlib.sha256(bodies[index]).hexdigest(),
                plaintext_size=len(bodies[index]),
            ),
        )

    valid_before = _valid_ref(0)
    valid_after = _valid_ref(2)
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    current_version = collector.export_resume_state()[
        "reference_resume_version"
    ]
    collector.load_resume_state(
        {
            "reference_resume_version": current_version,
            "discovered_refs": [
                headless_module._serialize_reference(valid_before),
                {
                    "url": urls[1],
                    "initiator": page_url,
                    "load_context": page_url,
                    "method": LoadMethod.NETWORK_CAPTURE.value,
                    "body_ref": invalid_body_ref,
                },
                headless_module._serialize_reference(valid_after),
            ],
            "next_ref_index": 2,
            "refs_complete": True,
        }
    )

    # A failed raw position invalidates the suffix, but not its published prefix.
    assert [ref.url for ref in collector._discovered_refs] == [
        valid_before.url
    ]
    assert collector._discovered_refs[0].body_ref == valid_before.body_ref
    assert collector._discovered_ref_index == 1
    assert collector._discovered_refs_complete is False
    assert collector.retryable_failures == [
        {
            "url": urls[1],
            "reason": (
                "invalid headless reference body descriptor requires live replay"
            ),
            "status": None,
            "phase": "headless",
        }
    ]

    class _BodyResponse(_FakeResponse):
        def __init__(self, index: int):
            super().__init__(
                urls[index],
                frame_url=page_url,
                resource_type="script",
            )
            self._body = bodies[index]

        async def body(self):
            return self._body

    for index in (1, 2):
        collector._on_response(
            _BodyResponse(index),
            page_url,
            _scope(),
        )
    await collector._wait_for_response_bodies()
    replayed = [
        ref
        async for ref in collector._drain_discovered_refs(_scope(), set())
    ]

    assert [(ref.url, ref.captured_content) for ref in replayed] == [
        (urls[1], bodies[1]),
        (urls[2], bodies[2]),
    ]
    assert urls[0] not in [ref.url for ref in replayed]


@pytest.mark.asyncio
async def test_unknown_headless_reference_resume_version_discards_route_frontier(
    _enable_headless,
):
    caller_url = "https://example.com/current"
    stale_url = "https://example.com/future-route"
    page = _FakePage()
    context = _FakeContext(page)
    collector = HeadlessCollector(
        CrawlerConfig(
            page_timeout=1,
            headless_wait_time=0,
            explore_routes=False,
        )
    )
    collector._browser = _FakeBrowser(context)
    collector.load_resume_state(
        {
            "reference_resume_version": 999,
            "route_links": ["/already-completed"],
            "next_route_index": 1,
            "route_links_complete": True,
            "route_explored_count": 1,
            "current_route_url": stale_url,
            "route_return_pending": True,
            "interactive_selector_index": 4,
            "interactive_element_index": 3,
            "interactive_pending_selector_index": 2,
            "interactive_pending_element_index": 1,
            "interactive_complete": True,
            "current_page_url": stale_url,
            "runtime_observation": headless_module._runtime_resume_payload(
                {("GET", "https://example.com/stale-api")},
                {"wss://example.com/stale-socket"},
            ),
        }
    )

    assert collector._route_links == []
    assert collector._route_index == 0
    assert collector._route_links_complete is False
    assert collector._route_current_url == ""
    assert collector._route_return_pending is False
    assert collector._route_explored_count == 0
    assert collector._interactive_selector_index == 0
    assert collector._interactive_element_index == 0
    assert collector._interactive_pending_selector_index is None
    assert collector._interactive_pending_element_index is None
    assert collector._interactive_complete is False
    assert collector._current_page_url == ""
    assert collector.runtime_request_evidence == {}
    assert collector.websocket_evidence == {}

    refs = [ref async for ref in collector.collect(caller_url, _scope())]

    assert refs == []
    assert page.goto_calls[0][0] == caller_url


@pytest.mark.asyncio
async def test_unknown_headless_multipage_version_discards_page_frontier(
    _enable_headless,
):
    requested: list[str] = []

    class _Collector(HeadlessCollector):
        async def collect(self, url, scope):
            del scope
            requested.append(url)
            yield JSReference(url=f"{url.rstrip('/')}/static/app.js")

    config = CrawlerConfig(
        max_depth=0,
        max_pages=3,
        explore_routes=False,
    )
    collector = HeadlessMultiPageCollector(config)
    collector._collector = _Collector(config)
    collector.load_resume_state(
        {
            "reference_resume_version": 999,
            "visited_urls": ["https://example.com/"],
            "pending_pages": [
                {"url": "https://example.com/future-child", "depth": 0}
            ],
            "inflight_page": {
                "url": "https://example.com/",
                "depth": 0,
                "discovered_refs": [
                    {"url": "https://example.com/static/stale.js"}
                ],
                "next_ref_index": 1,
                "refs_complete": True,
                "links_complete": True,
            },
        }
    )

    refs = [
        ref
        async for ref in collector.collect("https://example.com/", _scope())
    ]

    assert requested == ["https://example.com/"]
    assert [ref.url for ref in refs] == [
        "https://example.com/static/app.js"
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid_body_ref",
    _invalid_captured_body_ref_cases(),
)
async def test_headless_multipage_invalid_nested_body_ref_replays_from_failure_cursor(
    _enable_headless,
    invalid_body_ref,
):
    page_url = "https://example.com/"
    urls = (
        "https://example.com/static/already-published.js",
        "https://example.com/static/invalid-checkpoint.js",
        "https://example.com/static/valid-live-suffix.js",
    )
    bodies = (
        b"const alreadyPublished = true;",
        b"const invalidCheckpointBody = true;",
        b"const validLiveSuffix = true;",
    )

    def _valid_ref(index: int) -> JSReference:
        return JSReference(
            url=urls[index],
            initiator=page_url,
            load_context=page_url,
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=hashlib.sha256(bodies[index]).hexdigest(),
                plaintext_size=len(bodies[index]),
            ),
        )

    live_refs = [
        JSReference(
            url=urls[index],
            initiator=page_url,
            load_context=page_url,
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=bodies[index],
        )
        for index in (1, 2)
    ]
    requested: list[str] = []

    class _ReplayCollector(HeadlessCollector):
        async def collect(self, url, scope):
            del scope
            requested.append(url)
            for ref in live_refs:
                yield ref

    config = CrawlerConfig(
        max_depth=0,
        max_pages=1,
        explore_routes=False,
    )
    collector = HeadlessMultiPageCollector(config)
    collector._collector = _ReplayCollector(config)
    valid_before = _valid_ref(0)
    valid_after = _valid_ref(2)
    current_version = collector.export_resume_state()[
        "reference_resume_version"
    ]
    collector.load_resume_state(
        {
            "reference_resume_version": current_version,
            "inflight_page": {
                "url": page_url,
                "depth": 0,
                "discovered_refs": [
                    headless_module._serialize_reference(valid_before),
                    {
                        "url": urls[1],
                        "initiator": page_url,
                        "load_context": page_url,
                        "method": LoadMethod.NETWORK_CAPTURE.value,
                        "body_ref": invalid_body_ref,
                    },
                    headless_module._serialize_reference(valid_after),
                ],
                "next_ref_index": 2,
                "refs_complete": True,
                "links_complete": True,
            },
        }
    )

    assert [ref.url for ref in collector._inflight_refs] == [
        valid_before.url
    ]
    assert collector._inflight_refs[0].body_ref == valid_before.body_ref
    assert collector._inflight_ref_index == 1
    assert collector._inflight_refs_complete is False
    assert collector.retryable_failures == [
        {
            "url": urls[1],
            "reason": (
                "invalid headless multipage reference body descriptor "
                "requires live replay"
            ),
            "status": None,
            "phase": "headless_crawler",
        }
    ]

    refs = [
        ref
        async for ref in collector.collect(page_url, _scope())
    ]

    assert requested == [page_url]
    assert [(ref.url, ref.captured_content) for ref in refs] == [
        (urls[1], bodies[1]),
        (urls[2], bodies[2]),
    ]
    assert urls[0] not in [ref.url for ref in refs]


class _FakeSocket:
    def __init__(self, url: str) -> None:
        self.url = url
        self.handlers: dict[str, list[Any]] = {}
        socket = MagicMock(spec=WebSocket)
        socket.url = url
        socket.on.side_effect = self.on
        self.playwright: WebSocket = socket

    def on(self, event: str, handler: Any) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event: str) -> None:
        for handler in self.handlers.get(event, []):
            handler(None)


class _FakeRoute:
    def __init__(self):
        self.continued_headers: dict[str, str] | None = None
        self.continued: bool = False
        self.aborted: bool = False

    async def continue_(self, headers: dict[str, str] | None = None) -> None:
        self.continued = True
        self.continued_headers = headers

    async def abort(self) -> None:
        self.aborted = True


class _FakeElement:
    def __init__(self):
        self.click_count = 0

    async def click(self) -> None:
        self.click_count += 1


class _FakePage:
    def __init__(
        self,
        responses: list[_FakeResponse] | None = None,
        evaluate_result=None,
        fail_networkidle: bool = False,
        content_html: str = "",
        selector_elements: dict[str, object] | None = None,
        selector_lists: dict[str, list[object]] | None = None,
    ):
        self._responses = responses or []
        self._evaluate_result = evaluate_result if evaluate_result is not None else []
        self._fail_networkidle = fail_networkidle
        self._content_html = content_html
        self._selector_elements = selector_elements or {}
        self._selector_lists = selector_lists or {}
        self._emitted = False
        self.goto_calls: list[tuple[str, str, int]] = []
        self.handlers: dict[str, list] = {}
        self.url = ""

    def on(self, event: str, handler) -> None:
        self.handlers.setdefault(event, []).append(handler)

    async def goto(self, url: str, wait_until: str, timeout: int) -> None:
        self.goto_calls.append((url, wait_until, timeout))
        self.url = url
        if wait_until == "networkidle" and self._fail_networkidle:
            raise RuntimeError("networkidle timeout")
        if not self._emitted:
            self._emitted = True
            for handler in self.handlers.get("response", []):
                for response in self._responses:
                    handler(response)

    async def evaluate(self, script: str):
        return self._evaluate_result

    async def content(self) -> str:
        return self._content_html

    async def query_selector(self, selector: str):
        return self._selector_elements.get(selector)

    async def query_selector_all(self, selector: str):
        return list(self._selector_lists.get(selector, []))

    async def wait_for_load_state(self, state: str, timeout: int) -> None:
        return None


class _FakeCDPSession:
    """The DevTools session the collector's navigation-hop guard opens on a page."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.handlers: dict[str, Any] = {}

    async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.sent.append((method, dict(params or {})))
        return {"targetInfo": {"targetId": "main-frame"}} if method == "Target.getTargetInfo" else {}

    def on(self, event: str, handler: Any) -> None:
        self.handlers[event] = handler


class _FakeContext:
    def __init__(self, page: _FakePage, storage_state_data: dict | None = None):
        self._page = page
        self.closed = False
        self.cookies_added: list[dict] = []
        self.routes: list[tuple[str, object]] = []
        self.init_scripts: list[str] = []
        self.websocket_routes: list[tuple[str, object]] = []
        self.cdp_sessions: list[_FakeCDPSession] = []
        self._storage_state_data = storage_state_data or {}

    async def new_page(self) -> _FakePage:
        return self._page

    async def add_cookies(self, cookies: list[dict]) -> None:
        self.cookies_added.extend(cookies)

    async def add_init_script(self, script: str | None = None, path: str | None = None) -> None:
        self.init_scripts.append(script or "")

    async def route(self, pattern: str, handler) -> None:
        self.routes.append((pattern, handler))

    async def route_web_socket(self, pattern: str, handler) -> None:
        self.websocket_routes.append((pattern, handler))

    async def new_cdp_session(self, page: _FakePage) -> _FakeCDPSession:
        session = _FakeCDPSession()
        self.cdp_sessions.append(session)
        return session

    async def close(self) -> None:
        self.closed = True

    async def storage_state(self) -> dict:
        return dict(self._storage_state_data)


class _FakeBrowser:
    def __init__(self, context: _FakeContext):
        self._context = context
        self.new_context_calls: list[dict] = []

    async def new_context(self, **kwargs) -> _FakeContext:
        self.new_context_calls.append(kwargs)
        return self._context


class _FakeSocksProxy:
    instances: list[_FakeSocksProxy] = []

    def __init__(
        self,
        *,
        connect_timeout: float,
        max_clients: int,
        is_host_allowed=None,
        on_connected=None,
    ):
        self.connect_timeout = connect_timeout
        self.max_clients = max_clients
        self.is_host_allowed = is_host_allowed
        self.on_connected = on_connected
        self.started = False
        self.closed = False
        self.url = "socks5://127.0.0.1:43123"
        self.instances.append(self)

    async def start(self) -> None:
        self.started = True

    async def close(self) -> None:
        self.closed = True


def _scope() -> ScopePolicy:
    config = ScopeConfig(
        allowed_domains=["example.com", "*.example.com"],
        third_party_policy=ThirdPartyPolicy.SKIP,
    )
    return ScopePolicy(config)


@pytest.fixture
def _enable_headless(monkeypatch):
    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _FakeSocksProxy)
    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda url: (True, "OK"),
    )
    _FakeSocksProxy.instances.clear()


@pytest.mark.asyncio
async def test_headless_create_context_applies_cookies_and_auth_headers(_enable_headless):
    page = _FakePage()
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    auth = AuthConfig(
        cookies={"session": "abc123"},
        headers={"X-Test": "1"},
        bearer_token="secret-token",
    )
    collector = HeadlessCollector(CrawlerConfig(), auth)
    collector._browser = browser

    created = await collector._create_context("https://example.com/app", _scope())

    assert created is context
    assert browser.new_context_calls
    assert browser.new_context_calls[0]["ignore_https_errors"] is False
    assert browser.new_context_calls[0]["service_workers"] == "block"
    assert browser.new_context_calls[0]["proxy"] == {
        "server": "socks5://127.0.0.1:43123",
        "bypass": "<-loopback>",
    }
    assert context.cookies_added == [{
        "name": "session",
        "value": "abc123",
        "url": "https://example.com/",
        "secure": True,
    }]
    assert context.routes and context.routes[0][0] == "**/*"

    route = _FakeRoute()
    request = _FakeRequest(headers={"Accept": "*/*"})
    await context.routes[0][1](route, request)

    assert route.continued_headers == {
        "Accept": "*/*",
        "X-Test": "1",
        "Authorization": "Bearer secret-token",
    }


def test_headless_captures_xhr_fetch_requests_for_dormant_baseline(_enable_headless):
    """enh2: _on_response records xhr/fetch URLs (with method) and ignores non-API resources."""
    collector = HeadlessCollector(CrawlerConfig())
    scope = _scope()

    collector._on_response(
        _FakeResponse("https://example.com/api/v1/users", content_type="application/json",
                      method="GET", resource_type="xhr"),
        "https://example.com", scope,
    )
    collector._on_response(
        _FakeResponse("https://example.com/api/v1/orders", content_type="application/json",
                      method="POST", resource_type="fetch"),
        "https://example.com", scope,
    )
    # Non-API resources must NOT be recorded as observed API calls.
    collector._on_response(
        _FakeResponse("https://example.com/app.js", content_type="application/javascript",
                      method="GET", resource_type="script"),
        "https://example.com", scope,
    )
    collector._on_response(
        _FakeResponse("https://example.com/style.css", content_type="text/css",
                      method="GET", resource_type="stylesheet"),
        "https://example.com", scope,
    )

    assert collector.observed_requests == {
        ("GET", "https://example.com/api/v1/users"),
        ("POST", "https://example.com/api/v1/orders"),
    }


def test_headless_observed_requests_survive_reset_resume_state(_enable_headless):
    """Observations accumulate across per-page route exploration (reset must not clear them)."""
    collector = HeadlessCollector(CrawlerConfig())
    collector._on_response(
        _FakeResponse("https://example.com/api/x", content_type="application/json",
                      method="GET", resource_type="xhr"),
        "https://example.com", _scope(),
    )
    collector.reset_resume_state()
    assert ("GET", "https://example.com/api/x") in collector.observed_requests


async def _route_handler_for(
    config,
    auth=None,
    *,
    scope=None,
    target_url="https://example.com/app",
    **collector_kwargs,
):
    """Build a context via _create_context and return (collector, installed route handler)."""
    page = _FakePage()
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    collector = HeadlessCollector(config, auth, **collector_kwargs)
    collector._browser = browser
    created = await collector._create_context(target_url, scope or _scope())
    handler = created.routes[-1][1] if created.routes else None
    return collector, handler


@pytest.mark.asyncio
async def test_state_change_guard_installed_by_default(_enable_headless):
    # block_state_changing_requests defaults True => guard handler installed even with no auth,
    # and service workers are blocked so nothing bypasses it. Interactive clicking stays off.
    page = _FakePage()
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = browser
    created = await collector._create_context("https://example.com/app", _scope())
    assert created.routes and created.routes[-1][0] == "**/*"
    assert browser.new_context_calls[0].get("service_workers") == "block"
    assert collector.config.interactive_clicking is False


@pytest.mark.asyncio
async def test_security_route_remains_installed_when_mutation_guard_and_auth_are_disabled(
    _enable_headless,
):
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False)
    )
    assert handler is not None
    assert collector._browser.new_context_calls[0]["service_workers"] == "block"


@pytest.mark.asyncio
async def test_state_change_blocked_is_attempted_but_not_dispatched_or_observed(_enable_headless):
    collector, handler = await _route_handler_for(CrawlerConfig())  # guard on by default
    assert handler is not None
    collector._suppress_mutations = True  # exploration phase in flight
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        route = _FakeRoute()
        url = f"https://example.com/api/{method.lower()}"
        await handler(route, _FakeRequest(method=method, resource_type="xhr", url=url))
        assert route.aborted and not route.continued, method
    assert {b["method"] for b in collector._blocked_state_changes} == {"POST", "PUT", "PATCH", "DELETE"}
    assert {item["method"] for item in collector.attempted_state_changes} == {
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
    }
    assert all(item["allowed"] is False for item in collector.attempted_state_changes)
    assert collector.dispatched_requests == set()
    assert collector.observed_requests == set()


@pytest.mark.asyncio
async def test_idempotent_requests_pass_during_exploration(_enable_headless):
    collector, handler = await _route_handler_for(CrawlerConfig())
    collector._suppress_mutations = True
    # FIX-G S-5: the armed guard is an allowlist of the safe methods; OPTIONS passes only as a
    # browser-generated CORS preflight (an explicit OPTIONS request is held, see
    # tests/test_collector/test_fixg_headless_guard.py).
    preflight = {"access-control-request-method": "PUT"}
    for method, headers in (("GET", None), ("HEAD", None), ("OPTIONS", preflight)):
        route = _FakeRoute()
        await handler(route, _FakeRequest(method=method, headers=headers))
        assert route.continued and not route.aborted, method
    assert collector._blocked_state_changes == []


@pytest.mark.asyncio
async def test_state_change_passes_outside_exploration(_enable_headless):
    # The app's own load-time POSTs (outside the exploration phase) must NOT be blocked.
    collector, handler = await _route_handler_for(CrawlerConfig())
    assert collector._suppress_mutations is False
    route = _FakeRoute()
    await handler(route, _FakeRequest(method="POST", resource_type="xhr"))
    assert route.continued and not route.aborted
    assert collector._blocked_state_changes == []


@pytest.mark.asyncio
async def test_confirm_handler_can_allow_state_change(_enable_headless):
    collector, handler = await _route_handler_for(CrawlerConfig())
    seen = []
    collector.on_state_change_attempt = lambda info: (seen.append(info) or True)
    collector._suppress_mutations = True
    route = _FakeRoute()
    await handler(
        route,
        _FakeRequest(
            method="POST",
            resource_type="xhr",
            url="https://example.com/api/delete",
        ),
    )
    assert route.continued and not route.aborted
    assert seen and seen[0]["method"] == "POST" and seen[0]["url"].endswith("/api/delete")
    assert collector._blocked_state_changes == []
    assert collector.attempted_state_changes[-1]["allowed"] is True
    assert ("POST", "https://example.com/api/delete") in collector.dispatched_requests
    # Dispatch acceptance is not a response. _on_response owns response-observed evidence.
    assert collector.observed_requests == set()


@pytest.mark.asyncio
async def test_async_confirm_handler_can_deny_state_change(_enable_headless):
    collector, handler = await _route_handler_for(CrawlerConfig())

    async def deny(info):
        return False

    collector.on_state_change_attempt = deny
    collector._suppress_mutations = True
    route = _FakeRoute()
    await handler(route, _FakeRequest(method="DELETE"))
    assert route.aborted and not route.continued
    assert len(collector._blocked_state_changes) == 1


@pytest.mark.asyncio
async def test_auth_headers_are_injected_only_on_the_exact_origin(_enable_headless):
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False),
        auth=AuthConfig(headers={"X-Scan-Auth": "custom"}, bearer_token="s3cr3t"),
        scope=ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE)),
    )
    assert handler is not None
    for url in ("https://example.com/api/x", "https://EXAMPLE.com:443/y"):
        route = _FakeRoute()
        await handler(route, _FakeRequest(method="GET", resource_type="xhr", url=url))
        assert route.continued
        assert "s3cr3t" in (route.continued_headers or {}).get("Authorization", ""), url
        assert (route.continued_headers or {}).get("X-Scan-Auth") == "custom"
    for url in (
        "https://api.example.com/y",
        "https://sibling.example.com/y",
        "http://example.com/y",
        "https://example.com:8443/y",
        "https://attacker.co.uk/y",
        "https://attacker.com.au/y",
    ):
        route = _FakeRoute()
        inherited = {
            "authorization": "Bearer s3cr3t",
            "x-scan-auth": "custom",
            "Accept": "*/*",
        }
        await handler(
            route,
            _FakeRequest(method="GET", resource_type="xhr", url=url, headers=inherited),
        )
        assert route.continued
        lowered = {name.lower(): value for name, value in (route.continued_headers or {}).items()}
        assert "authorization" not in lowered, url
        assert "x-scan-auth" not in lowered, url
        assert lowered["accept"] == "*/*"


@pytest.mark.asyncio
async def test_headless_jar_holds_a_configured_cookie_header_and_never_forwards_it(_enable_headless):
    """`-H "Cookie: ..."` is the session copied from a browser: its pairs go into the context's
    cookie jar (explicit cookies win), and the header itself is never sent verbatim."""
    page = _FakePage()
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    auth = AuthConfig(
        cookies={"session": "from-flag"},
        headers={"Cookie": "session=from-header; csrftoken=xyz", "X-Test": "1"},
    )
    collector = HeadlessCollector(CrawlerConfig(), auth)
    collector._browser = browser

    await collector._create_context("https://example.com/app", _scope())

    assert sorted(context.cookies_added, key=lambda cookie: cookie["name"]) == [
        {"name": "csrftoken", "value": "xyz", "url": "https://example.com/", "secure": True},
        {"name": "session", "value": "from-flag", "url": "https://example.com/", "secure": True},
    ]
    route = _FakeRoute()
    await context.routes[0][1](route, _FakeRequest(headers={"Accept": "*/*"}))
    assert route.continued_headers == {"Accept": "*/*", "X-Test": "1"}


@pytest.mark.asyncio
async def test_public_suffix_sibling_never_receives_target_credentials(_enable_headless):
    _, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False),
        auth=AuthConfig(bearer_token="s3cr3t"),
        target_url="https://victim.co.uk/app",
        scope=ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE)),
    )
    route = _FakeRoute()
    await handler(
        route,
        _FakeRequest(
            url="https://attacker.co.uk/collect",
            headers={"Authorization": "Bearer s3cr3t"},
        ),
    )
    lowered = {name.lower(): value for name, value in (route.continued_headers or {}).items()}
    assert "authorization" not in lowered


@pytest.mark.asyncio
async def test_idna_equivalent_exact_origin_receives_credentials(_enable_headless):
    _, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False),
        auth=AuthConfig(bearer_token="s3cr3t"),
        target_url="https://b\u00fccher.example/app",
        scope=ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE)),
    )
    route = _FakeRoute()
    await handler(route, _FakeRequest(url="https://xn--bcher-kva.example/api"))
    assert (route.continued_headers or {})["Authorization"] == "Bearer s3cr3t"


@pytest.mark.asyncio
async def test_route_aborts_document_subresource_and_websocket_urls_the_url_policy_refuses(
    _enable_headless,
    monkeypatch,
):
    validated: list[str] = []

    def validate(url):
        validated.append(url)
        return False, "No hostname in URL"

    monkeypatch.setattr(headless_module, "is_url_safe", validate)
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False),
        scope=ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE)),
    )
    for resource_type, url in (
        ("document", "https://example.com/admin"),
        ("script", "https://cdn.example.net/app.js"),
        ("image", "https://img.example.org/pixel"),
        ("xhr", "https://api.example.com/api"),
        ("fetch", "https://[2001:db8::1]/api"),
        ("websocket", "ws://live.example.com/live"),
        ("websocket", "wss://stream.example.com/live"),
    ):
        route = _FakeRoute()
        await handler(route, _FakeRequest(url=url, resource_type=resource_type))
        assert route.aborted and not route.continued, (resource_type, url)

    assert collector.blocked_request_count == 7
    assert len(collector.blocked_requests) == 7
    assert {row["reason"] for row in collector.blocked_requests} == {"invalid request URL"}
    # WebSocket URLs are judged as their HTTP equivalents; nothing is resolved before the dial.
    assert "http://live.example.com/live" in validated
    assert "https://stream.example.com/live" in validated
    assert len(validated) == 7


@pytest.mark.asyncio
async def test_route_validation_exception_and_unsupported_scheme_fail_closed(
    _enable_headless,
    monkeypatch,
):
    def explode(*args, **kwargs):
        raise OSError("resolver failure token=secret")

    monkeypatch.setattr(headless_module, "is_url_safe", explode)
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False)
    )
    for url in ("https://example.com/api", "file:///etc/passwd", "ftp://example.com/a"):
        route = _FakeRoute()
        await handler(route, _FakeRequest(url=url))
        assert route.aborted and not route.continued

    local_route = _FakeRoute()
    await handler(local_route, _FakeRequest(url="blob:https://example.com/id"))
    assert local_route.continued and not local_route.aborted
    assert collector.blocked_request_count == 3
    assert collector.blocked_requests[0]["reason"] == "request validation failed: OSError"
    assert all(len(row["url"]) <= 2048 for row in collector.blocked_requests)


@pytest.mark.asyncio
@pytest.mark.parametrize(("allowed", "abort_fails"), [(True, False), (True, True), (False, True)])
async def test_failed_route_settlement_releases_playwright_dispatcher(
    _enable_headless, monkeypatch, allowed, abort_fails,
):
    handled = asyncio.get_running_loop().create_future()

    class ClosingRoute(_FakeRoute):
        def __init__(self):
            super().__init__()
            self.abort_attempts = 0

        async def continue_(self, headers=None):
            await super().continue_(headers=headers)
            raise RuntimeError("Request could not be continued")

        async def abort(self):
            self.abort_attempts += 1
            if abort_fails:
                raise RuntimeError("Route is already handled")
            await super().abort()
            handled.set_result(True)

    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda *args, **kwargs: (allowed, "blocked"),
    )
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False)
    )
    route = ClosingRoute()

    callback = asyncio.create_task(handler(route, _FakeRequest(url="https://example.com/api")))
    # Playwright waits for both our callback and acknowledgement of a route command.
    dispatcher = asyncio.gather(handled, callback)
    try:
        if abort_fails:
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(dispatcher, timeout=1)
        else:
            await asyncio.wait_for(dispatcher, timeout=1)
    finally:
        handled.cancel()

    assert callback.cancelled() is abort_fails
    assert route.abort_attempts == 1
    assert route.continued is allowed
    assert collector.blocked_request_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["continue", "fulfill", "abort"])
async def test_context_close_waits_for_in_flight_route_command(_enable_headless, command):
    sent = asyncio.Event()
    acknowledge = asyncio.Event()
    commands = []
    completed = []

    class Route:
        async def send(self, name):
            commands.append(name)
            sent.set()
            await acknowledge.wait()
            completed.append(name)

        async def continue_(self, headers):
            await self.send("continue")

        async def fulfill(self, **kwargs):
            await self.send("fulfill")

        async def abort(self):
            await self.send("abort")

    context = _FakeContext(_FakePage())
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = _FakeBrowser(context)
    await collector._create_context("https://example.com", _scope())
    url = "https://other.test/" if command == "abort" else "https://example.com/app.js"
    response = _FakeResponse(url, resource_type="script")
    if command == "fulfill":
        response.headers["cache-control"] = "immutable"
        collector._script_cache.admit(response, b"let value = 1", None)

    callback = asyncio.create_task(context.routes[0][1](Route(), response.request))
    await asyncio.wait_for(sent.wait(), timeout=1)
    close = asyncio.create_task(collector._close_context(context))
    asyncio.get_running_loop().call_soon(acknowledge.set)
    await asyncio.wait_for(asyncio.gather(callback, close), timeout=1)

    assert commands == completed == [command]
    assert context.closed
    assert not collector._has_pending_cleanup()


@pytest.mark.asyncio
async def test_context_close_cancels_waiting_routes_and_keeps_late_requests_blocked(
    _enable_headless,
):
    waiting = asyncio.Event()
    cancelled = asyncio.Event()

    class Limiter:
        async def acquire(self, url):
            waiting.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

    late_route = _FakeRoute()

    class ClosingContext(_FakeContext):
        async def close(self):
            assert cancelled.is_set()
            await self.routes[0][1](late_route, _FakeRequest())
            await super().close()

    context = ClosingContext(_FakePage())
    # F-05 §9.2: first-party requests skip the spacing by default; this pins the shared limiter.
    collector = HeadlessCollector(CrawlerConfig(first_party_unbounded=False), rate_limiter=Limiter())
    collector._browser = _FakeBrowser(context)
    await collector._create_context("https://example.com", _scope())
    route = _FakeRoute()
    callback = asyncio.create_task(context.routes[0][1](route, _FakeRequest()))
    await waiting.wait()

    await asyncio.wait_for(collector._close_context(context), timeout=1)
    await callback

    assert context.closed
    assert route.aborted and not route.continued
    assert late_route.aborted and not late_route.continued
    assert not collector._context_lifecycles
    assert not collector._has_pending_cleanup()


@pytest.mark.asyncio
async def test_closed_context_releases_ownership_after_late_route_settlement(
    _enable_headless,
):
    waiting = asyncio.Event()
    aborting = asyncio.Event()
    release_abort = asyncio.Event()

    class Limiter:
        async def acquire(self, url):
            waiting.set()
            await asyncio.Event().wait()

    class SlowAbortRoute(_FakeRoute):
        async def abort(self, *args, **kwargs):
            aborting.set()
            await release_abort.wait()
            await super().abort(*args, **kwargs)

    context = _FakeContext(_FakePage())
    collector = HeadlessCollector(
        # F-05 §9.2: first-party requests skip the spacing by default; this pins the shared limiter.
        CrawlerConfig(cleanup_timeout_s=0.02, first_party_unbounded=False), rate_limiter=Limiter(),
    )
    collector._browser = _FakeBrowser(context)
    await collector._create_context("https://example.com", _scope())
    route = SlowAbortRoute()
    callback = asyncio.create_task(context.routes[0][1](route, _FakeRequest()))
    await waiting.wait()
    lifecycle = collector._context_lifecycle(context)

    try:
        with pytest.raises(asyncio.TimeoutError, match="route callbacks did not stop"):
            await asyncio.wait_for(
                collector._close_context(context, deadline=collector._begin_cleanup()),
                timeout=0.5,
            )
        assert aborting.is_set()
        assert context.closed
        assert lifecycle.closed
        assert collector._has_pending_cleanup()
    finally:
        release_abort.set()
        await asyncio.wait_for(callback, timeout=0.5)

    assert route.aborted and not route.continued
    assert not collector._context_lifecycles
    assert not collector._has_pending_cleanup()


@pytest.mark.asyncio
async def test_settled_page_keeps_body_drain_budget_and_resets_cleanup_budget(
    _enable_headless, monkeypatch,
):
    clock = [40.0]
    monkeypatch.setattr(headless_module, "monotonic", lambda: clock[0])
    deadlines = []

    class Browser(_FakeBrowser):
        async def close(self):
            pass

    collector = HeadlessCollector(CrawlerConfig(
        cleanup_timeout_s=2, headless_wait_time=0, explore_routes=False,
    ))
    collector._browser = Browser(_FakeContext(_FakePage()))
    await_cleanup = collector._await_cleanup

    async def record_deadline(operation, deadline):
        deadlines.append(deadline)
        return await await_cleanup(operation, deadline)

    monkeypatch.setattr(collector, "_await_cleanup", record_deadline)
    assert [ref async for ref in collector.collect("https://example.com", _scope())] == []
    assert deadlines == [100.0, 42.0, 42.0]
    assert collector._active_cleanup_deadline is None

    clock[0] = 100.0
    deadlines.clear()
    await collector.teardown()
    assert deadlines == [102.0, 102.0]
    assert collector._active_cleanup_deadline is None


@pytest.mark.asyncio
@pytest.mark.parametrize("cleanup_timeout_s", [None, 0.03])
async def test_collection_cancel_bounds_progress_and_seals_response_admission(
    _enable_headless, cleanup_timeout_s,
):
    progress_started = asyncio.Event()
    progress_cancelled = asyncio.Event()
    navigation_started = asyncio.Event()
    body_release = asyncio.Event()
    late_body_reads = []
    saved_states = []

    class AdmittedResponse(_FakeResponse):
        async def body(self):
            await body_release.wait()
            return b"const admitted = true;"

    class LateResponse(_FakeResponse):
        async def body(self):
            late_body_reads.append(self.url)
            return b"const late = true;"

    class WaitingPage(_FakePage):
        async def goto(self, url, wait_until, timeout):
            await super().goto(url, wait_until, timeout)
            await progress_started.wait()
            navigation_started.set()
            await asyncio.Event().wait()

    page = WaitingPage(responses=[
        _FakeResponse("https://example.com/early.js"),
        AdmittedResponse("https://example.com/admitted.js"),
    ])

    class ClosingContext(_FakeContext):
        async def close(self):
            # Even an already-queued listener callback must not admit a late body.
            for handler in page.handlers.get("response", []):
                handler(LateResponse("https://example.com/late.js"))
            await super().close()

    context = ClosingContext(page)
    collector = HeadlessCollector(CrawlerConfig(
        request_timeout=0.01, page_timeout=0.01, explore_routes=False,
        cleanup_timeout_s=cleanup_timeout_s,
    ))
    collector._browser = _FakeBrowser(context)

    async def progress(state):
        saved_states.append(state)
        progress_started.set()
        try:
            await asyncio.Event().wait()
        finally:
            progress_cancelled.set()

    collector.on_progress = progress

    async def collect():
        return [ref async for ref in collector.collect("https://example.com", _scope())]

    task = asyncio.create_task(collect())
    await asyncio.wait_for(navigation_started.wait(), timeout=1)
    task.cancel()
    await asyncio.sleep(0)
    body_release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=1)

    assert progress_cancelled.is_set()
    assert context.closed
    assert late_body_reads == []
    assert any(
        ref["url"] == "https://example.com/admitted.js"
        for state in saved_states
        for ref in state["discovered_refs"]
    )
    assert not collector._progress_tasks
    assert not collector._has_pending_cleanup()
    assert (collector._active_cleanup_deadline is not None) is (cleanup_timeout_s is not None)


@pytest.mark.asyncio
@pytest.mark.parametrize("cleanup_timeout_s", [None, 0.02])
async def test_unsettled_progress_cleanup_is_bounded_and_prevents_collector_reuse(
    _enable_headless,
    monkeypatch, cleanup_timeout_s,
):
    started = asyncio.Event()
    release = asyncio.Event()

    async def stubborn_progress():
        started.set()
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                continue

    collector = HeadlessCollector(CrawlerConfig(cleanup_timeout_s=cleanup_timeout_s))
    monkeypatch.setattr(collector, "_response_body_drain_timeout", lambda: 0.02)
    collector._create_progress_task(asyncio.get_running_loop(), stubborn_progress())
    await started.wait()
    collector._admission_closed = True
    try:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(collector._wait_for_progress_notifications(), timeout=0.5)
        assert collector._has_pending_cleanup()
        with pytest.raises(RuntimeError, match="Previous headless cleanup"):
            await anext(collector.collect("https://example.com", _scope()))
    finally:
        release.set()
        await asyncio.wait_for(
            asyncio.gather(
                *collector._progress_tasks, *collector._cleanup_tasks,
                return_exceptions=True,
            ),
            timeout=1,
        )
    assert not collector._has_pending_cleanup()


@pytest.mark.asyncio
async def test_redirect_policy_is_enforced_for_every_hop(_enable_headless):
    open_scope = ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE))
    _, no_follow = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False, follow_redirects=False),
        scope=open_scope,
    )
    first = _FakeRequest(url="https://example.com/start")
    redirected = _FakeRequest(url="https://example.com/next", redirected_from=first)
    blocked = _FakeRoute()
    await no_follow(blocked, redirected)
    assert blocked.aborted

    _, capped = await _route_handler_for(
        CrawlerConfig(
            block_state_changing_requests=False,
            follow_redirects=True,
            max_redirects=1,
            # F-05 §6.2: first-party navigation hops are uncounted by default; this pins the count.
            first_party_unbounded=False,
        ),
        scope=open_scope,
    )
    allowed = _FakeRoute()
    await capped(allowed, redirected)
    assert allowed.continued
    second = _FakeRequest(url="https://example.com/two", redirected_from=redirected)
    over_limit = _FakeRoute()
    await capped(over_limit, second)
    assert over_limit.aborted


@pytest.mark.asyncio
async def test_safe_network_requests_share_existing_rate_limiter(_enable_headless):
    class Limiter:
        def __init__(self):
            self.urls: list[str] = []

        async def acquire(self, url: str) -> None:
            self.urls.append(url)

    limiter = Limiter()
    _, handler = await _route_handler_for(
        # F-05 §9.2: first-party requests skip the spacing by default; this pins the shared limiter.
        CrawlerConfig(block_state_changing_requests=False, first_party_unbounded=False),
        rate_limiter=limiter,
    )
    route = _FakeRoute()
    await handler(route, _FakeRequest(url="wss://example.com/live", resource_type="websocket"))

    assert route.continued
    assert limiter.urls == ["https://example.com/live"]


@pytest.mark.asyncio
async def test_blocked_request_telemetry_is_bounded(_enable_headless, monkeypatch):
    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda *args, **kwargs: (False, "blocked"),
    )
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False)
    )
    for index in range(HeadlessCollector._MAX_BLOCKED_REQUESTS + 5):
        route = _FakeRoute()
        await handler(
            route,
            _FakeRequest(url=f"https://example.com/private/{index}?token=secret"),
        )

    assert collector.blocked_request_count == HeadlessCollector._MAX_BLOCKED_REQUESTS + 5
    assert len(collector.blocked_requests) == HeadlessCollector._MAX_BLOCKED_REQUESTS
    assert collector.blocked_requests_dropped == 5
    assert "token=secret" in str(collector.blocked_requests)
    assert all(len(row["url"]) <= 2048 for row in collector.blocked_requests)


@pytest.mark.asyncio
async def test_explore_routes_arms_guard_for_route_link_clicks(_enable_headless):
    # Regression: route-link clicks must run with the guard armed (route-link-induced
    # mutations are covered, not just interactive-element clicks).
    armed = {"during_click": None}

    class _ProbeElement:
        def __init__(self, collector):
            self.click_count = 0
            self._c = collector

        async def click(self):
            self.click_count += 1
            armed["during_click"] = self._c._suppress_mutations

    collector = HeadlessCollector(
        CrawlerConfig(page_timeout=1, headless_wait_time=0, explore_routes=True,
                      max_route_exploration=10)
    )
    probe = _ProbeElement(collector)
    page = _FakePage(
        evaluate_result=["/first"],
        selector_elements={'a[href="/first"]': probe},
    )
    await collector._explore_routes(page, "https://example.com/app", _scope())
    assert probe.click_count == 1
    assert armed["during_click"] is True          # armed while the route link was clicked
    # The guard now STAYS armed after exploration (reset per-page in _create_context) so a
    # click-scheduled deferred mutation fired after the settle is still suppressed.
    assert collector._suppress_mutations is True


@pytest.mark.asyncio
async def test_interactive_clicking_disabled_skips_element_clicks(_enable_headless):
    # interactive_clicking off (default) => _explore_routes must NOT click UI button/tab elements.
    clickable = _FakeElement()
    page = _FakePage(
        evaluate_result=[],
        selector_lists={HeadlessCollector._INTERACTIVE_SELECTORS[0]: [clickable]},
    )
    collector = HeadlessCollector(
        CrawlerConfig(page_timeout=1, headless_wait_time=0, explore_routes=True,
                      interactive_clicking=False)
    )
    await collector._explore_routes(page, "https://example.com/app", _scope())
    assert clickable.click_count == 0
    assert collector._interactive_complete is False


@pytest.mark.asyncio
async def test_interactive_clicking_enabled_arms_and_disarms_suppression(_enable_headless):
    clickable = _FakeElement()
    page = _FakePage(
        evaluate_result=[],
        selector_lists={HeadlessCollector._INTERACTIVE_SELECTORS[0]: [clickable]},
    )
    collector = HeadlessCollector(
        CrawlerConfig(page_timeout=1, headless_wait_time=0, explore_routes=True,
                      interactive_clicking=True)
    )
    await collector._explore_routes(page, "https://example.com/app", _scope())
    assert clickable.click_count == 1
    assert collector._interactive_complete is True
    # The guard STAYS armed after the phase (reset per-page in _create_context) so a click-
    # scheduled deferred mutation firing after the settle is still suppressed.
    assert collector._suppress_mutations is True


@pytest.mark.asyncio
async def test_headless_create_context_ignores_legacy_plaintext_browser_storage_state(_enable_headless):
    page = _FakePage()
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    collector = HeadlessCollector(CrawlerConfig())
    collector._browser = browser
    collector.load_resume_state({
        "browser_storage_state": {
            "cookies": [{"name": "session", "value": "abc123"}],
            "origins": [{"origin": "https://example.com", "localStorage": []}],
        }
    })

    await collector._create_context("https://example.com/app", _scope())

    assert "storage_state" not in browser.new_context_calls[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("page_timeout", [0, 1])
async def test_headless_collect_falls_back_and_deduplicates_js_refs(
    _enable_headless, page_timeout,
):
    page = _FakePage(
        responses=[
            _FakeResponse(
                "https://example.com/static/app.js",
                content_type="application/javascript",
                frame_url="https://example.com/dashboard",
            ),
            _FakeResponse(
                "https://example.com/static/app.js",
                content_type="application/javascript",
                frame_url="https://example.com/dashboard",
            ),
            _FakeResponse(
                "https://example.com/static/chunk.js",
                content_type="text/plain",
                frame_url="https://example.com/dashboard",
            ),
            _FakeResponse(
                "https://cdn.example.net/lib.js",
                content_type="application/javascript",
                frame_url="https://example.com/dashboard",
            ),
            _FakeResponse(
                "https://example.com/static/app.css",
                content_type="text/css",
                frame_url="https://example.com/dashboard",
            ),
        ],
        fail_networkidle=True,
    )
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    collector = HeadlessCollector(
        CrawlerConfig(page_timeout=page_timeout, headless_wait_time=0, explore_routes=False)
    )
    collector._browser = browser

    refs = [ref async for ref in collector.collect("https://example.com/app", _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/app.js",
        "https://example.com/static/chunk.js",
    ]
    assert all(ref.method == LoadMethod.NETWORK_CAPTURE for ref in refs)
    assert all(ref.initiator == "https://example.com/app" for ref in refs)
    assert all(ref.load_context == "https://example.com/dashboard" for ref in refs)
    assert [call[1] for call in page.goto_calls] == ["networkidle", "domcontentloaded"]
    assert [call[2] for call in page.goto_calls] == [page_timeout * 1000] * 2
    assert collector.config.navigation_attempt_timeout is None
    assert context.closed is True


@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True, "1"])
def test_navigation_attempt_timeout_requires_a_finite_positive_number(value):
    with pytest.raises(ValueError):
        CrawlerConfig(navigation_attempt_timeout=value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scenario", "elapsed", "failed"),
    [
        ("dom_ready", 1.0, False),
        ("dom_pending", 1.0, True),
        ("dom_pending", 0.6, False),
        ("unrelated_document", 1.0, True),
    ],
)
async def test_navigation_deadline_reuses_only_the_committed_attempt_document(
    _enable_headless, monkeypatch, scenario, elapsed, failed,
):
    clock = [10.0]
    monkeypatch.setattr(headless_module, "monotonic", lambda: clock[0])

    class BodyResponse(_FakeResponse):
        async def body(self):
            await asyncio.sleep(0)
            return b"const captured = true;"

    class CommittedPage(_FakePage):
        def __init__(self):
            super().__init__()
            self.main_frame = _FakeFrame("about:blank")
            self.wait_calls = []

        def emit(self, event, *args):
            for handler in list(self.handlers.get(event, [])):
                handler(*args)

        async def goto(self, url, wait_until, timeout):
            self.goto_calls.append((url, wait_until, timeout))
            assert wait_until == "networkidle"
            document_url = url + "/other" if scenario == "unrelated_document" else url
            request = _FakeRequest(url=document_url)
            request.frame = self.main_frame
            request.is_navigation_request = lambda: True
            response = _FakeResponse(document_url, content_type="text/html")
            response.request = request
            self.emit("request", request)
            self.emit("response", response)
            self.main_frame.url = self.url = document_url
            self.emit("framenavigated", self.main_frame)
            if scenario != "dom_pending":
                self.emit("domcontentloaded", self)
            self.emit("response", BodyResponse("https://example.com/captured.js"))
            clock[0] += elapsed
            raise headless_module.PlaywrightTimeoutError("networkidle did not settle")

        async def wait_for_load_state(self, state, timeout):
            self.wait_calls.append((state, timeout))
            self.emit("domcontentloaded", self)

    page = CommittedPage()
    collector = HeadlessCollector(CrawlerConfig(
        page_timeout=0, navigation_attempt_timeout=1.0,
        max_retries=0, headless_wait_time=0, explore_routes=False,
    ))
    collector._browser = _FakeBrowser(_FakeContext(page))

    refs = [ref async for ref in collector.collect("https://example.com/app", _scope())]

    assert len(page.goto_calls) == 1
    assert page.goto_calls[0][2] == pytest.approx(1000)
    expected_waits = [] if elapsed == 1.0 else [("domcontentloaded", pytest.approx(400))]
    assert page.wait_calls == expected_waits
    assert bool(collector.retryable_failures) is failed
    assert [(ref.url, ref.captured_content) for ref in refs] == [
        ("https://example.com/captured.js", b"const captured = true;")
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("page_timeout", [0, 0.75])
async def test_navigation_early_failure_uses_remaining_budget_and_retry_starts_fresh(
    _enable_headless, monkeypatch, page_timeout,
):
    clock = [10.0]
    monkeypatch.setattr(headless_module, "monotonic", lambda: clock[0])

    class FailingPage(_FakePage):
        async def goto(self, url, wait_until, timeout):
            self.goto_calls.append((url, wait_until, timeout))
            if len(self.goto_calls) == 1:
                clock[0] += 0.6
                raise RuntimeError("early network failure")
            if len(self.goto_calls) == 2:
                clock[0] += 0.4
                raise headless_module.PlaywrightTimeoutError("fallback timed out")
            self.url = url

    page = FailingPage()
    collector = HeadlessCollector(CrawlerConfig(
        page_timeout=page_timeout, navigation_attempt_timeout=1.0,
        max_retries=1, retry_delay=0, headless_wait_time=0, explore_routes=False,
    ))
    collector._browser = _FakeBrowser(_FakeContext(page))

    assert [ref async for ref in collector.collect("https://example.com/app", _scope())] == []

    assert [call[1] for call in page.goto_calls] == [
        "networkidle", "domcontentloaded", "networkidle",
    ]
    full_timeout = 750 if page_timeout else 1000
    assert [call[2] for call in page.goto_calls] == pytest.approx([
        full_timeout, 400, full_timeout,
    ])
    assert not collector.retryable_failures


@pytest.mark.asyncio
async def test_headless_wait_observations_count_fallback_dispatch_and_late_capture_without_changes(
    _enable_headless,
):
    class BrokenObservation:
        def start_span(self, *_args, **_kwargs):
            raise RuntimeError("observer unavailable")

        def invalidate(self, _code):
            pass

    observations = PerformanceCollector(mode="diagnostic")

    async def run(observer):
        body_release = asyncio.Event()
        route_calls = []
        limiter_calls = []

        class Limiter:
            async def acquire(self, url):
                limiter_calls.append(url)

        class LateResponse(_FakeResponse):
            async def body(self):
                await body_release.wait()
                return b"const privateBody = true;"

        class Page(_FakePage):
            async def goto(self, url, wait_until, timeout):
                self.goto_calls.append((url, wait_until, timeout))
                self.url = url
                route = _FakeRoute()
                await context.routes[0][1](route, _FakeRequest(url=url))
                route_calls.append((route.continued, route.aborted))
                if wait_until == "networkidle":
                    raise headless_module.PlaywrightTimeoutError("private navigation detail")
                for handler in self.handlers.get("response", []):
                    handler(LateResponse("https://example.com/private-body.js"))

        page = Page()
        context = _FakeContext(page)
        collector = HeadlessCollector(CrawlerConfig(
            navigation_attempt_timeout=1, max_retries=0, headless_wait_time=0,
            explore_routes=False,
            # F-05 §9.2: first-party requests skip the spacing by default; this pins the shared limiter.
            first_party_unbounded=False,
        ), rate_limiter=Limiter())
        collector._browser = _FakeBrowser(context)
        drain = collector._drain_response_bodies

        async def release_during_drain(*, deadline=None):
            body_release.set()
            await drain(deadline=deadline)

        collector._drain_response_bodies = release_during_drain
        with activate_collector(observer):
            refs = [ref async for ref in collector.collect("https://example.com/private-page", _scope())]
        return (
            [(ref.url, ref.captured_content) for ref in refs],
            [call[1] for call in page.goto_calls], route_calls, limiter_calls,
            list(collector.retryable_failures), context.closed,
        )

    signatures = [await run(observer) for observer in (None, observations, BrokenObservation())]
    assert signatures[0] == signatures[1] == signatures[2]
    receipt = observations.finish()

    def component(name):
        return next(row for row in receipt["components"] if row["reference"] == observations.reference(name))

    initial = component("headless_navigation_networkidle")
    assert initial["count"] == initial["failed"] == 1
    assert component("headless_navigation_fallback_timeout_without_commit_proof")["completed"] == 1
    assert component("headless_fallback_dispatch_timeout_without_commit_proof")["count"] == 1
    assert component("headless_rate_limit_wait")["count"] == 2
    assert component("headless_response_body_drain")["count"] == 2
    assert component("headless_body_capture_during_drain")["count"] == 1
    assert all(row["wall_ns"] >= 0 for row in receipt["components"])
    assert "private" not in repr(receipt)


@pytest.mark.asyncio
async def test_headless_collect_resumes_from_saved_current_page_url(_enable_headless):
    page = _FakePage()
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    collector = HeadlessCollector(
        CrawlerConfig(page_timeout=1, headless_wait_time=0, explore_routes=False)
    )
    collector._browser = browser
    collector.load_resume_state({
        "current_page_url": "https://example.com/app?step=2",
    })

    refs = [ref async for ref in collector.collect("https://example.com/app", _scope())]

    assert refs == []
    assert page.goto_calls[0][0] == "https://example.com/app?step=2"


@pytest.mark.asyncio
async def test_headless_multipage_find_page_links_filters_external_and_static_resources(_enable_headless):
    page = _FakePage(
        evaluate_result=[
            "https://example.com/next",
            "https://example.com/docs",
            "https://example.com/static/app.js",
            "https://example.com/image.png",
            "https://other.example.org/out",
            "https://example.com/next",
        ],
        content_html="""
            <html>
              <body>
                <a href="/next">Next</a>
                <a href="/docs">Docs</a>
              </body>
            </html>
        """,
    )
    context = _FakeContext(page)
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))

    async def _create_context(url: str, scope: ScopePolicy):
        return context

    collector._collector._browser = object()
    collector._collector._create_context = _create_context

    links = await collector._find_page_links("https://example.com", _scope())

    assert set(links) == {
        "https://example.com/next",
        "https://example.com/docs",
    }
    assert "href=\"/next\"" in collector._inflight_html
    assert context.closed is True


@pytest.mark.asyncio
async def test_headless_multipage_collector_tracks_page_progress(_enable_headless):
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))
    requested_urls: list[str] = []

    async def _collect(url: str, scope: ScopePolicy):
        requested_urls.append(url)
        if url == "https://example.com":
            yield JSReference(url="https://example.com/static/a.js")
        elif url == "https://example.com/next":
            yield JSReference(url="https://example.com/static/b.js")

    async def _find_links(url: str, scope: ScopePolicy):
        return ["https://example.com/next"] if url == "https://example.com" else []

    progress_states: list[dict] = []

    async def _on_page_complete(state):
        progress_states.append(state)

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.on_page_complete = _on_page_complete

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]
    assert requested_urls == ["https://example.com", "https://example.com/next"]
    assert progress_states[0]["inflight_page"]["url"] == "https://example.com"
    assert progress_states[0]["inflight_page"]["depth"] == 0
    assert any(
        state.get("inflight_page", {}).get("url") == "https://example.com"
        and state.get("inflight_page", {}).get("depth") == 0
        and state.get("collected_js_urls") == ["https://example.com/static/a.js"]
        and state.get("inflight_page", {}).get("discovered_refs") == [
            {"url": "https://example.com/static/a.js"}
        ]
        and state.get("inflight_page", {}).get("next_ref_index") == 1
        and state.get("inflight_page", {}).get("refs_complete") is True
        for state in progress_states
    )
    assert any(
        state.get("inflight_page", {}).get("discovered_links") == ["https://example.com/next"]
        and state.get("inflight_page", {}).get("next_link_index") == 0
        for state in progress_states
    )
    assert progress_states[-1]["pending_pages"] == []
    assert progress_states[-1]["collected_js_urls"] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]
    assert "inflight_page" not in progress_states[-1]


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_from_saved_page_queue(_enable_headless):
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))
    requested_urls: list[str] = []

    async def _collect(url: str, scope: ScopePolicy):
        requested_urls.append(url)
        if url == "https://example.com/next":
            yield JSReference(url="https://example.com/static/b.js")

    async def _find_links(url: str, scope: ScopePolicy):
        return []

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "pending_pages": [{"url": "https://example.com/next", "depth": 1}],
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_from_inflight_page(_enable_headless):
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))
    requested_urls: list[str] = []

    async def _collect(url: str, scope: ScopePolicy):
        requested_urls.append(url)
        if url == "https://example.com/next":
            yield JSReference(url="https://example.com/static/b.js")

    async def _find_links(url: str, scope: ScopePolicy):
        return []

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "pending_pages": [],
        "inflight_page": {"url": "https://example.com/next", "depth": 1},
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_with_collected_js_urls_and_skips_duplicate_ref(_enable_headless):
    """Saved collected JS URLs should suppress duplicate headless ref emission inside a resumed inflight page."""
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))
    requested_urls: list[str] = []

    async def _collect(url: str, scope: ScopePolicy):
        requested_urls.append(url)
        if url == "https://example.com/next":
            yield JSReference(url="https://example.com/static/a.js")
            yield JSReference(url="https://example.com/static/b.js")

    async def _find_links(url: str, scope: ScopePolicy):
        return []

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "collected_js_urls": ["https://example.com/static/a.js"],
        "pending_pages": [],
        "inflight_page": {"url": "https://example.com/next", "depth": 1},
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_with_saved_link_iteration_progress(_enable_headless):
    """Saved inflight link progress should avoid re-extracting headless links from the beginning."""
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))
    requested_urls: list[str] = []

    async def _collect(url: str, scope: ScopePolicy):
        requested_urls.append(url)
        if url == "https://example.com/next":
            yield JSReference(url="https://example.com/static/b.js")

    async def _find_links(url: str, scope: ScopePolicy):
        raise AssertionError("_find_page_links should not run when inflight link progress is restored")

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": ["https://example.com"],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com/next",
            "depth": 1,
            "discovered_links": [
                "https://example.com/already-seen",
            ],
            "next_link_index": 1,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]
    assert requested_urls == ["https://example.com/next"]


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_with_saved_ref_iteration_progress_without_recollect(_enable_headless):
    """Saved inflight ref progress should replay remaining refs without recollecting the page when ref discovery already completed."""
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=0, use_headless=True))

    async def _collect(url: str, scope: ScopePolicy):
        raise AssertionError("headless collect should not run when inflight ref progress is restored")
        yield  # pragma: no cover

    async def _find_links(url: str, scope: ScopePolicy):
        raise AssertionError("link extraction should not run at max_depth=0")

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "discovered_refs": [
                {"url": "https://example.com/static/a.js"},
                {"url": "https://example.com/static/b.js"},
            ],
            "next_ref_index": 1,
            "refs_complete": True,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == ["https://example.com/static/b.js"]


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_with_completed_empty_link_state_without_reextract(_enable_headless):
    """Completed empty headless link state should suppress link extraction on resumed pages with no discovered links."""
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=2, use_headless=True))

    async def _collect(url: str, scope: ScopePolicy):
        raise AssertionError("headless collect should not run when ref discovery already completed")
        yield  # pragma: no cover

    async def _find_links(url: str, scope: ScopePolicy):
        raise AssertionError("_find_page_links should not run when empty link completion is restored")

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "discovered_refs": [
                {"url": "https://example.com/static/a.js"},
            ],
            "next_ref_index": 1,
            "refs_complete": True,
            "discovered_links": [],
            "next_link_index": 0,
            "links_complete": True,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert refs == []


@pytest.mark.asyncio
async def test_headless_multipage_collector_resumes_link_extraction_from_html_snapshot_without_reopening_browser(_enable_headless):
    """Saved headless HTML snapshots should allow link extraction resume without opening a browser page again."""
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=1, use_headless=True))
    requested_urls: list[str] = []

    async def _collect(url: str, scope: ScopePolicy):
        requested_urls.append(url)
        if url == "https://example.com/":
            yield JSReference(url="https://example.com/static/a.js")
        elif url == "https://example.com/next":
            yield JSReference(url="https://example.com/static/b.js")

    async def _find_links(url: str, scope: ScopePolicy):
        raise AssertionError("_find_page_links should not run when html_snapshot is restored")

    collector._collector.collect = _collect
    collector._find_page_links = _find_links
    collector.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "html_snapshot": """
                <html>
                  <body>
                    <a href="/next">Next</a>
                    <a href="/static/app.js">Static asset</a>
                    <a href="https://other.example.org/out">External</a>
                  </body>
                </html>
            """,
        },
    })

    refs = [ref async for ref in collector.collect("https://example.com", _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]
    assert requested_urls == ["https://example.com/", "https://example.com/next"]


@pytest.mark.asyncio
async def test_headless_collector_resumes_route_exploration_from_saved_route_index(_enable_headless):
    """Saved route-exploration progress should skip already-clicked SPA links."""
    first = _FakeElement()
    second = _FakeElement()
    page = _FakePage(
        evaluate_result=["/first", "/second"],
        selector_elements={
            'a[href="/first"]': first,
            'a[href="/second"]': second,
        },
    )
    collector = HeadlessCollector(
        CrawlerConfig(
            page_timeout=1,
            headless_wait_time=0,
            explore_routes=True,
            max_route_exploration=10,
            interactive_clicking=True,  # exercise the interactive path (default is off)
        )
    )
    collector.load_resume_state({
        "route_links": ["/first", "/second"],
        "next_route_index": 1,
        "route_links_complete": True,
    })

    await collector._explore_routes(page, "https://example.com/app", _scope())

    assert first.click_count == 0
    assert second.click_count == 1
    assert collector.export_resume_state()["next_route_index"] == 2
    assert collector.export_resume_state()["interactive_complete"] is True


@pytest.mark.asyncio
async def test_headless_collector_replays_pending_route_before_continuing_resume(_enable_headless):
    """Saved pending route state should replay the interrupted route before continuing later routes."""
    first = _FakeElement()
    second = _FakeElement()
    page = _FakePage(
        selector_elements={
            'a[href="/first"]': first,
            'a[href="/second"]': second,
        },
    )
    collector = HeadlessCollector(
        CrawlerConfig(
            page_timeout=1,
            headless_wait_time=0,
            explore_routes=True,
            max_route_exploration=10,
        )
    )
    collector.load_resume_state({
        "route_links": ["/first", "/second"],
        "next_route_index": 0,
        "route_links_complete": True,
        "current_route_url": "https://example.com/first",
        "route_return_pending": True,
    })

    await collector._explore_routes(page, "https://example.com/app", _scope())

    assert first.click_count == 0
    assert second.click_count == 1
    assert ("https://example.com/first", "domcontentloaded", 5000) in page.goto_calls
    assert ("https://example.com/app", "domcontentloaded", 5000) in page.goto_calls
    state = collector.export_resume_state()
    assert state["next_route_index"] == 2
    assert state["route_links_complete"] is True
    assert "current_route_url" not in state
    assert "route_return_pending" not in state


@pytest.mark.asyncio
async def test_headless_collector_skips_external_route_links_without_revisiting_on_resume(_enable_headless):
    """External route candidates should still advance resume progress."""
    first = _FakeElement()
    second = _FakeElement()
    page = _FakePage(
        evaluate_result=["/first", "https://cdn.example.net/out", "/second"],
        selector_elements={
            'a[href="/first"]': first,
            'a[href="/second"]': second,
        },
    )
    collector = HeadlessCollector(
        CrawlerConfig(
            page_timeout=1,
            headless_wait_time=0,
            explore_routes=True,
            max_route_exploration=10,
        )
    )

    await collector._explore_routes(page, "https://example.com/app", _scope())

    assert first.click_count == 1
    assert second.click_count == 1
    assert collector.export_resume_state()["next_route_index"] == 3


@pytest.mark.asyncio
async def test_headless_collector_drops_scheduled_progress_after_collection_finishes(_enable_headless):
    """Background progress notifications should not publish empty reset state after teardown begins."""
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    collector._active_page = _FakePage()
    collector._active_page.url = "https://example.com/app"
    collector._active_context = _FakeContext(_FakePage(), storage_state_data={"cookies": []})
    collector._discovered_refs = [JSReference(url="https://example.com/static/app.js")]

    progress_states: list[dict] = []

    async def _on_progress(state: dict):
        progress_states.append(state)

    collector.on_progress = _on_progress
    collector._schedule_progress_notification()
    collector._collection_finished = True
    collector.reset_resume_state()
    await collector._wait_for_progress_notifications()

    assert progress_states == []


@pytest.mark.asyncio
async def test_headless_collector_logs_background_progress_exceptions(_enable_headless, monkeypatch):
    """Fire-and-forget progress tasks should surface exceptions through logger warnings."""
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    warnings: list[tuple] = []

    failure = RuntimeError("synthetic progress failure")

    async def _boom():
        raise failure

    monkeypatch.setattr(collector, "_notify_progress", _boom)
    collector.on_progress = lambda state: None
    # `logger` here is a stdlib logging.Logger, so warning() takes a message +
    # positional args (NOT structlog-style kwargs). The mock mirrors that real
    # signature so this test would catch a regression to `warning(evt, error=..)`.
    monkeypatch.setattr(
        headless_module.logger,
        "warning",
        lambda msg, *args, **kwargs: warnings.append((msg, args, kwargs)),
    )

    collector._schedule_progress_notification()
    await asyncio.sleep(0)
    with pytest.raises(RuntimeError) as raised:
        await collector._wait_for_progress_notifications()

    assert raised.value is failure
    assert warnings
    assert "headless progress notification error" in warnings[0][0]
    assert "synthetic progress failure" in str(warnings[0][1][0])


@pytest.mark.asyncio
async def test_headless_collector_replays_saved_discovered_refs_and_deduplicates_new_network_capture(_enable_headless):
    """Saved discovered refs should replay before navigation and dedupe repeated network captures on resume."""
    page = _FakePage(
        responses=[
            _FakeResponse(
                "https://example.com/static/a.js",
                content_type="application/javascript",
                frame_url="https://example.com/dashboard",
            ),
            _FakeResponse(
                "https://example.com/static/b.js",
                content_type="application/javascript",
                frame_url="https://example.com/dashboard",
            ),
        ],
    )
    context = _FakeContext(page)
    browser = _FakeBrowser(context)
    collector = HeadlessCollector(
        CrawlerConfig(page_timeout=1, headless_wait_time=0, explore_routes=False)
    )
    collector._browser = browser
    collector.load_resume_state({
        "discovered_refs": [
            {
                "url": "https://example.com/static/a.js",
                "initiator": "https://example.com/app",
                "load_context": "https://example.com/dashboard",
                "method": LoadMethod.NETWORK_CAPTURE.value,
            }
        ],
        "next_ref_index": 0,
    })

    refs = [ref async for ref in collector.collect("https://example.com/app", _scope())]

    assert [ref.url for ref in refs] == [
        "https://example.com/static/a.js",
        "https://example.com/static/b.js",
    ]


def test_headless_collector_exports_and_restores_discovered_ref_resume_state(_enable_headless):
    """Nested headless checkpoints should carry discovered network refs and replay index state."""
    collector = HeadlessCollector(CrawlerConfig(explore_routes=True))
    captured = b"authenticated app body"
    collector.load_resume_state({
        "reference_resume_version": 2,
        "discovered_refs": [
            {
                "url": "https://example.com/static/a.js",
                "initiator": "https://example.com/app",
                "load_context": "https://example.com/dashboard",
                "method": LoadMethod.NETWORK_CAPTURE.value,
                "captured_content": base64.b64encode(captured).decode("ascii"),
                "captured_status_code": 200,
            }
        ],
        "next_ref_index": 1,
        "refs_complete": True,
        "route_links": ["/next"],
        "next_route_index": 1,
        "route_links_complete": True,
    })

    state = collector.export_resume_state()

    assert state["discovered_refs"] == [
        {
            "url": "https://example.com/static/a.js",
                "initiator": "https://example.com/app",
                "load_context": "https://example.com/dashboard",
                "method": LoadMethod.NETWORK_CAPTURE.value,
                "captured_content": base64.b64encode(captured).decode("ascii"),
                "captured_status_code": 200,
            }
        ]
    assert state["next_ref_index"] == 1
    assert state["refs_complete"] is True
    assert state["route_links"] == ["/next"]


def test_headless_checkpoint_preserves_isolated_browser_runtime_credentials(_enable_headless):
    """Checkpoints expose omission telemetry, never cookie/local-storage names or values."""
    collector = HeadlessCollector(CrawlerConfig(explore_routes=True))
    collector.load_resume_state({
        "browser_storage_state": {
            "cookies": [{"name": "session", "value": "abc123"}],
            "origins": [{"origin": "https://example.com", "localStorage": []}],
        },
        "current_page_url": "https://example.com/app?step=2",
        "interactive_pending_selector_index": 1,
        "interactive_pending_element_index": 3,
    })
    collector._browser_storage_state = {
        "cookies": [{"name": "session", "value": "abc123"}],
        "origins": [{
            "origin": "https://example.com",
            "localStorage": [{"name": "access_token", "value": "secret-token"}],
        }],
    }

    state = collector.export_resume_state()

    assert state["browser_storage_state"] == collector._browser_storage_state
    assert state["browser_storage_state"] is not collector._browser_storage_state
    state["browser_storage_state"]["cookies"][0]["value"] = "changed"
    assert collector._browser_storage_state["cookies"][0]["value"] == "abc123"
    assert "changed" in repr(state)
    assert "secret-token" in repr(state)
    assert "access_token" in repr(state)
    assert state["current_page_url"] == "https://example.com/app?step=2"
    assert state["interactive_pending_selector_index"] == 1
    assert state["interactive_pending_element_index"] == 3


def test_headless_multipage_collector_exports_and_restores_headless_route_resume_state(_enable_headless):
    """In-flight multipage checkpoints should carry nested headless route-exploration progress."""
    collector = HeadlessMultiPageCollector(CrawlerConfig(max_depth=1, use_headless=True, explore_routes=True))
    collector._inflight_page = ("https://example.com", 0)
    current_reference_version = collector._collector.export_resume_state()[
        "reference_resume_version"
    ]
    captured = b"authenticated app body"
    collector._collector.load_resume_state({
        "reference_resume_version": 2,
        "discovered_refs": [
            {
                "url": "https://example.com/static/a.js",
                "initiator": "https://example.com/app",
                "load_context": "https://example.com/dashboard",
                "method": LoadMethod.NETWORK_CAPTURE.value,
                "captured_content": base64.b64encode(captured).decode("ascii"),
                "captured_status_code": 200,
            }
        ],
        "next_ref_index": 1,
        "refs_complete": True,
        "route_links": ["/first", "/second"],
        "next_route_index": 1,
        "route_links_complete": True,
        "route_explored_count": 2,
        "current_route_url": "https://example.com/second",
        "route_return_pending": True,
        "interactive_selector_index": 2,
        "interactive_element_index": 1,
        "interactive_pending_selector_index": 2,
        "interactive_pending_element_index": 1,
    })

    state = collector.export_resume_state()

    assert state["inflight_page"]["headless_route_state"] == {
        "reference_resume_version": current_reference_version,
        "discovered_refs": [
            {
                "url": "https://example.com/static/a.js",
                "initiator": "https://example.com/app",
                "load_context": "https://example.com/dashboard",
                "method": LoadMethod.NETWORK_CAPTURE.value,
                "captured_content": base64.b64encode(captured).decode("ascii"),
                "captured_status_code": 200,
            }
        ],
        "next_ref_index": 1,
        "refs_complete": True,
        "route_links": ["/first", "/second"],
        "next_route_index": 1,
        "route_links_complete": True,
        "route_explored_count": 2,
        "current_route_url": "https://example.com/second",
        "route_return_pending": True,
        "interactive_selector_index": 2,
        "interactive_element_index": 1,
        "interactive_pending_selector_index": 2,
        "interactive_pending_element_index": 1,
        "interactive_complete": False,
    }

    restored = HeadlessMultiPageCollector(CrawlerConfig(max_depth=1, use_headless=True, explore_routes=True))
    restored.load_resume_state({
        "visited_urls": [],
        "pending_pages": [],
        "inflight_page": {
            "url": "https://example.com",
            "depth": 0,
            "headless_route_state": state["inflight_page"]["headless_route_state"],
        },
    })

    assert restored._collector.export_resume_state() == state["inflight_page"]["headless_route_state"]


@pytest.mark.asyncio
async def test_headless_collector_replays_pending_interactive_click_before_continuing_resume(_enable_headless):
    """Saved interactive-click progress should replay the interrupted click before advancing to later elements."""
    first = _FakeElement()
    second = _FakeElement()
    collector = HeadlessCollector(CrawlerConfig(explore_routes=True))
    collector.load_resume_state({
        "interactive_selector_index": 0,
        "interactive_element_index": 0,
        "interactive_pending_selector_index": 0,
        "interactive_pending_element_index": 0,
    })
    page = _FakePage(
        selector_lists={
            collector._INTERACTIVE_SELECTORS[0]: [first, second],
        }
    )

    await collector._click_interactive_elements(page)

    assert first.click_count == 1
    assert second.click_count == 1
    state = collector.export_resume_state()
    assert state["interactive_complete"] is True
    assert "interactive_pending_selector_index" not in state
    assert "interactive_pending_element_index" not in state


@pytest.mark.asyncio
async def test_route_dispatch_respects_configured_concurrency(_enable_headless):
    active = 0
    peak = 0

    class SlowRoute(_FakeRoute):
        async def continue_(self, headers=None) -> None:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            await super().continue_(headers=headers)

    collector, handler = await _route_handler_for(
        CrawlerConfig(max_concurrent=1, block_state_changing_requests=False)
    )
    routes = [SlowRoute(), SlowRoute()]
    await asyncio.gather(*(
        handler(route, _FakeRequest(url=f"https://example.com/{index}.js", resource_type="script"))
        for index, route in enumerate(routes)
    ))

    assert peak == 1
    assert all(route.continued for route in routes)
    assert _FakeSocksProxy.instances[-1].max_clients == 1
    await collector._close_socks_proxy()


@pytest.mark.asyncio
async def test_navigation_policy_block_is_terminal_and_not_retried(_enable_headless):
    collector: HeadlessCollector

    class PolicyBlockedPage(_FakePage):
        async def goto(self, url: str, wait_until: str, timeout: int) -> None:
            self.goto_calls.append((url, wait_until, timeout))
            collector._terminal_navigation_block = "URL is outside configured scope"
            raise RuntimeError("request aborted")

    page = PolicyBlockedPage()
    context = _FakeContext(page)
    collector = HeadlessCollector(CrawlerConfig(
        max_retries=3,
        retry_delay=0,
        page_timeout=1,
        headless_wait_time=0,
        explore_routes=False,
    ))
    collector._browser = _FakeBrowser(context)

    assert [ref async for ref in collector.collect("https://example.com/app", _scope())] == []
    assert len(page.goto_calls) == 1
    assert collector.retryable_failures == []
    assert collector.terminal_failures[0]["code"] == "navigation_policy_blocked"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_navigation_access_denied_is_typed_terminal_and_not_retried(
    _enable_headless,
    status: int,
):
    class NavigationResponse:
        def __init__(self, response_status: int):
            self.status = response_status

    class AccessDeniedPage(_FakePage):
        async def goto(
            self,
            url: str,
            wait_until: str,
            timeout: int,
        ) -> NavigationResponse:
            await super().goto(url, wait_until, timeout)
            return NavigationResponse(status)

    page = AccessDeniedPage()
    collector = HeadlessCollector(CrawlerConfig(
        max_retries=3,
        retry_delay=0,
        page_timeout=1,
        headless_wait_time=0,
        explore_routes=False,
    ))
    collector._browser = _FakeBrowser(_FakeContext(page))

    assert [ref async for ref in collector.collect("https://example.com/app", _scope())] == []
    assert len(page.goto_calls) == 1
    assert collector.retryable_failures == []
    assert collector.terminal_failures == [
        {
            "url": "https://example.com/app",
            "reason": f"HTTP {status}",
            "status": status,
            "code": "headless_navigation_http_terminal",
            "phase": "headless",
        }
    ]


@pytest.mark.asyncio
async def test_navigation_transient_failure_uses_configured_retry_count(_enable_headless):
    class FailingPage(_FakePage):
        async def goto(self, url: str, wait_until: str, timeout: int) -> None:
            self.goto_calls.append((url, wait_until, timeout))
            raise RuntimeError("temporary network failure")

    page = FailingPage()
    collector = HeadlessCollector(CrawlerConfig(
        max_retries=2,
        retry_delay=0,
        page_timeout=1,
        headless_wait_time=0,
        explore_routes=False,
    ))
    collector._browser = _FakeBrowser(_FakeContext(page))

    assert [ref async for ref in collector.collect("https://example.com/app", _scope())] == []
    assert [wait_until for _, wait_until, _ in page.goto_calls] == [
        "networkidle", "domcontentloaded",
        "networkidle", "domcontentloaded",
        "networkidle", "domcontentloaded",
    ]
    assert collector.retryable_failures[0]["reason"] == "navigation failed"
    assert collector.terminal_failures == []


def test_headless_resume_state_round_trips_captured_browser_body(_enable_headless):
    captured = b"authenticated-body"
    collector = HeadlessCollector(CrawlerConfig())
    collector._discovered_refs = [JSReference(
        url="https://example.com/private.js",
        method=LoadMethod.NETWORK_CAPTURE,
        captured_content=captured,
        captured_status_code=206,
    )]
    state = collector.export_resume_state()
    restored = HeadlessCollector(CrawlerConfig())
    restored.load_resume_state(state)

    assert restored._discovered_refs[0].captured_content == captured
    assert restored._discovered_refs[0].captured_status_code == 206


@pytest.mark.asyncio
async def test_headless_body_capture_rejects_declared_and_actual_oversize(_enable_headless):
    calls = 0

    class Response:
        def __init__(self, declared: str, body: bytes):
            self.headers = {"content-length": declared}
            self._body = body
            self.status = 200

        async def body(self) -> bytes:
            nonlocal calls
            calls += 1
            return self._body

    collector = HeadlessCollector(CrawlerConfig(max_file_size=4))
    declared_ref = JSReference(url="https://example.com/declared.js")
    await collector._capture_response_body(Response("5", b"small"), declared_ref)
    assert declared_ref.captured_content is None
    assert calls == 0

    actual_ref = JSReference(url="https://example.com/actual.js")
    await collector._capture_response_body(Response("1", b"oversized"), actual_ref)
    assert actual_ref.captured_content is None
    assert calls == 1
    assert {item["code"] for item in collector.terminal_failures} == {
        "browser_response_too_large"
    }


def test_runtime_request_observations_are_capped_when_produced(_enable_headless):
    collector = HeadlessCollector(CrawlerConfig())
    limit = headless_module._MAX_RESUME_RUNTIME_REQUESTS
    scope = _scope()

    for index in range(limit):
        collector._on_response(
            _FakeResponse(
                f"https://example.com/api/{index}",
                content_type="application/json",
                method="GET",
                resource_type="xhr",
            ),
            "https://example.com",
            scope,
        )

    assert len(collector.observed_requests) == limit
    assert collector.export_resume_state()["runtime_observation"]["truncated"] is False

    collector._on_response(
        _FakeResponse(
            "https://example.com/api/0",
            content_type="application/json",
            method="GET",
            resource_type="xhr",
        ),
        "https://example.com",
        scope,
    )
    assert collector.export_resume_state()["runtime_observation"]["truncated"] is False

    collector._on_response(
        _FakeResponse(
            f"https://example.com/api/{limit}",
            content_type="application/json",
            method="GET",
            resource_type="xhr",
        ),
        "https://example.com",
        scope,
    )
    payload = collector.export_resume_state()["runtime_observation"]
    assert len(collector.observed_requests) == limit
    assert payload["truncated"] is True

    reversed_collector = HeadlessCollector(CrawlerConfig())
    for index in reversed(range(limit + 1)):
        reversed_collector._on_response(
            _FakeResponse(
                f"https://example.com/api/{index}",
                content_type="application/json",
                method="GET",
                resource_type="xhr",
            ),
            "https://example.com",
            scope,
        )
    assert reversed_collector.observed_requests == collector.observed_requests


def test_runtime_websocket_observations_are_validated_and_capped_at_producer(
    _enable_headless,
):
    collector = HeadlessCollector(CrawlerConfig())
    limit = headless_module._MAX_RESUME_RUNTIME_WEBSOCKETS

    collector._on_websocket(_FakeSocket("javascript:alert(1)").playwright)
    collector._on_websocket(_FakeSocket("wss://" + ("x" * 9000)).playwright)
    assert collector.observed_websockets == set()

    for index in range(limit):
        socket = _FakeSocket(f"wss://example.com/socket/{index}")
        collector._on_websocket(socket.playwright)
        assert socket.url in collector.dispatched_websockets
        assert socket.url not in collector.observed_websockets
        socket.emit("framereceived")

    assert len(collector.observed_websockets) == limit
    assert collector.export_resume_state()["runtime_observation"]["truncated"] is False

    duplicate = _FakeSocket("wss://example.com/socket/0")
    collector._on_websocket(duplicate.playwright)
    duplicate.emit("framesent")
    assert collector.export_resume_state()["runtime_observation"]["truncated"] is False

    overflow = _FakeSocket(f"wss://example.com/socket/{limit}")
    collector._on_websocket(overflow.playwright)
    overflow.emit("framereceived")
    payload = collector.export_resume_state()["runtime_observation"]
    assert len(collector.observed_websockets) == limit
    assert payload["truncated"] is True

    reversed_collector = HeadlessCollector(CrawlerConfig())
    for index in reversed(range(limit + 1)):
        socket = _FakeSocket(f"wss://example.com/socket/{index}")
        reversed_collector._on_websocket(socket.playwright)
        socket.emit("framesent")
    assert reversed_collector.observed_websockets == collector.observed_websockets


def test_runtime_websocket_socketerror_is_not_observed_and_identity_is_scrubbed(
    _enable_headless,
):
    collector = HeadlessCollector(CrawlerConfig())
    failed = _FakeSocket(
        "wss://user:password@example.com/socket/private?access_token=secret#fragment"
    )

    collector._on_websocket(failed.playwright)

    assert collector.observed_websockets == set()
    assert collector.dispatched_websockets == {"wss://example.com/socket/private"}
    failed.emit("socketerror")
    assert collector.observed_websockets == set()
    assert "password" not in repr(collector.export_resume_state())
    assert "access_token" not in repr(collector.export_resume_state())


def test_runtime_request_validation_happens_before_retention(_enable_headless):
    collector = HeadlessCollector(CrawlerConfig())
    scope = _scope()

    collector._on_response(
        _FakeResponse(
            "file:///etc/passwd",
            content_type="application/json",
            method="GET",
            resource_type="xhr",
        ),
        "https://example.com",
        scope,
    )
    collector._on_response(
        _FakeResponse(
            "https://example.com/" + ("x" * 9000),
            content_type="application/json",
            method="GET\r\nX-Evil",
            resource_type="fetch",
        ),
        "https://example.com",
        scope,
    )

    assert collector.observed_requests == set()


def test_policy_blocked_runtime_request_is_endpoint_scoped_and_credential_free(
    _enable_headless,
):
    collector = HeadlessCollector(CrawlerConfig())
    collector._record_blocked_request(
        _FakeRequest(
            method="GET",
            resource_type="xhr",
            url=(
                "https://user:password@example.com/api/policy"
                "?access_token=secret#fragment"
            ),
        ),
        "invalid request URL",
    )

    identity = ("GET", "https://example.com/api/policy")
    assert collector.runtime_request_evidence[identity] == frozenset(
        {"request_blocked"}
    )
    assert identity not in collector.observed_requests
    assert "password" not in repr(collector.export_resume_state())
    assert "access_token" not in repr(collector.export_resume_state())


def test_runtime_http_outcomes_are_closed_and_request_identity_is_credential_free(
    _enable_headless,
):
    collector = HeadlessCollector(CrawlerConfig())
    scope = _scope()
    cases = {
        204: "response_success",
        302: "response_redirect",
        401: "response_auth",
        403: "response_auth",
        404: "response_absent",
        410: "response_absent",
        422: "response_client_error",
        503: "response_server_error",
    }

    for status, outcome in cases.items():
        collector._on_response(
            _FakeResponse(
                f"https://user:password@example.com/api/{status}?access_token=secret#part",
                content_type="application/json",
                method="GET",
                resource_type="xhr",
                status=status,
            ),
            "https://example.com",
            scope,
        )
        identity = ("GET", f"https://example.com/api/{status}")
        assert identity in collector.observed_requests
        assert collector.observed_request_evidence[identity] == frozenset({outcome})

    payload = collector.export_resume_state()["runtime_observation"]
    assert "password" not in repr(payload)
    assert "access_token" not in repr(payload)
    assert {
        fact
        for item in payload["observed_requests"]
        for fact in item["evidence"]
    } == set(cases.values())


def test_runtime_http_evidence_join_is_order_independent_and_idempotent(
    _enable_headless,
):
    identity = ("GET", "https://example.com/api/join")

    def collect(statuses: list[int]) -> HeadlessCollector:
        collector = HeadlessCollector(CrawlerConfig())
        for status in statuses:
            collector._on_response(
                _FakeResponse(
                    identity[1],
                    content_type="application/json",
                    resource_type="xhr",
                    status=status,
                ),
                "https://example.com",
                _scope(),
            )
        return collector

    absent_then_success = collect([404, 200, 200])
    success_then_absent = collect([200, 404])
    server_then_auth = collect([503, 401])
    auth_then_server = collect([401, 503])

    assert absent_then_success.observed_request_evidence[identity] == frozenset(
        {"response_absent", "response_success"}
    )
    assert (
        success_then_absent.observed_request_evidence[identity]
        == absent_then_success.observed_request_evidence[identity]
    )
    assert server_then_auth.observed_request_evidence[identity] == frozenset(
        {"response_auth", "response_server_error"}
    )
    assert (
        auth_then_server.observed_request_evidence[identity]
        == server_then_auth.observed_request_evidence[identity]
    )
    assert len(absent_then_success.runtime_request_evidence) == 1


def test_unknown_nested_runtime_resume_version_fails_closed(_enable_headless):
    collector = HeadlessCollector(CrawlerConfig())

    collector.load_resume_state(
        {
            "runtime_observation": {
                "version": 999,
                "observed_requests": [
                    {"method": "GET", "url": "https://example.com/not-trusted"}
                ],
                "observed_websockets": ["wss://example.com/not-trusted"],
                "truncated": False,
            }
        }
    )

    payload = collector.export_resume_state()["runtime_observation"]
    assert collector.observed_requests == set()
    assert collector.observed_websockets == set()
    assert payload["version"] == headless_module._RUNTIME_RESUME_VERSION
    assert payload["invalid"] is True
    assert payload["truncated"] is False


def test_legacy_nested_runtime_resume_migrates_once_without_false_cap(
    _enable_headless,
):
    identity = ("GET", "https://example.com/api/legacy")
    websocket_url = "wss://example.com/socket/legacy"
    legacy = {
        "version": 1,
        "observed_requests": [
            {"method": identity[0], "url": identity[1]},
        ],
        "observed_websockets": [websocket_url],
        "truncated": False,
    }
    first = HeadlessCollector(CrawlerConfig())
    first.load_resume_state({"runtime_observation": legacy})
    migrated = first.export_resume_state()["runtime_observation"]

    assert migrated["invalid"] is True
    assert migrated["truncated"] is False
    assert first.runtime_request_evidence[identity] == frozenset({"response_unknown"})
    assert first.websocket_evidence[websocket_url] == frozenset({"request_sent"})
    assert first.observed_websockets == set()

    second = HeadlessCollector(CrawlerConfig())
    second.load_resume_state({"runtime_observation": migrated})
    assert second.export_resume_state()["runtime_observation"] == migrated


@pytest.mark.asyncio
async def test_state_change_telemetry_is_one_bounded_credential_free_journal(
    _enable_headless,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level("INFO")
    collector, handler = await _route_handler_for(CrawlerConfig())
    assert handler is not None
    collector._suppress_mutations = True
    limit = collector._MAX_STATE_CHANGE_ATTEMPTS

    for index in range(limit + 7):
        await handler(
            _FakeRoute(),
            _FakeRequest(
                method="POST",
                resource_type="xhr",
                url=(
                    "https://user:password@example.com/api/delete/"
                    f"{index}?access_token=secret-{index}#fragment"
                ),
            ),
        )

    attempted = collector.attempted_state_changes
    blocked = collector.blocked_state_changes
    assert len(attempted) == limit
    assert blocked == attempted
    assert collector.state_change_attempt_count == limit + 7
    assert collector.state_change_attempts_dropped == 7
    assert all(item["allowed"] is False for item in attempted)
    assert all(
        item["url"].startswith("https://example.com/api/delete/")
        for item in attempted
    )
    assert all("?" not in item["url"] and "#" not in item["url"] for item in attempted)
    assert "password" not in repr(attempted)
    assert "access_token" not in repr(attempted)
    assert "password" not in caplog.text
    assert "access_token" not in caplog.text


@pytest.mark.asyncio
async def test_runtime_observation_events_publish_latest_progress_with_bounded_callbacks(
    _enable_headless,
):
    collector = HeadlessCollector(CrawlerConfig())
    snapshots: list[dict[str, Any]] = []

    async def on_progress(state: dict[str, Any]) -> None:
        snapshots.append(state)

    collector.on_progress = on_progress
    for index in range(5000):
        collector._on_response(
            _FakeResponse(
                f"https://example.com/api/{index}",
                content_type="application/json",
                resource_type="xhr",
            ),
            "https://example.com",
            _scope(),
        )
    await asyncio.sleep(0)
    await collector._wait_for_progress_notifications()

    assert snapshots
    assert len(snapshots) <= collector._MAX_RUNTIME_PROGRESS_NOTIFICATIONS
    latest = snapshots[-1]["runtime_observation"]
    assert len(latest["observed_requests"]) == headless_module._MAX_RESUME_RUNTIME_REQUESTS
    assert latest["truncated"] is True


def test_runtime_overflow_survives_headless_and_multipage_resume_round_trip(
    _enable_headless,
):
    limit = headless_module._MAX_RESUME_RUNTIME_REQUESTS
    payload = {
        "version": 1,
        "observed_requests": [
            {"method": "GET", "url": f"https://example.com/api/{index}"}
            for index in range(limit)
        ],
        "observed_websockets": [],
        "truncated": True,
    }

    collector = HeadlessCollector(CrawlerConfig())
    collector.load_resume_state({"runtime_observation": payload})
    restored = collector.export_resume_state()["runtime_observation"]
    assert len(restored["observed_requests"]) == limit
    assert restored["truncated"] is True

    multipage = HeadlessMultiPageCollector(CrawlerConfig())
    multipage.load_resume_state({"runtime_observation": payload})
    multipage_restored = multipage.export_resume_state()["runtime_observation"]
    assert len(multipage_restored["observed_requests"]) == limit
    assert multipage_restored["truncated"] is True


def test_runtime_resume_loader_bounds_adversarial_collection_work(_enable_headless):
    class CountingList(list[Any]):
        def __init__(self, values: list[Any]) -> None:
            super().__init__(values)
            self.iterated = 0

        def __iter__(self):
            for value in super().__iter__():
                self.iterated += 1
                yield value

    request_limit = headless_module._MAX_RESUME_RUNTIME_REQUESTS
    websocket_limit = headless_module._MAX_RESUME_RUNTIME_WEBSOCKETS
    requests = CountingList([
        {"method": "GET", "url": f"https://example.com/api/{index}"}
        for index in range(request_limit + 97)
    ])
    websockets = CountingList([
        f"wss://example.com/socket/{index}"
        for index in range(websocket_limit + 97)
    ])
    collector = HeadlessCollector(CrawlerConfig())

    collector.load_resume_state({
        "runtime_observation": {
            "version": 1,
            "observed_requests": requests,
            "observed_websockets": websockets,
        }
    })

    assert requests.iterated <= request_limit + 1
    assert websockets.iterated <= websocket_limit + 1
    assert len(collector.observed_requests) <= request_limit
    assert len(collector.observed_websockets) <= websocket_limit
    assert collector.export_resume_state()["runtime_observation"]["truncated"] is True


@pytest.mark.asyncio
async def test_dispatched_request_telemetry_is_bounded_at_route_producer(
    _enable_headless,
):
    collector, handler = await _route_handler_for(
        CrawlerConfig(block_state_changing_requests=False)
    )
    assert handler is not None
    limit = headless_module._MAX_RESUME_RUNTIME_REQUESTS

    for index in range(limit + 1):
        await handler(
            _FakeRoute(),
            _FakeRequest(
                method="GET",
                resource_type="fetch",
                url=f"https://example.com/api/dispatch/{index}",
            ),
        )

    assert len(collector.dispatched_requests) == limit


@pytest.mark.asyncio
async def test_discovered_ref_is_yielded_before_resume_cursor_is_published(
    _enable_headless,
):
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    ref = JSReference(url="https://example.com/static/app.js")
    collector._discovered_refs = [ref]
    collector._discovered_ref_keys = {
        (ref.url, ref.initiator, ref.load_context, ref.method.value)
    }
    failure = RuntimeError("cursor checkpoint failed")

    async def _fail_progress(state):
        del state
        raise failure

    collector.on_progress = _fail_progress
    iterator = collector._drain_discovered_refs(_scope(), set())

    yielded = await anext(iterator)

    assert yielded is ref
    assert collector._discovered_ref_index == 0
    with pytest.raises(StopAsyncIteration):
        await anext(iterator)
    assert collector._discovered_ref_index == 1
    assert collector.export_resume_state()["next_ref_index"] == 1


@pytest.mark.asyncio
async def test_discovered_ref_progress_export_work_is_geometrically_bounded(
    _enable_headless,
    monkeypatch,
):
    count = 128
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    calls = 0
    exported_refs = 0
    original_export = collector.export_resume_state

    def _counted_export():
        nonlocal calls, exported_refs
        state = original_export()
        calls += 1
        exported_refs += len(state.get("discovered_refs", []))
        return state

    async def _on_progress(state):
        del state

    collector.on_progress = _on_progress
    monkeypatch.setattr(collector, "export_resume_state", _counted_export)

    class _BodyResponse(_FakeResponse):
        async def body(self):
            return b"const chunk = true;"

    for index in range(count):
        collector._on_response(
            _BodyResponse(
                f"https://example.com/static/chunk-{index:03d}.js",
                resource_type="script",
            ),
            "https://example.com",
            _scope(),
        )
        await asyncio.sleep(0)
    await collector._wait_for_response_bodies()
    await collector._wait_for_progress_notifications()

    assert calls <= 9
    assert exported_refs <= count * 3
    final_state = collector.export_resume_state()
    assert len(final_state["discovered_refs"]) == count
    restored = HeadlessCollector(CrawlerConfig(explore_routes=False))
    restored.load_resume_state(final_state)
    assert len(restored._discovered_refs) == count


@pytest.mark.asyncio
async def test_progress_drain_reaches_fixed_point_and_propagates_spawned_failure(
    _enable_headless,
    monkeypatch,
):
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    failure = RuntimeError("spawned progress failure")
    calls = 0

    async def _notify():
        nonlocal calls
        calls += 1
        if calls == 1:
            collector._runtime_progress_dirty = True
            await asyncio.sleep(0)
            return
        raise failure

    monkeypatch.setattr(collector, "_notify_progress", _notify)
    collector.on_progress = lambda state: None
    collector._runtime_progress_dirty = True
    collector._schedule_runtime_observation_progress()

    with pytest.raises(RuntimeError) as raised:
        await collector._wait_for_progress_notifications()

    assert raised.value is failure
    assert calls == 2
    assert not collector._progress_tasks
    assert not collector._runtime_progress_scheduled


@pytest.mark.asyncio
async def test_response_progress_waits_for_authenticated_body_capture(
    _enable_headless,
):
    body = b'const stripeSecret = "sk_live_FAKEFAKEFAKEFAKEFAKE1234";'
    release_body = asyncio.Event()

    class _DelayedBodyResponse(_FakeResponse):
        async def body(self):
            await release_body.wait()
            return body

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    snapshots: list[dict[str, Any]] = []

    async def _on_progress(state):
        snapshots.append(state)

    collector.on_progress = _on_progress
    collector._on_response(
        _DelayedBodyResponse(
            "https://example.com/static/auth-only.js",
            resource_type="script",
        ),
        "https://example.com",
        _scope(),
    )
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    published_before_body = bool(snapshots)

    release_body.set()
    await collector._wait_for_response_bodies()
    await collector._wait_for_progress_notifications()

    assert not published_before_body
    restored = headless_module._deserialize_reference(
        snapshots[-1]["discovered_refs"][0]
    )
    assert restored is not None
    assert restored.captured_content == body


@pytest.mark.asyncio
async def test_response_body_is_spooled_before_progress_publication(
    _enable_headless,
    tmp_path,
):
    body = b"const authenticated = 'spooled';"
    store = ArtifactStore(tmp_path / "artifacts")

    async def _body_sink(content, url, kind):
        content_hash, _ = await store.store_js(content, url)
        return JSReferenceBodyRef(
            kind=kind,
            sha256=content_hash,
            plaintext_size=len(content),
        )

    class _BodyResponse(_FakeResponse):
        async def body(self):
            return body

    collector = HeadlessCollector(
        CrawlerConfig(explore_routes=False),
        body_sink=_body_sink,
    )
    snapshots: list[dict[str, Any]] = []

    async def _on_progress(state):
        snapshots.append(state)

    collector.on_progress = _on_progress
    collector._on_response(
        _BodyResponse(
            "https://example.com/static/auth-only.js",
            resource_type="script",
        ),
        "https://example.com",
        _scope(),
    )
    await collector._wait_for_response_bodies()
    await collector._wait_for_progress_notifications()

    assert len(collector._discovered_refs) == 1
    ref = collector._discovered_refs[0]
    assert ref.captured_content is None
    assert ref.body_ref is not None
    assert ref.body_ref.kind == "captured_bytes"
    assert (
        await store.get_js_exact(
            ref.body_ref.sha256,
            ref.body_ref.plaintext_size,
        )
        == body
    )
    assert snapshots
    serialized = snapshots[-1]["discovered_refs"][0]
    assert "captured_content" not in serialized
    assert serialized["body_ref"] == ref.body_ref.model_dump(mode="json")


@pytest.mark.asyncio
async def test_response_body_admission_bounds_workers_sink_io_and_total_work(
    _enable_headless,
):
    max_concurrent = 2
    total_responses = 12
    release_sink = asyncio.Event()
    active_sinks = 0
    peak_active_sinks = 0

    async def _body_sink(content, url, kind):
        nonlocal active_sinks, peak_active_sinks
        active_sinks += 1
        peak_active_sinks = max(peak_active_sinks, active_sinks)
        try:
            await release_sink.wait()
        finally:
            active_sinks -= 1
        return JSReferenceBodyRef(
            kind=kind,
            sha256=hashlib.sha256(content).hexdigest(),
            plaintext_size=len(content),
        )

    class _BurstBodyResponse(_FakeResponse):
        def __init__(self, index: int):
            super().__init__(
                f"https://example.com/static/burst-{index}.js",
                resource_type="script",
            )
            self._body = f"const burst{index} = true;".encode()

        async def body(self):
            return self._body

    collector = HeadlessCollector(
        CrawlerConfig(
            explore_routes=False,
            max_concurrent=max_concurrent,
            max_js_files=5,
        ),
        body_sink=_body_sink,
    )
    for index in range(total_responses):
        collector._on_response(
            _BurstBodyResponse(index),
            "https://example.com",
            _scope(),
        )

    await asyncio.sleep(0)
    await asyncio.sleep(0)
    peak_worker_tasks = len(collector._response_body_tasks)
    response_queue = getattr(collector, "_response_body_queue", None)
    queued_captures = (
        response_queue.qsize()
        if isinstance(response_queue, asyncio.Queue)
        else total_responses
    )
    release_sink.set()
    await collector._wait_for_response_bodies()

    assert peak_worker_tasks <= max_concurrent
    assert queued_captures <= collector.config.max_js_files
    assert peak_active_sinks <= max_concurrent
    assert len(collector._discovered_refs) == collector.config.max_js_files
    matching_caps = [
        event
        for event in collector.cap_events
        if event["code"] == "headless_response_body_admission_cap"
    ]
    assert sum(event["dropped"] for event in matching_caps) == (
        total_responses - collector.config.max_js_files
    )
    assert all(event["resumable"] is False for event in matching_caps)


@pytest.mark.asyncio
async def test_response_body_sink_failure_precedes_ref_and_cursor_publication(
    _enable_headless,
):
    failure = RuntimeError("authenticated body sink unavailable")

    async def _body_sink(content, url, kind):
        del content, url, kind
        raise failure

    class _BodyResponse(_FakeResponse):
        async def body(self):
            return b"const mustNotPublish = true;"

    collector = HeadlessCollector(
        CrawlerConfig(explore_routes=False),
        body_sink=_body_sink,
    )
    snapshots: list[dict[str, Any]] = []

    async def _on_progress(state):
        snapshots.append(state)

    collector.on_progress = _on_progress
    collector._on_response(
        _BodyResponse(
            "https://example.com/static/auth-only.js",
            resource_type="script",
        ),
        "https://example.com",
        _scope(),
    )

    with pytest.raises(RuntimeError) as raised:
        await collector._wait_for_response_bodies()

    assert raised.value is failure
    assert collector._discovered_refs == []
    assert all(
        not state.get("discovered_refs")
        for state in snapshots
    )


@pytest.mark.asyncio
async def test_response_progress_never_serializes_a_later_body_still_in_flight(
    _enable_headless,
):
    releases = {
        "slow": asyncio.Event(),
        "fast": asyncio.Event(),
    }
    bodies = {
        "slow": b'const slowSecret = "AKIAABCDEFGHIJKLMNOP";',
        "fast": b"const fastVariant = true;",
    }

    class _OutOfOrderBodyResponse(_FakeResponse):
        def __init__(self, name: str):
            super().__init__(
                f"https://example.com/static/{name}.js",
                resource_type="script",
            )
            self._name = name

        async def body(self):
            await releases[self._name].wait()
            return bodies[self._name]

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    snapshots: list[dict[str, Any]] = []

    async def _on_progress(state):
        snapshots.append(state)

    collector.on_progress = _on_progress
    collector._on_response(
        _OutOfOrderBodyResponse("slow"),
        "https://example.com",
        _scope(),
    )
    collector._on_response(
        _OutOfOrderBodyResponse("fast"),
        "https://example.com",
        _scope(),
    )

    try:
        releases["fast"].set()
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        assert all(
            item.get("captured_content") is not None
            for state in snapshots
            for item in state.get("discovered_refs", [])
        )
    finally:
        releases["slow"].set()
        await collector._wait_for_response_bodies()
        await collector._wait_for_progress_notifications()

    assert snapshots
    restored = HeadlessCollector(CrawlerConfig(explore_routes=False))
    restored.load_resume_state(snapshots[-1])
    assert {
        ref.captured_content
        for ref in restored._discovered_refs
    } == set(bodies.values())


@pytest.mark.asyncio
async def test_response_body_failure_is_retryable_coverage_loss(
    _enable_headless,
):
    body_failure = RuntimeError("authenticated response body unavailable")

    class _FailingBodyResponse(_FakeResponse):
        async def body(self):
            raise body_failure

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    snapshots: list[dict[str, Any]] = []

    async def _on_progress(state):
        snapshots.append(state)

    collector.on_progress = _on_progress
    url = "https://example.com/static/auth-only.js"
    collector._on_response(
        _FailingBodyResponse(url, resource_type="script"),
        "https://example.com",
        _scope(),
    )
    await collector._wait_for_response_bodies()
    await collector._wait_for_progress_notifications()

    yielded = [
        ref
        async for ref in collector._drain_discovered_refs(_scope(), set())
    ]

    assert yielded == []
    assert all(
        item.get("url") != url
        for state in snapshots
        for item in state.get("discovered_refs", [])
    )
    assert collector.retryable_failures == [
        {
            "url": url,
            "reason": "browser response body capture failed: RuntimeError",
            "status": None,
            "phase": "headless",
        }
    ]


@pytest.mark.asyncio
async def test_hanging_response_body_has_bounded_drain_and_preserves_completed_body(
    _enable_headless,
):
    hanging_cancelled = asyncio.Event()

    class _BodyResponse(_FakeResponse):
        def __init__(self, url: str, body: bytes | None):
            super().__init__(url, resource_type="script")
            self._body = body

        async def body(self):
            if self._body is not None:
                return self._body
            try:
                await asyncio.Event().wait()
            finally:
                hanging_cancelled.set()

    completed_url = "https://example.com/static/completed.js"
    active_url = "https://example.com/static/hanging.js"
    queued_url = "https://example.com/static/queued.js"
    body = b"const completed = true;"
    collector = HeadlessCollector(
        CrawlerConfig(
            explore_routes=False,
            max_concurrent=1,
            request_timeout=0.01,
            page_timeout=0.1,
        )
    )
    for response in (
        _BodyResponse(completed_url, body),
        _BodyResponse(active_url, None),
        _BodyResponse(queued_url, None),
    ):
        collector._on_response(response, "https://example.com", _scope())

    await asyncio.wait_for(collector._wait_for_response_bodies(), timeout=1)

    assert hanging_cancelled.is_set()
    assert [(ref.url, ref.captured_content) for ref in collector._discovered_refs] == [
        (completed_url, body)
    ]
    assert {failure["url"] for failure in collector.retryable_failures} == {
        active_url,
        queued_url,
    }
    assert all(
        failure["reason"] == "browser response body capture timed out"
        for failure in collector.retryable_failures
    )
    assert collector._response_body_tasks == set()
    assert collector._response_body_queue.empty()
    await asyncio.wait_for(collector._response_body_queue.join(), timeout=0.1)


@pytest.mark.asyncio
async def test_completed_response_body_base_exception_is_observed_exactly_once(
    _enable_headless,
):
    class _BodyAbort(BaseException):
        pass

    failure = _BodyAbort("authenticated response capture aborted")

    class _AbortingBodyResponse(_FakeResponse):
        async def body(self):
            raise failure

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    collector._on_response(
        _AbortingBodyResponse(
            "https://example.com/static/auth-only.js",
            resource_type="script",
        ),
        "https://example.com",
        _scope(),
    )
    for _ in range(10):  # Python 3.10's `asyncio.wait_for` takes one turn of the loop more
        await asyncio.sleep(0)

    assert collector._response_body_tasks == set()
    with pytest.raises(_BodyAbort) as raised:
        await collector._wait_for_response_bodies()
    assert raised.value is failure

    await collector._wait_for_response_bodies()


@pytest.mark.asyncio
async def test_active_collection_failure_is_not_masked_by_response_body_failure(
    _enable_headless,
):
    class _CollectionAbort(BaseException):
        pass

    class _BodyAbort(BaseException):
        pass

    active_failure = _CollectionAbort("active collection aborted")
    body_failure = _BodyAbort("body capture aborted during cleanup")

    class _AbortingBodyResponse(_FakeResponse):
        async def body(self):
            raise body_failure

    class _AbortingPage(_FakePage):
        async def goto(self, url: str, wait_until: str, timeout: int) -> None:
            self.goto_calls.append((url, wait_until, timeout))
            for handler in self.handlers.get("response", []):
                handler(
                    _AbortingBodyResponse(
                        "https://example.com/static/auth-only.js",
                        resource_type="script",
                    )
                )
            await asyncio.sleep(0)
            raise active_failure

    page = _AbortingPage()
    context = _FakeContext(page)
    collector = HeadlessCollector(
        CrawlerConfig(
            page_timeout=1,
            headless_wait_time=0,
            explore_routes=False,
        )
    )
    collector._browser = _FakeBrowser(context)

    with pytest.raises(_CollectionAbort) as raised:
        refs = [ref async for ref in collector.collect("https://example.com", _scope())]
        del refs

    assert raised.value is active_failure
    assert context.closed is True
    assert collector._response_body_tasks == set()
    await collector._wait_for_response_bodies()


@pytest.mark.asyncio
async def test_headless_multipage_close_cascades_and_unbinds_progress(
    _enable_headless,
):
    closed = asyncio.Event()

    class _SuspendingHeadlessCollector(HeadlessCollector):
        iterator = None

        def collect(self, url, scope):
            del scope

            async def _iterate():
                try:
                    yield JSReference(url=f"{url}/app.js")
                    await asyncio.Future()
                finally:
                    closed.set()

            self.iterator = _iterate()
            return self.iterator

    config = CrawlerConfig(
        max_depth=1,
        max_pages=2,
        explore_routes=False,
    )
    collector = HeadlessMultiPageCollector(config)
    nested = _SuspendingHeadlessCollector(config)
    collector._collector = nested
    iterator = collector.collect("https://example.com", _scope())

    try:
        yielded = await anext(iterator)
        assert yielded.url == "https://example.com/app.js"
        await iterator.aclose()

        assert closed.is_set()
        assert nested.on_progress is None
    finally:
        if nested.iterator is not None and not closed.is_set():
            await nested.iterator.aclose()


@pytest.mark.asyncio
async def test_headless_drain_preserves_same_url_distinct_body_variants(
    _enable_headless,
):
    shared_url = "https://example.com/static/app.js"
    refs = [
        JSReference(
            url=shared_url,
            initiator=f"https://example.com/route-{index}",
            load_context=f"https://example.com/route-{index}",
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=f"const variant = {index};".encode(),
        )
        for index in range(2)
    ]
    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    collector._discovered_refs = refs
    collector._discovered_ref_keys = {
        (ref.url, ref.initiator, ref.load_context, ref.method.value)
        for ref in refs
    }

    yielded = [
        ref
        async for ref in collector._drain_discovered_refs(_scope(), set())
    ]

    assert [(ref.url, ref.captured_content) for ref in yielded] == [
        (shared_url, b"const variant = 0;"),
        (shared_url, b"const variant = 1;"),
    ]


@pytest.mark.asyncio
async def test_headless_multipage_preserves_same_url_distinct_body_variants(
    _enable_headless,
):
    shared_url = "https://example.com/static/app.js"

    class _VariantHeadlessCollector(HeadlessCollector):
        async def collect(self, url, scope):
            del scope
            for index in range(2):
                yield JSReference(
                    url=shared_url,
                    initiator=f"{url}/route-{index}",
                    load_context=f"{url}/route-{index}",
                    method=LoadMethod.NETWORK_CAPTURE,
                    captured_content=f"const variant = {index};".encode(),
                )

    config = CrawlerConfig(
        max_depth=0,
        max_pages=1,
        explore_routes=False,
    )
    collector = HeadlessMultiPageCollector(config)
    collector._collector = _VariantHeadlessCollector(config)

    yielded = [
        ref
        async for ref in collector.collect("https://example.com", _scope())
    ]

    assert [(ref.url, ref.captured_content) for ref in yielded] == [
        (shared_url, b"const variant = 0;"),
        (shared_url, b"const variant = 1;"),
    ]


@pytest.mark.asyncio
async def test_headless_multipage_progress_export_work_is_geometrically_bounded(
    _enable_headless,
):
    count = 128
    collector = HeadlessMultiPageCollector(
        CrawlerConfig(max_depth=2, use_headless=False)
    )
    collector._inflight_page = ("https://example.com", 0)
    callbacks = 0
    structured_work = 0

    def _work(value):
        if isinstance(value, dict):
            return 1 + sum(
                _work(key) + _work(item)
                for key, item in value.items()
            )
        if isinstance(value, (list, tuple, set)):
            return 1 + sum(_work(item) for item in value)
        return 1

    async def _on_page_complete(state):
        nonlocal callbacks, structured_work
        callbacks += 1
        structured_work += _work(state)

    collector.on_page_complete = _on_page_complete
    for index in range(count):
        collector._inflight_refs.append(
            JSReference(url=f"https://example.com/static/{index:03d}.js")
        )
        collector._inflight_ref_index = index + 1
        await collector._notify_page_complete()

    assert callbacks <= 9
    assert structured_work <= count * 16
    assert collector.export_resume_state()[
        "inflight_page"
    ]["next_ref_index"] == count


@pytest.mark.asyncio
async def test_headless_response_producer_keeps_same_provenance_body_variants(
    _enable_headless,
):
    bodies = [
        b"const benign = true;",
        b'const key = "AKIAABCDEFGHIJKLMNOP";',
    ]

    class _BodyResponse(_FakeResponse):
        def __init__(self, body: bytes):
            super().__init__(
                "https://example.com/static/app.js",
                frame_url="https://example.com/dashboard",
                resource_type="script",
            )
            self._body = body

        async def body(self):
            return self._body

    collector = HeadlessCollector(CrawlerConfig(explore_routes=False))
    for body in [*bodies, bodies[1]]:
        collector._on_response(
            _BodyResponse(body),
            "https://example.com",
            _scope(),
        )
        await collector._wait_for_response_bodies()
    await collector._wait_for_progress_notifications()

    assert {ref.captured_content for ref in collector._discovered_refs} == set(
        bodies
    )
    assert len(collector._discovered_refs) == 2


@pytest.mark.asyncio
async def test_headless_multipage_real_export_round_trip_resumes_inflight_suffix(
    _enable_headless,
):
    config = CrawlerConfig(
        max_depth=0,
        max_pages=1,
        explore_routes=False,
    )
    page_url = "https://example.com"
    refs = [
        JSReference(url=f"{page_url}/static/{name}.js")
        for name in ("a", "b")
    ]
    original = HeadlessMultiPageCollector(config)
    original._visited_urls = {page_url}
    original._inflight_page = (page_url, 0)
    original._inflight_refs = refs
    original._inflight_ref_index = 1
    original._inflight_refs_complete = True
    original._inflight_links_complete = True
    state = original.export_resume_state()

    resumed = HeadlessMultiPageCollector(config)
    resumed.load_resume_state(state)
    yielded = [ref async for ref in resumed.collect(page_url, _scope())]

    assert [ref.url for ref in yielded] == [refs[1].url]


@pytest.mark.asyncio
async def test_headless_multipage_resume_does_not_suppress_pending_body_variant(
    _enable_headless,
):
    config = CrawlerConfig(
        max_depth=0,
        max_pages=1,
        explore_routes=False,
    )
    page_url = "https://example.com"
    shared_url = f"{page_url}/static/app.js"
    refs = [
        JSReference(
            url=shared_url,
            initiator=f"{page_url}/dashboard",
            load_context=f"{page_url}/dashboard",
            method=LoadMethod.NETWORK_CAPTURE,
            captured_content=body,
        )
        for body in (
            b"const benign = true;",
            b'const key = "AKIAABCDEFGHIJKLMNOP";',
        )
    ]
    original = HeadlessMultiPageCollector(config)
    original._visited_urls = {page_url}
    original._collected_js = {shared_url}
    original._inflight_page = (page_url, 0)
    original._inflight_refs = refs
    original._inflight_ref_index = 1
    original._inflight_refs_complete = True
    original._inflight_links_complete = True

    resumed = HeadlessMultiPageCollector(config)
    resumed.load_resume_state(original.export_resume_state())
    yielded = [ref async for ref in resumed.collect(page_url, _scope())]

    assert [(ref.url, ref.captured_content) for ref in yielded] == [
        (shared_url, refs[1].captured_content)
    ]


@pytest.mark.asyncio
async def test_create_context_applies_the_target_origins_own_session(_enable_headless):
    """A run configured with `auth.per_origin` must authenticate each site in the browser lane.

    The lane used to read the flat `auth.cookies`, which a per-origin configuration leaves empty,
    so every page was crawled unauthenticated while the request path resolved correctly.
    """
    from bundleInspector.config import CredentialSet, origin_key

    auth = AuthConfig(
        per_origin={
            origin_key(("https", "app.example.com", 443)): CredentialSet(
                cookies={"sessA": "AAA"}, headers={"X-Site": "A"}
            ),
            origin_key(("https", "portal.example.com", 443)): CredentialSet(
                cookies={"sessB": "BBB"}, headers={"X-Site": "B"}
            ),
        }
    )

    for host, cookie_name, cookie_value, site in (
        ("app.example.com", "sessA", "AAA", "A"),
        ("portal.example.com", "sessB", "BBB", "B"),
    ):
        context = _FakeContext(_FakePage())
        collector = HeadlessCollector(CrawlerConfig(), auth)
        collector._browser = _FakeBrowser(context)

        await collector._create_context(f"https://{host}/app", _scope())

        assert context.cookies_added == [{
            "name": cookie_name,
            "value": cookie_value,
            "url": f"https://{host}/",
            "secure": True,
        }]
        # This site's own header is injected for a same-origin request.
        route = _FakeRoute()
        await context.routes[0][1](route, _FakeRequest(
            frame_url=f"https://{host}/app",
            headers={"Accept": "*/*"},
            url=f"https://{host}/api",
        ))
        assert route.continued_headers.get("X-Site") == site

        # A request to the other site gets neither site's header: credentials are origin-bound,
        # so the per-origin resolution above cannot become a cross-site leak.
        other = (
            "portal.example.com" if host == "app.example.com" else "app.example.com"
        )
        cross = _FakeRoute()
        await context.routes[0][1](cross, _FakeRequest(
            frame_url=f"https://{host}/app",
            headers={"Accept": "*/*"},
            url=f"https://{other}/api",
        ))
        assert "X-Site" not in cross.continued_headers


@pytest.mark.asyncio
async def test_create_context_withholds_unscoped_flat_credentials(_enable_headless):
    """Flat credentials reach only the origins they were established for.

    `flat_credential_origins=None` keeps the legacy behaviour of applying them wherever the
    collector goes; the orchestrator passes the run's scope so the browser lane withholds exactly
    what the request path withholds.
    """
    auth = AuthConfig(cookies={"shared": "S"})
    scoped = frozenset({("https", "app.example.com", 443)})

    for host, expected in (("app.example.com", [{
        "name": "shared", "value": "S", "url": "https://app.example.com/", "secure": True,
    }]), ("portal.example.com", [])):
        context = _FakeContext(_FakePage())
        collector = HeadlessCollector(CrawlerConfig(), auth, flat_credential_origins=scoped)
        collector._browser = _FakeBrowser(context)

        await collector._create_context(f"https://{host}/app", _scope())

        assert context.cookies_added == expected

    # Without a scope the run-wide credentials still apply, as they always have.
    context = _FakeContext(_FakePage())
    legacy = HeadlessCollector(CrawlerConfig(), auth)
    legacy._browser = _FakeBrowser(context)
    await legacy._create_context("https://portal.example.com/app", _scope())
    assert [cookie["name"] for cookie in context.cookies_added] == ["shared"]
