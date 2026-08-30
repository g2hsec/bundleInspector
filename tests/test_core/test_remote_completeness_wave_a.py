from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from playwright.async_api import Page

import bundleInspector.collector.headless as headless_module
import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import MultiPageStaticCollector, StaticCollector
from bundleInspector.config import Config, CrawlerConfig, ParserConfig, ScopeConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.resume_policy import (
    build_remote_resume_signature,
    build_stage_state_with_resume_signature,
)
from bundleInspector.core.runtime_observation import runtime_observation_marker
from bundleInspector.core.safe_http import ResponseTooLarge, UnsafeRequestTarget
from bundleInspector.mcp_server.contract import AnalysisKind
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    PipelineCheckpoint,
    Severity,
)


def _scope() -> ScopePolicy:
    return ScopePolicy(ScopeConfig(allowed_domains=["example.com", "*.example.com"]))


def _response(url: str, status: int = 200, text: str = "<html></html>") -> httpx.Response:
    return httpx.Response(
        status,
        text=text,
        headers={"content-type": "text/html"},
        request=httpx.Request("GET", url),
    )


def _started_client() -> httpx.AsyncClient:
    client: httpx.AsyncClient = MagicMock(spec=httpx.AsyncClient)
    return client


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "expected_code"),
    [
        (
            UnsafeRequestTarget("https://example.com", "URL is outside configured scope"),
            "static_request_policy_blocked",
        ),
        (
            ResponseTooLarge("https://example.com", 1024),
            "static_response_too_large",
        ),
    ],
)
async def test_static_terminal_policy_and_size_failures_are_typed(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
    expected_code: str,
) -> None:
    collector = StaticCollector(CrawlerConfig(max_retries=0))
    collector._client = _started_client()

    async def fail(_url: str, _scope: ScopePolicy) -> httpx.Response:
        raise failure

    monkeypatch.setattr(collector, "_request", fail)
    assert [ref async for ref in collector.collect("https://example.com", _scope())] == []
    assert collector.retryable_failures == []
    assert collector.terminal_failures == [
        {
            "url": "https://example.com",
            "reason": (
                "URL is outside configured scope"
                if expected_code == "static_request_policy_blocked"
                else "response exceeded configured decoded-body limit"
            ),
            "status": None,
            "code": expected_code,
            "phase": "static",
        }
    ]


@pytest.mark.asyncio
async def test_static_403_is_terminal_but_successful_empty_html_is_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    denied = StaticCollector(CrawlerConfig(max_retries=0))
    denied._client = _started_client()

    async def forbidden(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, 403)

    monkeypatch.setattr(denied, "_request", forbidden)
    assert [ref async for ref in denied.collect("https://example.com", _scope())] == []
    assert denied.terminal_failures[0]["status"] == 403
    assert denied.terminal_failures[0]["code"] == "static_http_terminal"

    empty = StaticCollector(CrawlerConfig(max_retries=0))
    empty._client = _started_client()

    async def ok(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url)

    monkeypatch.setattr(empty, "_request", ok)
    assert [ref async for ref in empty.collect("https://example.com", _scope())] == []
    assert empty.retryable_failures == []
    assert empty.terminal_failures == []
    assert empty.cap_events == []


@pytest.mark.asyncio
async def test_static_unfollowed_redirect_is_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = StaticCollector(
        CrawlerConfig(max_retries=0, follow_redirects=False)
    )
    collector._client = _started_client()

    async def redirect(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, 302)

    monkeypatch.setattr(collector, "_request", redirect)
    assert [ref async for ref in collector.collect("https://example.com", _scope())] == []
    assert collector.retryable_failures == []
    assert collector.terminal_failures[0]["code"] == "static_redirect_not_followed"
    assert collector.terminal_failures[0]["status"] == 302


@pytest.mark.asyncio
async def test_optional_manifest_404_is_expected_but_403_is_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = ManifestCollector(CrawlerConfig(max_retries=0))
    collector._client = _started_client()

    async def missing(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, 404)

    monkeypatch.setattr(collector, "_request", missing)
    assert [
        ref
        async for ref in collector._parse_manifest(
            "https://example.com/manifest.json",
            "https://example.com",
            _scope(),
        )
    ] == []
    assert collector.terminal_failures == []

    async def forbidden(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, 403)

    monkeypatch.setattr(collector, "_request", forbidden)
    assert [
        ref
        async for ref in collector._parse_manifest(
            "https://example.com/manifest.json",
            "https://example.com",
            _scope(),
        )
    ] == []
    assert collector.terminal_failures[0]["code"] == "manifest_access_denied"
    assert collector.terminal_failures[0]["status"] == 403


@pytest.mark.asyncio
async def test_manifest_unfollowed_redirect_is_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = ManifestCollector(
        CrawlerConfig(max_retries=0, follow_redirects=False)
    )
    collector._client = _started_client()

    async def redirect(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, 302)

    monkeypatch.setattr(collector, "_request", redirect)
    assert [
        ref
        async for ref in collector._parse_manifest(
            "https://example.com/manifest.json",
            "https://example.com",
            _scope(),
        )
    ] == []
    assert collector.retryable_failures == []
    assert collector.terminal_failures[0]["code"] == "manifest_redirect_not_followed"
    assert collector.terminal_failures[0]["status"] == 302


@pytest.mark.asyncio
@pytest.mark.parametrize(("link_count", "dropped"), [(19, 0), (20, 0), (21, 1)])
async def test_static_page_link_cap_has_n_minus_one_n_n_plus_one_telemetry(
    monkeypatch: pytest.MonkeyPatch,
    link_count: int,
    dropped: int,
) -> None:
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=1, max_pages=100, use_headless=False)
    )
    collector._collector._client = _started_client()
    root = "https://example.com"
    anchors = "".join(f'<a href="/p{index}">x</a>' for index in range(link_count))

    async def request(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, text=f"<html>{anchors if url == root else ''}</html>")

    monkeypatch.setattr(collector._collector, "_request", request)
    assert [ref async for ref in collector.collect(root, _scope())] == []
    events = [
        event for event in collector.cap_events if event["code"] == "static_page_link_limit"
    ]
    if dropped == 0:
        assert events == []
    else:
        assert events == [
            {
                "code": "static_page_link_limit",
                "url": f"{root}/",
                "discovered": link_count,
                "retained": 20,
                "dropped": dropped,
                "resumable": False,
                "phase": "static_crawler",
            }
        ]


@pytest.mark.asyncio
async def test_static_max_pages_preserves_frontier_and_reports_exact_loss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = MultiPageStaticCollector(
        CrawlerConfig(max_depth=2, max_pages=1, use_headless=False)
    )
    collector._collector._client = _started_client()
    progress_states: list[dict[str, Any]] = []

    async def record_progress(state: dict[str, Any]) -> None:
        progress_states.append(state)

    async def request(url: str, _scope: ScopePolicy) -> httpx.Response:
        return _response(url, text='<html><a href="/a">a</a><a href="/b">b</a></html>')

    collector.on_page_complete = record_progress
    monkeypatch.setattr(collector._collector, "_request", request)
    assert [ref async for ref in collector.collect("https://example.com", _scope())] == []
    state = collector.export_resume_state()
    assert state["pending_pages"] == [
        {"url": "https://example.com/a", "depth": 1},
        {"url": "https://example.com/b", "depth": 1},
    ]
    assert collector.cap_events == [
        {
            "code": "static_max_pages_reached",
            "url": "https://example.com",
            "discovered": 3,
            "retained": 1,
            "dropped": 2,
            "resumable": False,
            "phase": "static_crawler",
        }
    ]
    assert progress_states[-1]["pending_pages"] == state["pending_pages"]

    resumed = MultiPageStaticCollector(
        CrawlerConfig(max_depth=2, max_pages=3, use_headless=False)
    )
    resumed._collector._client = _started_client()
    replayed_urls: list[str] = []

    async def replay_request(url: str, _scope: ScopePolicy) -> httpx.Response:
        replayed_urls.append(url)
        return _response(url, text="<html></html>")

    monkeypatch.setattr(resumed._collector, "_request", replay_request)
    resumed.load_resume_state(state)
    assert [
        ref async for ref in resumed.collect("https://example.com", _scope())
    ] == []
    assert replayed_urls == [
        "https://example.com/a",
        "https://example.com/b",
    ]
    assert resumed.export_resume_state()["pending_pages"] == []


class _Click:
    def __init__(self) -> None:
        self.count = 0

    async def click(self) -> None:
        self.count += 1


class _RoutePage:
    def __init__(self, links: list[str], discovered: int) -> None:
        self.url = "https://example.com/app"
        self._links = links
        self._discovered = discovered
        self.elements = [_Click() for _ in range(6)]
        self.secondary_elements = [_Click() for _ in range(6)]

    async def evaluate(self, _script: str) -> dict[str, Any]:
        return {"links": self._links, "discovered": self._discovered}

    async def query_selector(self, _selector: str) -> _Click:
        return _Click()

    async def query_selector_all(self, selector: str) -> list[_Click]:
        if selector == HeadlessCollector._INTERACTIVE_SELECTORS[0]:
            return self.elements
        if selector == HeadlessCollector._INTERACTIVE_SELECTORS[1]:
            return self.secondary_elements
        return []

    async def wait_for_load_state(self, _state: str, timeout: int) -> None:
        del timeout

    async def goto(self, url: str, wait_until: str, timeout: int) -> None:
        del url, wait_until, timeout


def _playwright_page(fake: _RoutePage) -> Page:
    page = MagicMock(spec=Page)
    page.url = fake.url
    page.evaluate = AsyncMock(side_effect=fake.evaluate)
    page.query_selector = AsyncMock(side_effect=fake.query_selector)
    page.query_selector_all = AsyncMock(side_effect=fake.query_selector_all)
    page.wait_for_load_state = AsyncMock(side_effect=fake.wait_for_load_state)
    page.goto = AsyncMock(side_effect=fake.goto)
    typed_page: Page = page
    return typed_page


@pytest.mark.asyncio
async def test_headless_route_50_route_budget_and_click_5_caps_are_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(headless_module.asyncio, "sleep", no_sleep)
    links = [f"/route-{index}" for index in range(50)]
    page = _RoutePage(links, discovered=51)
    collector = HeadlessCollector(
        CrawlerConfig(
            explore_routes=True,
            interactive_clicking=True,
            max_route_exploration=1,
        )
    )

    await collector._explore_routes_impl(
        _playwright_page(page),
        "https://example.com/app",
        _scope(),
    )

    events = {event["code"]: event for event in collector.cap_events}
    assert events["headless_route_discovery_limit"]["dropped"] == 1
    assert events["headless_route_exploration_limit"]["dropped"] == 49
    interactive_events = [
        event
        for event in collector.cap_events
        if event["code"] == "headless_interactive_element_limit"
    ]
    assert len(interactive_events) == 2
    assert sum(event["discovered"] for event in interactive_events) == 12
    assert sum(event["retained"] for event in interactive_events) == 10
    assert sum(event["dropped"] for event in interactive_events) == 2
    assert {event.get("unit") for event in interactive_events} == {
        "selector:0",
        "selector:1",
    }
    assert [element.count for element in page.elements] == [1, 1, 1, 1, 1, 0]
    assert [element.count for element in page.secondary_elements] == [1, 1, 1, 1, 1, 0]


@pytest.mark.asyncio
async def test_headless_multipage_link_cap_and_page_frontier_are_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = HeadlessMultiPageCollector(
        CrawlerConfig(max_depth=2, max_pages=1, use_headless=True)
    )
    progress_states: list[dict[str, Any]] = []

    async def record_progress(state: dict[str, Any]) -> None:
        progress_states.append(state)

    async def empty_collect(_url: str, _scope: ScopePolicy):
        if False:
            yield None

    async def links(_url: str, _scope: ScopePolicy) -> list[str]:
        return [f"https://example.com/p{index}" for index in range(21)]

    monkeypatch.setattr(collector._collector, "collect", empty_collect)
    monkeypatch.setattr(collector, "_find_page_links", links)
    collector.on_page_complete = record_progress
    assert [ref async for ref in collector.collect("https://example.com", _scope())] == []
    events = {event["code"]: event for event in collector.cap_events}
    assert events["headless_page_link_limit"]["dropped"] == 1
    assert events["headless_max_pages_reached"]["dropped"] == 20
    state = collector.export_resume_state()
    assert len(state["pending_pages"]) == 20
    assert progress_states[-1]["pending_pages"] == state["pending_pages"]
    assert collector._collector.on_progress is None

    resumed = HeadlessMultiPageCollector(
        CrawlerConfig(max_depth=2, max_pages=21, use_headless=True)
    )
    replayed_urls: list[str] = []

    async def replay_collect(url: str, _scope: ScopePolicy):
        replayed_urls.append(url)
        if False:
            yield None

    async def no_links(_url: str, _scope: ScopePolicy) -> list[str]:
        return []

    monkeypatch.setattr(resumed._collector, "collect", replay_collect)
    monkeypatch.setattr(resumed, "_find_page_links", no_links)
    resumed.load_resume_state(state)
    assert [
        ref async for ref in resumed.collect("https://example.com", _scope())
    ] == []
    assert replayed_urls == [
        f"https://example.com/p{index}" for index in range(20)
    ]
    assert resumed.export_resume_state()["pending_pages"] == []


class _EmptyCollector:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.retryable_failures: list[dict[str, Any]] = []
        self.terminal_failures: list[dict[str, Any]] = []
        self.cap_events: list[dict[str, Any]] = []

    async def __aenter__(self) -> _EmptyCollector:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def collect(self, _url: str, _scope: ScopePolicy):
        if False:
            yield None


class _TerminalStaticCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: ScopePolicy):
        self.terminal_failures = [
            {
                "url": url,
                "reason": "HTTP 403",
                "status": 403,
                "code": "static_http_terminal",
                "phase": "static",
            }
        ]
        if False:
            yield None


class _CapStaticCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: ScopePolicy):
        self.cap_events = [
            {
                "code": "static_page_link_limit",
                "url": url,
                "discovered": 21,
                "retained": 20,
                "dropped": 1,
                "resumable": False,
                "phase": "static_crawler",
            }
        ]
        if False:
            yield None


class _RepeatedUnitCapStaticCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: ScopePolicy):
        self.cap_events = [
            {
                "code": "headless_interactive_element_limit",
                "url": url,
                "discovered": 6,
                "retained": 5,
                "dropped": 1,
                "resumable": False,
                "phase": "headless",
                "unit": f"selector:{selector_index}",
            }
            for selector_index in range(2)
        ]
        if False:
            yield None


class _PartialHeadlessCollector(_EmptyCollector):
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        super().__init__()
        self.observed_requests = {("GET", "https://example.com/api/live")}
        self.observed_websockets: set[str] = set()

    async def collect(self, url: str, _scope: ScopePolicy):
        self.retryable_failures = [
            {
                "url": url,
                "reason": "navigation failed",
                "status": None,
                "phase": "headless",
            }
        ]
        if False:
            yield None


class _SpeculativeManifestCollector(_EmptyCollector):
    async def collect(self, url: str, _scope: ScopePolicy):
        self.terminal_failures = [
            {
                "url": f"{url}/static/js/",
                "reason": "redirect limit exceeded",
                "status": None,
                "code": "manifest_redirect_limit_exceeded",
                "phase": "manifest",
                "authority": "speculative",
            },
            {
                "url": f"{url}/assets/",
                "reason": "redirect limit exceeded",
                "status": None,
                "code": "manifest_redirect_limit_exceeded",
                "phase": "manifest",
                "authority": "speculative",
            },
        ]
        self.retryable_failures = [
            {
                "url": f"{url}/manifest.json",
                "reason": "HTTP 503",
                "status": 503,
                "phase": "manifest",
                "authority": "speculative",
            }
        ]
        if False:
            yield None


def _patch_crawl_collectors(
    monkeypatch: pytest.MonkeyPatch,
    *,
    static: type[_EmptyCollector],
    headless: type[_EmptyCollector] = _EmptyCollector,
    manifest: type[_EmptyCollector] = _EmptyCollector,
) -> None:
    monkeypatch.setattr(orchestrator_module, "StaticCollector", static)
    monkeypatch.setattr(orchestrator_module, "HeadlessCollector", headless)
    monkeypatch.setattr(orchestrator_module, "ManifestCollector", manifest)
    monkeypatch.setattr(
        orchestrator_module,
        "is_url_safe",
        lambda *_args, **_kwargs: (True, "OK"),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("static", "expected_status", "expected_code"),
    [
        (_EmptyCollector, CompletenessStatus.COMPLETE, None),
        (_TerminalStaticCollector, CompletenessStatus.PARTIAL, "static_http_terminal"),
        (_CapStaticCollector, CompletenessStatus.PARTIAL, "static_page_link_limit"),
    ],
)
async def test_orchestrator_distinguishes_empty_terminal_and_capped_collection(
    monkeypatch: pytest.MonkeyPatch,
    static: type[_EmptyCollector],
    expected_status: CompletenessStatus,
    expected_code: str | None,
) -> None:
    _patch_crawl_collectors(monkeypatch, static=static)
    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    await orchestrator._crawl_url("https://example.com")
    completeness = orchestrator._build_completeness()
    assert completeness.status == expected_status
    if expected_code is None:
        assert completeness.issues == []
    else:
        issue = next(item for item in completeness.issues if item.code == expected_code)
        if expected_code == "static_http_terminal":
            assert issue.details["status_codes"] == [403]
            assert issue.details["failure_count"] == 1
        else:
            assert issue.details["discovered"] == 21
            assert issue.details["retained"] == 20
            assert issue.details["dropped"] == 1


@pytest.mark.asyncio
async def test_speculative_manifest_failures_do_not_mark_completeness_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_crawl_collectors(
        monkeypatch,
        static=_EmptyCollector,
        manifest=_SpeculativeManifestCollector,
    )
    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )

    await orchestrator._crawl_url("https://example.com")

    completeness = orchestrator._build_completeness()
    assert completeness.status == CompletenessStatus.COMPLETE
    assert completeness.issues == []
    diagnostics = [
        warning
        for warning in orchestrator._crawl_warnings
        if "speculative probe telemetry" in warning
    ]
    assert diagnostics == [
        "crawl phase 'manifest' speculative probe telemetry: "
        "crawl_transient_failure (non-authoritative)",
        "crawl phase 'manifest' speculative probe telemetry: "
        "manifest_redirect_limit_exceeded (non-authoritative)",
    ]
    assert all("https://" not in diagnostic for diagnostic in diagnostics)


@pytest.mark.asyncio
@pytest.mark.parametrize("authority", ["observed", "derived"])
async def test_authoritative_manifest_redirect_loss_remains_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    authority: str,
) -> None:
    class _AuthoritativeManifestCollector(_EmptyCollector):
        async def collect(self, url: str, _scope: ScopePolicy):
            self.terminal_failures = [
                {
                    "url": f"{url}/manifest.json",
                    "reason": "redirect limit exceeded",
                    "status": None,
                    "code": "manifest_redirect_limit_exceeded",
                    "phase": "manifest",
                    "authority": authority,
                }
            ]
            if False:
                yield None

    _patch_crawl_collectors(
        monkeypatch,
        static=_EmptyCollector,
        manifest=_AuthoritativeManifestCollector,
    )
    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )

    await orchestrator._crawl_url("https://example.com")

    completeness = orchestrator._build_completeness()
    assert completeness.status == CompletenessStatus.PARTIAL
    issue = next(
        item
        for item in completeness.issues
        if item.code == "manifest_redirect_limit_exceeded"
    )
    assert issue.retryable is False
    assert issue.affected_count == 1
    assert issue.details == {
        "phase": "manifest",
        "failure_count": 1,
        "status_codes": [],
    }


@pytest.mark.asyncio
async def test_orchestrator_preserves_and_aggregates_distinct_cap_units(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_crawl_collectors(
        monkeypatch,
        static=_RepeatedUnitCapStaticCollector,
    )
    orchestrator = Orchestrator(
        Config(crawler=CrawlerConfig(max_depth=0, use_headless=False))
    )
    await orchestrator._crawl_url("https://example.com")

    issue = next(
        item
        for item in orchestrator._build_completeness().issues
        if item.code == "headless_interactive_element_limit"
    )
    assert issue.details["event_count"] == 2
    assert issue.details["discovered"] == 12
    assert issue.details["retained"] == 10
    assert issue.details["dropped"] == 2


def _endpoint(value: str) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value=value,
        value_type="api_endpoint",
        metadata={"method": "GET"},
    )


@pytest.mark.asyncio
async def test_partial_runtime_baseline_never_proves_dormancy_and_projects_truncated(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_crawl_collectors(
        monkeypatch,
        static=_EmptyCollector,
        headless=_PartialHeadlessCollector,
    )
    config = Config(
        cache_dir=tmp_path,
        job_id="partial-runtime",
        crawler=CrawlerConfig(max_depth=0, use_headless=True),
    )
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.com"]
    await orchestrator._crawl_url("https://example.com")
    findings = [_endpoint("/api/live"), _endpoint("/api/admin")]
    graph = await orchestrator._stage_correlate(findings)

    by_value = {finding.extracted_value: finding for finding in findings}
    assert by_value["/api/live"].metadata["observed_at_runtime"] is True
    assert "dormant_endpoint" not in by_value["/api/admin"].tags
    assert "observed_at_runtime" not in by_value["/api/admin"].metadata

    report = await orchestrator._stage_report([], [], findings, graph)
    marker = runtime_observation_marker(report)
    assert marker is not None
    assert marker["state"] == "partial"
    assert report.completeness.status == CompletenessStatus.PARTIAL
    manifest = PrivilegedAnalysisProjector(b"k" * 32).build_manifest(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key=report.id,
    )
    runtime = next(
        feature
        for feature in manifest.feature_availability
        if feature.feature == "runtime_observation"
    )
    assert runtime.state.value == "truncated"


def _resume_config(tmp_path, job_id: str) -> Config:
    return Config(
        cache_dir=tmp_path,
        job_id=job_id,
        resume=True,
        crawler=CrawlerConfig(
            max_depth=0,
            use_headless=False,
            max_retries=0,
            rate_limit=0,
        ),
        parser=ParserConfig(beautify=False, resolve_sourcemaps=False),
    )


async def _store_missing_ast_checkpoint(
    config: Config,
    *,
    source: bytes,
    persist_source: bool,
) -> JSAsset:
    config.ensure_dirs()
    JobRepository(config.cache_dir).register_owner(config.job_id, "local")
    artifact_store = ArtifactStore(config.cache_dir / config.job_id / "artifacts")
    finding_store = FindingStore(config.cache_dir / config.job_id)
    asset = JSAsset(
        url="https://example.com/app.js",
        content=source,
        size=len(source),
        parse_success=True,
        ast_hash="0" * 16,
    )
    asset.compute_hash()
    if persist_source:
        await artifact_store.store_js(source, asset.url)
    await artifact_store.store_asset_meta(asset)
    await finding_store.store_checkpoint(
        PipelineCheckpoint(
            job_id=config.job_id,
            seed_urls=["https://example.com"],
            stage="parse",
            asset_hashes=[asset.content_hash],
            stage_state=build_stage_state_with_resume_signature(
                {"analyze_complete_hashes": [asset.content_hash]},
                build_remote_resume_signature(config),
            ),
        )
    )
    return asset


@pytest.mark.asyncio
async def test_missing_resumed_ast_reparses_source_and_invalidates_legacy_analyze_complete(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "1")
    config = _resume_config(tmp_path, "resume-rebuild-ast")
    asset = await _store_missing_ast_checkpoint(
        config,
        source=b'fetch("/api/lost");',
        persist_source=True,
    )
    orchestrator = Orchestrator(config)
    analysis_calls = 0

    def analyze(_ir: Any, _context: Any) -> list[Finding]:
        nonlocal analysis_calls
        analysis_calls += 1
        return [_endpoint("/api/lost")]

    monkeypatch.setattr(orchestrator.rule_engine, "analyze", analyze)
    report = await orchestrator.run(["https://example.com"])

    assert analysis_calls == 1
    assert any(finding.extracted_value == "/api/lost" for finding in report.findings)
    assert report.completeness.status == CompletenessStatus.COMPLETE
    restored_store = ArtifactStore(config.cache_dir / config.job_id / "artifacts")
    restored = await restored_store.get_asset_meta(asset.content_hash)
    assert restored is not None
    assert restored.ast_hash not in {None, "0" * 16}
    assert await restored_store.get_ast(asset.content_hash, restored.ast_hash) is not None


@pytest.mark.asyncio
async def test_missing_resumed_ast_and_source_is_partial_and_never_analyze_complete(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "1")
    config = _resume_config(tmp_path, "resume-missing-ast-and-source")
    asset = await _store_missing_ast_checkpoint(
        config,
        source=b'fetch("/api/unavailable");',
        persist_source=False,
    )

    for resume_attempt in range(2):
        attempt_config = (
            config
            if resume_attempt == 0
            else _resume_config(tmp_path, "resume-missing-ast-and-source")
        )
        report = await Orchestrator(attempt_config).run(["https://example.com"])

        assert report.findings == []
        assert report.completeness.status == CompletenessStatus.PARTIAL
        assert any(
            issue.code == "resume_parse_source_missing"
            for issue in report.completeness.issues
        )
        checkpoint = await FindingStore(
            attempt_config.cache_dir / attempt_config.job_id
        ).get_checkpoint()
        assert checkpoint is not None
        assert asset.content_hash not in checkpoint.stage_state.get(
            "analyze_complete_hashes",
            [],
        )
