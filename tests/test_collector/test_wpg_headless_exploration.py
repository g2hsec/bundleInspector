"""WP-G (COL-05 / COL-06): route-driven headless exploration without redundant requests.

The browser is simulated in memory. Every request the simulated page issues passes through the
collector's real interception handler - scope, the request-URL check, the state-change guard and
the script replay cache - before it reaches the in-memory site, so each test observes exactly which
requests would have reached a target.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import pytest

from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import Config, CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.models import JSReferenceBodyRef, LoadMethod

ORIGIN = "https://app.example.com"
CACHEABLE = {"cache-control": "public, max-age=600"}
_REAL_SLEEP = asyncio.sleep

MAIN_JS = (
    b'var routes=[{path:"/",component:Home},'
    b'{path:"/admin",component:function(){return n.e(217).then(n.bind(n,217))}},'
    b'{path:"/billing",lazy:function(){return n.e(399)}},'
    b'{path:"/reports/:id",component:Report},'
    b'{path:"/internal/tools",component:Tools},'
    b'{path:"/logout",component:Logout}];'
)


# ------------------------------------------------------------------------- simulated browser


@dataclass
class _View:
    """What the client router does when it renders one route."""

    scripts: tuple[str, ...] = ()
    calls: tuple[tuple[str, str], ...] = ()
    links: tuple[str, ...] | None = None


@dataclass
class _Document:
    scripts: tuple[str, ...] = ()
    links: tuple[str, ...] = ()
    router: bool = True
    base: str = ""


@dataclass
class _Site:
    documents: dict[str, _Document]
    scripts: dict[str, tuple[bytes, dict[str, str]]]
    views: dict[str, _View] = field(default_factory=dict)
    shell: _Document | None = None  # served for every other path (history fallback)
    slow_scripts: dict[str, int] = field(default_factory=dict)  # path -> loop turns to respond
    hits: list[tuple[str, str]] = field(default_factory=list)

    def document_for(self, path: str) -> _Document | None:
        return self.documents.get(path, self.shell)

    def serve(self, method: str, url: str) -> tuple[int, dict[str, str], bytes]:
        path = urlsplit(url).path
        self.hits.append((method, path))
        if method == "GET" and path in self.scripts:
            body, headers = self.scripts[path]
            return 200, {"content-type": "application/javascript", **headers}, body
        if method == "GET" and self.document_for(path) is not None:
            return 200, {"content-type": "text/html"}, b"<!doctype html>"
        if path.startswith("/api/"):
            return 200, {"content-type": "application/json"}, b"{}"
        return 404, {"content-type": "text/plain"}, b"not found"

    def count(self, path: str, method: str = "GET") -> int:
        return Counter(self.hits)[(method, path)]


class _Frame:
    def __init__(self, url: str) -> None:
        self.url = url
        self.parent_frame = None


class _Request:
    def __init__(
        self,
        frame_url: str,
        method: str,
        url: str,
        resource_type: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.frame = _Frame(frame_url)
        self.method = method
        self.url = url
        self.resource_type = resource_type
        self.headers = headers or {}
        self.redirected_from = None

    def is_navigation_request(self) -> bool:
        return self.resource_type == "document"


class _Response:
    def __init__(self, request: _Request, status: int, headers: dict[str, str], body: bytes) -> None:
        self.request = request
        self.url = request.url
        self.status = status
        self.headers = {name.lower(): value for name, value in headers.items()}
        self._body = body
        self.body_reads = 0

    async def body(self) -> bytes:
        self.body_reads += 1
        return self._body


class _Route:
    def __init__(self) -> None:
        self.action = ""
        self.status = 0
        self.headers: dict[str, str] = {}
        self.body = b""

    async def continue_(self, headers: dict[str, str] | None = None) -> None:
        self.action = "continue"

    async def fulfill(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.action, self.status, self.headers, self.body = "fulfill", status, headers, body

    async def abort(self) -> None:
        self.action = "abort"


class _Link:
    def __init__(self, page: _Page, href: str) -> None:
        self._page = page
        self._href = href

    async def click(self) -> None:
        await self._page.follow(self._href)


class _Page:
    """A page of the simulated site: documents load scripts, a client router renders views."""

    def __init__(self, context: _Context) -> None:
        self.context = context
        self.site = context.browser.site
        self.url = "about:blank"
        self.handlers: dict[str, list[Any]] = {}
        self.goto_calls: list[str] = []
        self.in_app: list[str] = []
        self.clicks: list[str] = []
        self.responses: list[_Response] = []
        self.fail_link_capture = False
        self._document: _Document | None = None
        self._view = ""
        self._loaded: set[str] = set()
        self._renders = 0
        self._background: list[asyncio.Task[Any]] = []

    # -- Playwright surface used by the collector

    def on(self, event: str, handler: Any) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Any) -> None:
        self.handlers[event].remove(handler)

    async def goto(self, url: str, wait_until: str = "load", timeout: float = 0) -> _Response:
        self.goto_calls.append(url)
        return await self._load_document(url)

    async def evaluate(self, script: str, argument: Any = None) -> Any:
        if script == headless_module._IN_APP_NAVIGATION_SCRIPT:
            signature = self._signature()
            self.in_app.append(argument)
            self.context.browser.guard_states.append(self.context.browser.guard())
            self.url = argument
            if self._document is not None and self._document.router:
                await self._render(urlsplit(argument).path)
            return signature
        if script == headless_module._DOM_SIGNATURE_SCRIPT:
            return self._signature()
        if script == headless_module._DOCUMENT_BASE_SCRIPT:
            return self._document.base if self._document is not None else ""
        if script == headless_module._PAGE_LINKS_SCRIPT:
            if self.fail_link_capture:
                raise RuntimeError("execution context was destroyed")
            links = [urljoin(self.url, href) for href in self._links()]
            return {"links": links[:50], "discovered": len(links)}
        links = list(self._links())
        return {"links": links[:50], "discovered": len(links)}

    async def query_selector(self, selector: str) -> _Link | None:
        href = selector.removeprefix('a[href="').removesuffix('"]')
        return _Link(self, href) if href in self._links() else None

    async def query_selector_all(self, selector: str) -> list[Any]:
        return []

    async def wait_for_load_state(self, state: str, timeout: float = 0) -> None:
        return None

    async def content(self) -> str:
        anchors = "".join(f'<a href="{href}">link</a>' for href in self._links())
        return f"<html><body>{anchors}</body></html>"

    # -- simulated application

    def _emit(self, event: str, payload: Any) -> None:
        for handler in list(self.handlers.get(event, [])):
            handler(payload)

    def _signature(self) -> str:
        return f"{self._renders}|{self._view}"

    def _links(self) -> tuple[str, ...]:
        if self._document is None:
            return ()
        view = self.site.views.get(self._view)
        return view.links if view is not None and view.links is not None else self._document.links

    def _begin(self, method: str, url: str, resource_type: str) -> _Request:
        request = _Request(self.url, method, url, resource_type)
        self._emit("request", request)
        return request

    async def _complete(self, request: _Request) -> _Response | None:
        route = _Route()
        # Playwright runs every interception callback in a task of its own.
        await asyncio.create_task(self.context.handler(route, request))
        path = urlsplit(request.url).path
        if route.action == "continue":
            status, headers, body = self.site.serve(request.method, request.url)
        elif route.action == "fulfill":
            status, headers, body = route.status, route.headers, route.body
            self.context.browser.replays.append(path)
        else:
            self.context.browser.aborted.append((request.method, path))
            self._emit("requestfailed", request)
            return None
        response = _Response(request, status, headers, body)
        self.responses.append(response)
        self._emit("response", response)
        self._emit("requestfinished", request)
        return response

    async def _load_document(self, url: str) -> _Response:
        response = await self._complete(self._begin("GET", url, "document"))
        if response is None:
            raise RuntimeError("net::ERR_FAILED")
        self.url = url
        self._loaded = set()
        self._view = ""
        self._renders += 1
        path = urlsplit(url).path
        self._document = self.site.document_for(path) if response.status == 200 else None
        if self._document is not None:
            for script in self._document.scripts:
                await self._load_script(script)
            if self._document.router:
                await self._render(path)
        return response

    async def _load_script(self, path: str) -> None:
        if path in self._loaded:
            return
        self._loaded.add(path)
        request = self._begin("GET", urljoin(ORIGIN, path), "script")
        turns = self.site.slow_scripts.get(path)
        if turns is None:
            await self._complete(request)
            return

        async def respond_later() -> None:
            for _ in range(turns):
                await _REAL_SLEEP(0)
            await self._complete(request)

        self._background.append(asyncio.create_task(respond_later()))

    async def _render(self, path: str) -> None:
        self._view = path
        self._renders += 1
        view = self.site.views.get(path)
        if view is None:
            return
        for script in view.scripts:
            await self._load_script(script)
        for method, call in view.calls:
            await self._complete(self._begin(method, urljoin(ORIGIN, call), "fetch"))

    async def follow(self, href: str) -> None:
        self.clicks.append(href)
        self.context.browser.guard_states.append(self.context.browser.guard())
        target = urljoin(self.url, href)
        path = urlsplit(target).path
        # The router handles its own routes; a link to another document is a real navigation.
        if self._document is not None and self._document.router and path not in self.site.documents:
            self.url = target
            await self._render(path)
        else:
            await self._load_document(target)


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


class _Context:
    def __init__(self, browser: _Browser) -> None:
        self.browser = browser
        self.handler: Any = None
        self.closed = False
        self.page = _Page(self)

    async def new_page(self) -> _Page:
        return self.page

    async def add_cookies(self, cookies: list[dict[str, Any]]) -> None:
        return None

    async def add_init_script(self, script: str | None = None, path: str | None = None) -> None:
        return None

    async def route(self, pattern: str, handler: Any) -> None:
        self.handler = handler

    async def route_web_socket(self, pattern: str, handler: Any) -> None:
        return None

    async def new_cdp_session(self, page: Any) -> _FakeCDPSession:
        return _FakeCDPSession()

    async def storage_state(self) -> dict[str, Any]:
        return {}

    async def close(self) -> None:
        self.closed = True
        for task in self.page._background:
            task.cancel()


class _Browser:
    def __init__(self, site: _Site) -> None:
        self.site = site
        self.contexts: list[_Context] = []
        self.replays: list[str] = []
        self.aborted: list[tuple[str, str]] = []
        self.guard_states: list[bool] = []
        self.guard: Any = lambda: False

    async def new_context(self, **options: Any) -> _Context:
        context = _Context(self)
        self.contexts.append(context)
        return context

    @property
    def page(self) -> _Page:
        return self.contexts[-1].page


class _Proxy:
    url = "socks5://127.0.0.1:43123"

    def __init__(self, **options: Any) -> None:
        self.options = options

    async def start(self) -> None:
        return None

    async def close(self) -> None:
        return None


@pytest.fixture(autouse=True)
def _simulated_browser(monkeypatch):
    async def turn(_seconds: float) -> None:
        await _REAL_SLEEP(0)

    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _Proxy)
    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda url: (True, "OK"),
    )
    monkeypatch.setattr(headless_module.asyncio, "sleep", turn)


def _scope(**options: Any) -> ScopePolicy:
    return ScopePolicy(
        ScopeConfig(
            allowed_domains=["app.example.com"],
            third_party_policy=ThirdPartyPolicy.SKIP,
            **options,
        )
    )


def _spa(**overrides: Any) -> _Site:
    options: dict[str, Any] = {
        "documents": {"/": _Document(scripts=("/static/main.js",))},
        "scripts": {
            "/static/main.js": (MAIN_JS, CACHEABLE),
            "/static/admin.chunk.js": (b'fetch("/api/v1/admin/users");', CACHEABLE),
            "/static/billing.chunk.js": (b'fetch("/api/v1/billing/charge",{method:"POST"});', CACHEABLE),
            "/static/report.chunk.js": (b'fetch("/api/v1/reports");', CACHEABLE),
            "/static/tools.chunk.js": (b'fetch("/api/v1/internal/tools");', CACHEABLE),
        },
        "views": {
            "/admin": _View(
                scripts=("/static/admin.chunk.js",),
                calls=(("GET", "/api/v1/admin/users"),),
            ),
            "/billing": _View(
                scripts=("/static/billing.chunk.js",),
                calls=(("POST", "/api/v1/billing/charge"),),
            ),
            "/reports/1": _View(scripts=("/static/report.chunk.js",)),
            "/internal/tools": _View(scripts=("/static/tools.chunk.js",)),
            "/logout": _View(calls=(("GET", "/api/v1/session/end"),)),
        },
    }
    options.update(overrides)
    return _Site(**options)


def _collector(site: _Site, **config: Any) -> tuple[HeadlessCollector, _Browser, list[bytes]]:
    sealed: list[bytes] = []

    async def sink(content: bytes, url: str, kind: str) -> JSReferenceBodyRef:
        sealed.append(content)
        return JSReferenceBodyRef(
            kind=kind,
            sha256=hashlib.sha256(content).hexdigest(),
            plaintext_size=len(content),
        )

    options = {"page_timeout": 5, "headless_wait_time": 0, "max_retries": 0, **config}
    collector = HeadlessCollector(CrawlerConfig(**options), body_sink=sink)
    browser = _Browser(site)
    browser.guard = lambda: collector._suppress_mutations
    collector._browser = browser
    return collector, browser, sealed


async def _collect(collector: HeadlessCollector, path: str = "/", scope: ScopePolicy | None = None):
    return [ref async for ref in collector.collect(ORIGIN + path, scope or _scope())]


def _paths(refs: list[Any]) -> set[str]:
    return {urlsplit(ref.url).path for ref in refs}


# -------------------------------------------------------------------- COL-05: route discovery


async def test_routes_declared_by_the_bundle_are_opened_in_app_under_the_armed_guard() -> None:
    site = _spa()
    collector, browser, _ = _collector(site)

    refs = await _collect(collector)

    page = browser.page
    # Static routes only, shallow first; never the parameterized or the session-ending one.
    assert page.in_app == [
        f"{ORIGIN}/admin",
        f"{ORIGIN}/billing",
        f"{ORIGIN}/internal/tools",
    ]
    assert page.clicks == []
    # The lazy chunks behind those routes are collected...
    assert _paths(refs) == {
        "/static/main.js",
        "/static/admin.chunk.js",
        "/static/billing.chunk.js",
        "/static/tools.chunk.js",
    }
    assert all(ref.method == LoadMethod.NETWORK_CAPTURE for ref in refs)
    # ...without a single reload: one document request, every script requested once.
    assert page.goto_calls == [f"{ORIGIN}/"]
    assert site.count("/") == 1
    assert all(site.count(path) == 1 for path in _paths(refs))
    # The state-change guard was armed for every action and stopped the route's own mutation;
    # read-only calls of the views went through.
    assert browser.guard_states == [True, True, True]
    assert ("POST", "/api/v1/billing/charge") in browser.aborted
    assert site.count("/api/v1/billing/charge", "POST") == 0
    assert collector.blocked_state_change_count == 1
    assert site.count("/api/v1/admin/users") == 1
    assert site.count("/api/v1/session/end") == 0
    assert collector.cap_events == []


async def test_parameterized_route_is_skipped_unless_a_placeholder_is_configured() -> None:
    skipped_site = _spa()
    skipped, skipped_browser, _ = _collector(skipped_site)
    await _collect(skipped)
    assert not [target for target in skipped_browser.page.in_app if "/reports" in target]
    assert skipped_site.count("/static/report.chunk.js") == 0

    filled_site = _spa()
    filled, filled_browser, _ = _collector(filled_site, route_param_placeholder="1")
    refs = await _collect(filled)
    assert f"{ORIGIN}/reports/1" in filled_browser.page.in_app
    assert "/static/report.chunk.js" in _paths(refs)


async def test_route_candidates_never_leave_the_configured_scope() -> None:
    site = _spa()
    collector, browser, _ = _collector(site)
    states: list[dict[str, Any]] = []
    collector.on_progress = states.append

    refs = await _collect(collector, scope=_scope(denied_paths=["/internal"]))

    assert browser.page.in_app == [f"{ORIGIN}/admin", f"{ORIGIN}/billing"]
    # The out-of-scope route is not even queued (it would use up a candidate slot).
    assert [state["route_links"] for state in states if "route_links" in state][-1] == [
        "/admin",
        "/billing",
    ]
    assert "/static/tools.chunk.js" not in _paths(refs)
    assert site.count("/static/tools.chunk.js") == 0
    assert not [hit for hit in site.hits if hit[1].startswith("/internal")]


async def test_route_actions_are_bounded_by_max_route_exploration() -> None:
    site = _spa()
    collector, browser, _ = _collector(site, max_route_exploration=1)

    await _collect(collector)

    assert browser.page.in_app == [f"{ORIGIN}/admin"]
    assert collector.cap_events == [
        {
            "code": "headless_route_exploration_limit",
            "url": f"{ORIGIN}/",
            "discovered": 3,
            "retained": 1,
            "dropped": 2,
            "resumable": False,
            "phase": "headless",
        }
    ]


async def test_zero_route_budget_explores_nothing_and_scans_nothing() -> None:
    site = _spa()
    collector, browser, _ = _collector(site, max_route_exploration=0)

    refs = await _collect(collector)

    assert browser.page.in_app == [] and browser.page.clicks == []
    assert _paths(refs) == {"/static/main.js"}
    assert collector._script_routes == {}


async def test_disabled_route_exploration_adds_no_request_tracking() -> None:
    site = _spa()
    collector, browser, _ = _collector(site, explore_routes=False)

    refs = await _collect(collector)

    assert _paths(refs) == {"/static/main.js"}
    assert browser.page.in_app == []
    assert collector._script_routes == {}
    assert collector._script_request_count == 0


async def test_routes_declared_by_a_lazy_chunk_are_explored_in_a_later_round() -> None:
    site = _spa()
    site.scripts["/static/admin.chunk.js"] = (
        b'var children=[{path:"/admin/audit",component:Audit}];',
        CACHEABLE,
    )
    site.scripts["/static/audit.chunk.js"] = (b'fetch("/api/v1/admin/audit");', CACHEABLE)
    site.views["/admin/audit"] = _View(scripts=("/static/audit.chunk.js",))
    collector, browser, _ = _collector(site)

    refs = await _collect(collector)

    assert browser.page.in_app == [
        f"{ORIGIN}/admin",
        f"{ORIGIN}/billing",
        f"{ORIGIN}/internal/tools",
        f"{ORIGIN}/admin/audit",
    ]
    assert "/static/audit.chunk.js" in _paths(refs)


async def test_links_are_clicked_and_the_start_page_is_never_reloaded_between_routes() -> None:
    site = _spa(
        documents={"/": _Document(scripts=("/static/main.js",), links=("/admin", "/billing"))},
    )
    collector, browser, _ = _collector(site)

    refs = await _collect(collector)

    page = browser.page
    # Routes that have a link are reached through it; only the remaining one is navigated to.
    assert page.clicks == ["/admin", "/billing"]
    assert page.in_app == [f"{ORIGIN}/internal/tools"]
    assert page.goto_calls == [f"{ORIGIN}/"]
    assert site.count("/") == 1
    assert {"/static/admin.chunk.js", "/static/billing.chunk.js"} <= _paths(refs)
    assert browser.guard_states == [True, True, True]


async def test_relative_link_is_resolved_against_the_start_page_after_the_page_moved() -> None:
    site = _Site(
        documents={"/app/": _Document(links=("sub/first", "second"))},
        scripts={},
        views={"/app/sub/first": _View(), "/app/second": _View()},
    )
    collector, browser, _ = _collector(site)

    await _collect(collector, "/app/")

    page = browser.page
    # `second` is still rendered as a link on /app/sub/first, where it would mean
    # /app/sub/second; the route is opened by its URL instead of clicking that element.
    assert page.clicks == ["sub/first"]
    assert page.in_app == [f"{ORIGIN}/app/second"]


async def test_application_that_ignores_in_app_navigation_gets_one_document_load() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), router=False),
            "/admin": _Document(scripts=("/static/main.js", "/static/admin.chunk.js"), router=False),
        },
    )
    collector, browser, _ = _collector(site, max_route_exploration=1)

    refs = await _collect(collector)

    page = browser.page
    assert page.in_app == [f"{ORIGIN}/admin"]
    # No reaction to the history entry: the route is loaded as a document, once, and the
    # start page is not reopened afterwards.
    assert page.goto_calls == [f"{ORIGIN}/", f"{ORIGIN}/admin"]
    assert "/static/admin.chunk.js" in _paths(refs)
    # The bundle both documents share came from the replay cache the second time.
    assert site.count("/static/main.js") == 1
    assert browser.replays == ["/static/main.js"]


async def test_route_that_is_no_document_reopens_the_application_for_the_next_candidate() -> None:
    site = _spa(documents={"/": _Document(scripts=("/static/main.js",), router=False)})
    collector, browser, _ = _collector(site, max_route_exploration=2)

    await _collect(collector)

    assert browser.page.goto_calls == [
        f"{ORIGIN}/",
        f"{ORIGIN}/admin",  # 404: not served as a document
        f"{ORIGIN}/",
        f"{ORIGIN}/billing",
        f"{ORIGIN}/",
    ]


async def test_route_is_retried_in_app_once_the_application_is_open_again() -> None:
    # A link took the page to a document outside the application. The next route is neither
    # handled there nor served as a document, so the application is reopened - and the route is
    # then opened inside it instead of being lost.
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), links=("/help",)),
            "/help": _Document(router=False),
        },
    )
    collector, browser, _ = _collector(site, max_route_exploration=2)

    refs = await _collect(collector)

    page = browser.page
    assert page.clicks == ["/help"]
    assert page.goto_calls == [f"{ORIGIN}/", f"{ORIGIN}/admin", f"{ORIGIN}/"]
    assert page.in_app == [f"{ORIGIN}/admin", f"{ORIGIN}/admin"]
    assert "/static/admin.chunk.js" in _paths(refs)
    assert site.count("/static/main.js") == 1  # the reopened application was replayed


async def test_view_already_in_memory_is_recognised_without_a_document_load() -> None:
    # The router renders /admin from code that is already loaded: no script request, but the
    # page changes - that is a handled navigation, not a reason to reload.
    site = _spa(views={"/admin": _View()})
    collector, browser, _ = _collector(site, max_route_exploration=1)

    await _collect(collector)

    assert browser.page.in_app == [f"{ORIGIN}/admin"]
    assert browser.page.goto_calls == [f"{ORIGIN}/"]


# ------------------------------------------------------------------ COL-05: where routes live


@pytest.mark.parametrize(
    ("links", "expected"),
    [
        (["/portal/users", "/portal/settings/", "/about"], "/portal/"),
        (["/users"], "/"),
        (["/portal/admin/users"], "/portal/"),  # longest declared route wins the vote
        (["/a/users", "/b/users", "/b/settings"], "/b/"),
        (["/x/users", "/users"], "/"),  # tie: the shortest mount
        (["/docs", "/superusers"], None),
        ([], None),
    ],
)
def test_router_mount_is_inferred_from_the_links_of_the_page(links, expected) -> None:
    declared = dict.fromkeys(["/", "/users", "/settings", "/admin/users", "/reports/:id"], "s")
    assert headless_module._route_mount_from_links(links, declared) == expected


@pytest.mark.parametrize(
    ("page", "script", "expected"),
    [
        (f"{ORIGIN}/", f"{ORIGIN}/static/js/main.js", "/"),
        (f"{ORIGIN}/app/", f"{ORIGIN}/app/static/main.js", "/app/"),
        (f"{ORIGIN}/app", f"{ORIGIN}/app/_next/static/chunks/main.js", "/app/"),
        (f"{ORIGIN}/app/dashboard", f"{ORIGIN}/app/assets/index.js", "/app/"),
        (f"{ORIGIN}/dashboard/", f"{ORIGIN}/assets/index.js", "/"),
        (f"{ORIGIN}/app/", "https://cdn.example.net/app/main.js", "/"),
        (f"{ORIGIN}/app/", f"{ORIGIN}/app.js", "/"),
    ],
)
def test_router_mount_falls_back_to_the_directory_shared_with_the_script(page, script, expected) -> None:
    assert headless_module._route_mount_from_scripts(page, script) == expected


@pytest.mark.parametrize(
    ("base", "expected"),
    [
        (f"{ORIGIN}/console/", "/console/"),
        (f"{ORIGIN}/console/index.html", "/console/"),
        (f"{ORIGIN}/", "/"),
        (ORIGIN, "/"),
        ("https://cdn.example.net/assets/", None),
        ("http://app.example.com/console/", None),
        ("", None),
        ("javascript:alert(1)", None),
    ],
)
def test_router_mount_honours_a_same_origin_document_base(base, expected) -> None:
    assert headless_module._route_mount_from_base(f"{ORIGIN}/console/", base) == expected


@pytest.mark.parametrize(
    ("mount", "path", "expected"),
    [
        ("/", "/admin", "/admin"),
        ("/app/", "/admin", "/app/admin"),
        ("/app/", "/app/admin", "/app/admin"),
        ("/app/", "/app", "/app"),
        ("/app/", "/application", "/app/application"),
    ],
)
def test_route_is_placed_below_its_mount_exactly_once(mount, path, expected) -> None:
    assert headless_module._mounted_route(mount, path) == expected


@pytest.mark.parametrize(
    "document",
    [
        # the page's own link shows where the router lives (scripts are served from the root)
        _Document(scripts=("/static/main.js",), links=("/portal/admin",)),
        # an explicit document base
        _Document(scripts=("/static/main.js",), base=f"{ORIGIN}/portal/"),
    ],
    ids=["links", "base-href"],
)
async def test_routes_of_an_application_below_a_sub_path_are_opened_below_it(document) -> None:
    site = _spa(
        documents={"/portal/": document},
        views={
            "/portal/admin": _View(scripts=("/static/admin.chunk.js",)),
            "/portal/billing": _View(scripts=("/static/billing.chunk.js",)),
            "/portal/internal/tools": _View(),
        },
    )
    collector, browser, _ = _collector(site)

    refs = await _collect(collector, "/portal/")

    page = browser.page
    visited = [urljoin(f"{ORIGIN}/portal/", href) for href in page.clicks] + page.in_app
    assert sorted(visited) == [
        f"{ORIGIN}/portal/admin",
        f"{ORIGIN}/portal/billing",
        f"{ORIGIN}/portal/internal/tools",
    ]
    assert {"/static/admin.chunk.js", "/static/billing.chunk.js"} <= _paths(refs)
    assert not [hit for hit in site.hits if hit[1] in {"/admin", "/billing"}]


async def test_routes_of_an_application_deployed_with_its_scripts_share_their_directory() -> None:
    site = _Site(
        documents={"/app/": _Document(scripts=("/app/static/main.js",))},
        scripts={
            "/app/static/main.js": (MAIN_JS, CACHEABLE),
            "/app/static/admin.chunk.js": (b"admin();", CACHEABLE),
        },
        views={"/app/admin": _View(scripts=("/app/static/admin.chunk.js",))},
    )
    collector, browser, _ = _collector(site, max_route_exploration=1)

    refs = await _collect(collector, "/app/")

    assert browser.page.in_app == [f"{ORIGIN}/app/admin"]
    assert "/app/static/admin.chunk.js" in _paths(refs)


# ------------------------------------------------------------- COL-05: bounds, resume, waiting


async def test_route_scan_bound_and_candidate_bound_are_reported() -> None:
    routes = ",".join(f'{{path:"/r{index:04d}",component:C}}' for index in range(501))
    site = _Site(
        documents={"/": _Document(scripts=("/static/main.js",))},
        scripts={"/static/main.js": (f"var routes=[{routes}];".encode(), CACHEABLE)},
    )
    collector, browser, _ = _collector(site, max_route_exploration=60)

    await _collect(collector)

    # 500 routes are remembered (the scan bound), 50 become candidates (the per-page bound).
    assert len(browser.page.in_app) == 50
    assert collector.cap_events == [
        {
            "code": "headless_route_discovery_limit",
            "url": f"{ORIGIN}/",
            "discovered": 501,  # 50 listed + 450 known + at least one the scan did not reach
            "retained": 50,
            "dropped": 451,
            "resumable": False,
            "phase": "headless",
            "unit": "script-routes",
        }
    ]


async def test_exhausted_budget_reports_every_known_route_that_was_not_opened() -> None:
    routes = ",".join(f'{{path:"/r{index:04d}",component:C}}' for index in range(60))
    site = _Site(
        documents={"/": _Document(scripts=("/static/main.js",))},
        scripts={"/static/main.js": (f"var routes=[{routes}];".encode(), CACHEABLE)},
    )
    collector, browser, _ = _collector(site, max_route_exploration=2)

    await _collect(collector)

    assert len(browser.page.in_app) == 2
    event = collector.cap_events[0]
    assert event["code"] == "headless_route_exploration_limit"
    assert (event["discovered"], event["retained"], event["dropped"]) == (60, 2, 58)
    assert len(collector.cap_events) == 1


async def test_resumed_exploration_continues_after_the_saved_route_and_keeps_the_page_url() -> None:
    site = _spa()
    collector, browser, _ = _collector(site)
    states: list[dict[str, Any]] = []
    collector.on_progress = states.append
    collector.load_resume_state({
        "route_links": ["/admin", "/billing"],
        "next_route_index": 1,
        "route_links_complete": True,
        "route_explored_count": 1,
    })

    await _collect(collector)

    # /admin was done before the interruption; the saved queue is finished first, then the
    # route the bundle declares in addition.
    assert browser.page.in_app == [f"{ORIGIN}/billing", f"{ORIGIN}/internal/tools"]
    final = [state for state in states if "route_links" in state][-1]
    assert final["route_links"] == ["/admin", "/billing", "/internal/tools"]
    assert final["next_route_index"] == 3
    assert final["route_explored_count"] == 3
    assert "current_route_url" not in final
    # A later resume restarts from the page that was loaded, not from the last client route.
    assert {state["current_page_url"] for state in states if "current_page_url" in state} == {
        f"{ORIGIN}/"
    }


async def test_exploration_waits_for_a_lazy_chunk_that_is_still_in_flight() -> None:
    site = _spa(slow_scripts={"/static/tools.chunk.js": 60})
    collector, browser, _ = _collector(site)

    refs = await _collect(collector)

    # The chunk of the last route answers long after the navigation returned; the page is
    # kept open until it has arrived.
    assert browser.page.in_app[-1] == f"{ORIGIN}/internal/tools"
    assert "/static/tools.chunk.js" in _paths(refs)


async def test_wait_for_a_script_that_never_arrives_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(headless_module, "_ROUTE_SETTLE_TIMEOUT", 0.05)
    site = _spa(slow_scripts={"/static/admin.chunk.js": 10**9})
    collector, browser, _ = _collector(site, max_route_exploration=1, request_timeout=0.1)

    refs = await asyncio.wait_for(_collect(collector), timeout=20)

    assert browser.page.in_app == [f"{ORIGIN}/admin"]
    assert "/static/admin.chunk.js" not in _paths(refs)
    assert "/static/main.js" in _paths(refs)


def test_new_top_level_document_forgets_the_scripts_of_the_previous_one() -> None:
    collector = HeadlessCollector(CrawlerConfig())
    pending = _Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/static/slow.js", "script")
    done = _Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/static/fast.js", "script")
    collector._on_page_request(pending)
    collector._on_page_request(done)
    collector._on_page_request(_Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/api", "fetch"))
    collector._on_page_request_settled(done)
    assert list(collector._unsettled_scripts) == [pending]
    assert collector._script_request_count == 2

    frame_document = _Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/embedded", "document")
    frame_document.frame.parent_frame = _Frame(f"{ORIGIN}/")
    collector._on_page_request(frame_document)
    assert list(collector._unsettled_scripts) == [pending]  # a sub-frame document changes nothing

    # The browser reports neither completion nor failure for a script whose document is gone.
    collector._on_page_request(_Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/next", "document"))
    assert collector._unsettled_scripts == {}


# ----------------------------------------------------------------------- COL-06: script replay


def _exchange(
    url: str = f"{ORIGIN}/static/main.js",
    *,
    method: str = "GET",
    resource_type: str = "script",
    request_headers: dict[str, str] | None = None,
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: bytes = b"export default 1;",
) -> tuple[_Request, _Response]:
    request = _Request(f"{ORIGIN}/", method, url, resource_type, request_headers)
    return request, _Response(request, status, CACHEABLE if headers is None else headers, body)


@pytest.mark.parametrize(
    "headers",
    [
        {"cache-control": "max-age=600"},
        {"cache-control": "public, max-age=31536000, immutable"},
        {"cache-control": "immutable"},
        {"etag": '"5d8c72a5edda8d6a"'},
        {"last-modified": "Wed, 21 Oct 2026 07:28:00 GMT"},
        {"cache-control": "private, max-age=60", "vary": "Accept-Encoding, Origin"},
        {"cache-control": "max-age=\"600\""},
    ],
)
def test_script_the_server_allows_to_be_stored_is_replayable(headers) -> None:
    cache = headless_module._ScriptResponseCache(1024)
    request, response = _exchange(headers=headers)

    cache.admit(response, b"export default 1;", None)

    entry = cache.lookup(request)
    assert entry is not None and entry.body == b"export default 1;" and entry.status == 200


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"content-type": "application/javascript"},
        {"cache-control": "no-store"},
        {"cache-control": "no-cache", "etag": '"a"'},
        {"cache-control": "private, No-Cache, max-age=600"},
        {"cache-control": "max-age=0", "etag": '"a"'},
        {"cache-control": "max-age=soon", "etag": '"a"'},
        {"cache-control": "max-age=600", "vary": "Cookie"},
        {"cache-control": "max-age=600", "vary": "*"},
        {"cache-control": "max-age=600", "vary": "Accept-Encoding, User-Agent"},
        {"cache-control": "max-age=600", "set-cookie": "session=1"},
        {"pragma": "no-cache", "etag": '"a"'},
        {"cache-control": "max-age=600", "x-bundleinspector-replay": "forged"},
    ],
)
def test_script_the_server_does_not_allow_to_be_reused_is_not_replayed(headers) -> None:
    cache = headless_module._ScriptResponseCache(1024)
    request, response = _exchange(headers=headers)

    cache.admit(response, b"export default 1;", None)

    assert cache.lookup(request) is None


@pytest.mark.parametrize(
    "exchange",
    [
        {"status": 404},
        {"status": 206},
        {"status": 304},
        {"method": "POST"},
        {"resource_type": "fetch"},
        {"resource_type": "xhr"},
        {"resource_type": "document"},
        {"request_headers": {"If-None-Match": '"a"'}},
        {"request_headers": {"range": "bytes=0-10"}},
        {"url": "data:text/javascript,1"},
        {"url": "blob:https://app.example.com/1"},
    ],
)
def test_only_a_plain_successful_script_get_is_admitted(exchange) -> None:
    cache = headless_module._ScriptResponseCache(1024)
    request, response = _exchange(**exchange)

    cache.admit(response, b"export default 1;", None)

    assert cache.lookup(request) is None
    assert cache._entries == {}


def test_replay_identity_covers_the_requesting_origin_but_not_the_fragment() -> None:
    cache = headless_module._ScriptResponseCache(1024)
    classic, response = _exchange()
    cache.admit(response, b"classic", None)

    same_with_fragment, _ = _exchange(f"{ORIGIN}/static/main.js#section")
    cors_mode, cors_response = _exchange(request_headers={"origin": ORIGIN})
    other_origin, _ = _exchange(request_headers={"Origin": "https://other.example.com"})
    other_query, _ = _exchange(f"{ORIGIN}/static/main.js?v=2")
    assert cache.lookup(same_with_fragment) is not None
    # A CORS-mode request is never answered with the response of a no-cors request.
    assert cache.lookup(cors_mode) is None
    assert cache.lookup(other_query) is None

    cache.admit(cors_response, b"cors", None)
    assert cache.lookup(cors_mode).body == b"cors"
    assert cache.lookup(classic).body == b"classic"
    assert cache.lookup(other_origin) is None


def test_replay_cache_is_bounded_and_keeps_the_first_copy() -> None:
    cache = headless_module._ScriptResponseCache(10)
    first_request, first = _exchange(f"{ORIGIN}/a.js")
    second_request, second = _exchange(f"{ORIGIN}/b.js")
    third_request, third = _exchange(f"{ORIGIN}/c.js")

    cache.admit(first, b"123456", None)
    cache.admit(second, b"12345", None)  # would exceed the budget
    cache.admit(third, b"1234", None)
    cache.admit(first, b"changed", None)  # the first copy stays

    assert cache.lookup(first_request).body == b"123456"
    assert cache.lookup(second_request) is None
    assert cache.lookup(third_request).body == b"1234"
    cache.clear()
    assert cache.lookup(first_request) is None and cache._size == 0


def test_replay_headers_describe_the_decoded_body_and_carry_the_marker() -> None:
    cache = headless_module._ScriptResponseCache(1024)
    request, response = _exchange(
        headers={
            "Cache-Control": "max-age=600",
            "Content-Encoding": "br",
            "Content-Length": "9",
            "Transfer-Encoding": "chunked",
            "Content-Type": "application/javascript",
            "SourceMap": "main.js.map",
        }
    )
    cache.admit(response, b"decoded();", None)
    entry = cache.lookup(request)

    headers = cache.replay_headers(entry)

    assert headers == {
        "cache-control": "max-age=600",
        "content-type": "application/javascript",
        "sourcemap": "main.js.map",
        "x-bundleinspector-replay": cache._marker,
    }
    replay = _Response(request, 200, headers, entry.body)
    assert cache.replayed(replay) is entry
    # Only this cache's own marker identifies a replay.
    forged = _Response(request, 200, {**headers, "x-bundleinspector-replay": "0" * 32}, b"")
    assert cache.replayed(forged) is None
    assert cache.replayed(response) is None


async def test_second_document_gets_its_scripts_from_the_replay_cache() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), links=("/settings/",)),
            "/settings/": _Document(scripts=("/static/main.js", "/static/admin.chunk.js")),
        },
        views={},
    )
    sealed: list[bytes] = []

    async def sink(content: bytes, url: str, kind: str) -> JSReferenceBodyRef:
        sealed.append(content)
        return JSReferenceBodyRef(
            kind=kind,
            sha256=hashlib.sha256(content).hexdigest(),
            plaintext_size=len(content),
        )

    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(
            use_headless=True,
            max_depth=1,
            page_timeout=5,
            headless_wait_time=0,
            max_retries=0,
            explore_routes=False,
        ),
        body_sink=sink,
    )
    browser = _Browser(site)
    crawler._collector._browser = browser

    refs = [ref async for ref in crawler.collect(f"{ORIGIN}/", _scope())]

    # One context and one document request per crawled page: the links of a page are read
    # from the page that was rendered, not from a second load of the same URL.
    assert len(browser.contexts) == 2
    assert site.count("/") == 1 and site.count("/settings/") == 1
    # The shared bundle travelled once; the second page was served from the collector.
    assert site.count("/static/main.js") == 1
    assert browser.replays == ["/static/main.js"]
    assert sealed.count(MAIN_JS) == 1
    replayed = [
        response
        for response in browser.contexts[1].page.responses
        if response.url.endswith("/static/main.js")
    ]
    assert [response.body_reads for response in replayed] == [0]
    # Both pages still report the bundle, with the same sealed body and the headers the
    # target sent (not the replay's).
    main_refs = [ref for ref in refs if ref.url.endswith("/static/main.js")]
    assert {ref.load_context for ref in main_refs} == {f"{ORIGIN}/", f"{ORIGIN}/settings/"}
    assert len({ref.body_ref for ref in main_refs}) == 1
    assert all(ref.captured_content is None for ref in main_refs)
    assert all(ref.headers.get("cache-control") == CACHEABLE["cache-control"] for ref in main_refs)
    assert not [ref for ref in main_refs if "x-bundleinspector-replay" in ref.headers]
    assert "/static/admin.chunk.js" in _paths(refs)


async def test_script_that_may_not_be_stored_is_requested_again() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), router=False),
            "/admin": _Document(scripts=("/static/main.js",), router=False),
        },
        scripts={"/static/main.js": (MAIN_JS, {"cache-control": "no-store"})},
    )
    collector, browser, _ = _collector(site, max_route_exploration=1)

    await _collect(collector)

    assert browser.page.goto_calls == [f"{ORIGIN}/", f"{ORIGIN}/admin"]
    assert site.count("/static/main.js") == 2
    assert browser.replays == []


async def test_replay_stays_behind_scope_url_and_method_policy(monkeypatch) -> None:
    site = _spa()
    collector, browser, _ = _collector(site, max_route_exploration=0)
    await _collect(collector)
    assert site.count("/static/main.js") == 1

    context = await collector._create_context(f"{ORIGIN}/", _scope(denied_paths=["/static"]))
    request = _Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/static/main.js", "script")
    denied = _Route()
    await context.handler(denied, request)
    assert denied.action == "abort"  # out of scope now: no replay
    await collector._close_context(context)

    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda url: (False, "blocked"),
    )
    context = await collector._create_context(f"{ORIGIN}/", _scope())
    unsafe = _Route()
    await context.handler(unsafe, request)
    assert unsafe.action == "abort"
    await collector._close_context(context)

    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda url: (True, "OK"),
    )
    context = await collector._create_context(f"{ORIGIN}/", _scope())
    allowed = _Route()
    await context.handler(allowed, request)
    assert (allowed.action, allowed.body) == ("fulfill", MAIN_JS)
    fetched = _Route()
    await context.handler(
        fetched, _Request(f"{ORIGIN}/", "GET", f"{ORIGIN}/static/main.js", "fetch")
    )
    assert fetched.action == "continue"  # runtime requests always reach the target
    collector._suppress_mutations = True
    posted = _Route()
    await context.handler(
        posted, _Request(f"{ORIGIN}/", "POST", f"{ORIGIN}/static/main.js", "script")
    )
    assert posted.action == "abort"  # the state-change guard, not the cache, answers a POST
    await collector._close_context(context)


async def test_replayed_script_counts_against_the_per_page_capture_limit() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), router=False),
            "/admin": _Document(scripts=("/static/main.js", "/static/admin.chunk.js"), router=False),
        },
    )
    collector, browser, _ = _collector(site, max_route_exploration=1, max_js_files=1)

    refs = await _collect(collector)

    # The limit of one script response per page is used up by main.js. When the route is
    # loaded as a document, the replayed main.js and the new chunk are both over the limit and
    # both reported as dropped - a replay is not a way around the limit.
    assert browser.replays == ["/static/main.js"]
    assert _paths(refs) == {"/static/main.js"}
    assert [ref.load_context for ref in refs] == [f"{ORIGIN}/"]
    admission = [
        event
        for event in collector.cap_events
        if event["code"] == "headless_response_body_admission_cap"
    ]
    assert [(event["discovered"], event["retained"], event["dropped"]) for event in admission] == [
        (3, 1, 2)
    ]


async def test_teardown_releases_the_replay_cache() -> None:
    site = _spa()
    collector, _, _ = _collector(site, max_route_exploration=0)
    await _collect(collector)
    assert collector._script_cache._entries

    collector._browser = None
    await collector.teardown()

    assert collector._script_cache._entries == {} and collector._script_cache._size == 0


# ------------------------------------------------------------- COL-06: one load per crawled page


async def test_link_capture_failure_falls_back_to_a_dedicated_load_of_the_page() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), links=("/settings/",)),
            "/settings/": _Document(),
        },
        views={},
    )
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(
            use_headless=True,
            max_depth=1,
            page_timeout=5,
            headless_wait_time=0,
            max_retries=0,
            explore_routes=False,
        )
    )
    browser = _Browser(site)

    async def new_context(**options: Any) -> _Context:
        context = _Context(browser)
        context.page.fail_link_capture = not browser.contexts  # only on the first page load
        browser.contexts.append(context)
        return context

    browser.new_context = new_context
    crawler._collector._browser = browser

    await _drain(crawler.collect(f"{ORIGIN}/", _scope()))

    # The landing page had to be opened a second time to read its links; the linked page
    # was then crawled with a single load.
    assert site.count("/") == 2
    assert site.count("/settings/") == 1
    assert len(browser.contexts) == 3


async def test_links_are_not_read_for_a_page_at_the_depth_limit(monkeypatch) -> None:
    site = _spa(
        documents={"/": _Document(scripts=("/static/main.js",), links=("/settings/",))},
        views={},
    )
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(
            use_headless=True,
            max_depth=0,
            page_timeout=5,
            headless_wait_time=0,
            max_retries=0,
            explore_routes=False,
        )
    )
    browser = _Browser(site)
    crawler._collector._browser = browser
    evaluated: list[str] = []
    original = _Page.evaluate

    async def recording_evaluate(self, script: str, argument: Any = None) -> Any:
        evaluated.append(script)
        return await original(self, script, argument)

    monkeypatch.setattr(_Page, "evaluate", recording_evaluate)

    await _drain(crawler.collect(f"{ORIGIN}/", _scope()))

    # Only the document base is read, for the page's request URLs (F02 §13.2); never its links.
    assert evaluated == [headless_module._DOCUMENT_BASE_SCRIPT]
    assert crawler._collector.capture_page_links is False
    assert site.count("/") == 1 and len(browser.contexts) == 1


async def test_multi_page_crawl_explores_each_declared_route_once() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), links=("/settings/",)),
            "/settings/": _Document(scripts=("/static/main.js",)),
        },
    )
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(
            use_headless=True,
            max_depth=1,
            page_timeout=5,
            headless_wait_time=0,
            max_retries=0,
            max_route_exploration=3,
        )
    )
    browser = _Browser(site)
    crawler._collector._browser = browser
    queued: list[list[str]] = []
    discover = crawler._collector._script_route_candidates

    async def recording_discover(*arguments: Any) -> tuple[list[str], bool]:
        candidates, truncated = await discover(*arguments)
        queued.append(candidates)
        return candidates, truncated

    crawler._collector._script_route_candidates = recording_discover

    await _drain(crawler.collect(f"{ORIGIN}/", _scope()))

    first, second = (context.page for context in browser.contexts)
    # Page one: its link and the first routes of the bundle. Page two loads the same bundle
    # from the replay cache and continues with the route that is still unexplored instead of
    # repeating the others.
    assert first.clicks == ["/settings/"]
    assert first.in_app == [f"{ORIGIN}/admin", f"{ORIGIN}/billing"]
    assert second.in_app == [f"{ORIGIN}/internal/tools"]
    assert site.count("/static/main.js") == 1
    # Routes that were opened already do not even take a candidate slot on the next page.
    assert queued == [["/admin", "/billing", "/internal/tools"], [], ["/internal/tools"], []]


async def test_route_opened_from_an_earlier_page_is_not_opened_again() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), links=("/", "/settings/", "/admin")),
            "/settings/": _Document(
                scripts=("/static/main.js",), links=("/", "/admin", "/billing", "/settings")
            ),
        },
    )
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(
            use_headless=True,
            max_depth=1,
            page_timeout=5,
            headless_wait_time=0,
            max_retries=0,
        )
    )
    browser = _Browser(site)
    crawler._collector._browser = browser

    refs = await _drain(crawler.collect(f"{ORIGIN}/", _scope()))

    first, second = (context.page for context in browser.contexts[:2])
    # Page one: the link to itself is not an action; the others are opened once. A declared
    # route is reached through a link whenever the page that is showing has one.
    assert first.clicks == ["/settings/", "/admin", "/billing"]
    assert first.in_app == [f"{ORIGIN}/internal/tools"]
    # Page two links to the start page, to itself and to routes that were opened from page
    # one: nothing is left to do, and nothing is requested twice.
    assert second.clicks == [] and second.in_app == []
    assert len(browser.contexts) == 3  # /, /settings/ and /admin are the crawled pages
    assert {"/static/admin.chunk.js", "/static/billing.chunk.js"} <= _paths(refs)
    assert site.count("/static/admin.chunk.js") == 1
    assert not [event for event in crawler._collector.cap_events if "route" in event["code"]]


async def _drain(iterator: Any) -> list[Any]:
    return [item async for item in iterator]


# ------------------------------------------------------ runtime evidence of an explored route


def test_answered_request_round_trips_through_the_resume_state_without_being_rejected() -> None:
    # Route exploration makes the application call its API: such a request is dispatched by
    # the interception handler and then answered. Its checkpoint record must be accepted by
    # the collector's own loader and by the orchestrator, not flagged as malformed telemetry.
    identity = ("GET", f"{ORIGIN}/api/v1/admin/users")
    collector = HeadlessCollector(CrawlerConfig())
    collector._record_request_fact(identity, "request_dispatched")
    collector._record_request_fact(identity, "response_success")
    blocked = ("POST", f"{ORIGIN}/api/v1/billing/charge")
    collector._record_request_fact(blocked, "state_change_blocked")

    state = collector.export_resume_state()

    payload = state["runtime_observation"]
    assert payload["observed_requests"] == [
        {"method": "GET", "url": identity[1], "evidence": ["response_success"]}
    ]
    assert {
        (record["method"], record["url"]): record["evidence"]
        for record in payload["request_evidence"]
    } == {
        identity: ["request_dispatched", "response_success"],
        blocked: ["state_change_blocked"],
    }
    restored = HeadlessCollector(CrawlerConfig())
    restored.load_resume_state(state)
    assert restored._runtime_observation_invalid is False
    assert restored.runtime_request_evidence == collector.runtime_request_evidence
    assert restored.export_resume_state()["runtime_observation"] == payload
    decoded = Orchestrator(Config())._decode_runtime_checkpoint_payload(payload)
    assert decoded.invalid is False and decoded.overflow is False


async def test_explored_routes_leave_valid_runtime_evidence() -> None:
    collector, _, _ = _collector(_spa())

    await _collect(collector)

    payload = collector.export_resume_state()["runtime_observation"]
    assert payload["invalid"] is False
    assert [(item["method"], item["evidence"]) for item in payload["observed_requests"]] == [
        ("GET", ["response_success"])
    ]
    assert Orchestrator(Config())._decode_runtime_checkpoint_payload(payload).invalid is False


async def test_exhausted_budget_does_not_report_routes_that_were_opened_earlier() -> None:
    site = _spa(
        documents={"/": _Document(scripts=("/static/main.js",), links=("/admin", "/billing"))},
    )
    collector, browser, _ = _collector(site, max_route_exploration=1)
    collector._opened_route_keys.add(f"{ORIGIN}/billing")  # opened from an earlier page

    await _collect(collector)

    # The budget is used up by /admin. Of what is left, /billing is no loss (it was opened
    # before); only the declared route that nobody opened is reported.
    assert browser.page.clicks == ["/admin"] and browser.page.in_app == []
    assert [
        (event["code"], event["discovered"], event["retained"], event["dropped"])
        for event in collector.cap_events
    ] == [("headless_route_exploration_limit", 3, 1, 1)]


async def test_failure_while_deriving_declared_routes_keeps_links_and_scripts(monkeypatch) -> None:
    def broken(*_arguments: Any) -> str | None:
        raise RuntimeError("unexpected link shape")

    monkeypatch.setattr(headless_module, "_route_mount_from_links", broken)
    site = _spa(
        documents={"/": _Document(scripts=("/static/main.js",), links=("/admin",))},
    )
    collector, browser, _ = _collector(site)

    refs = await _collect(collector)

    # No declared route is opened, but the page's own link still is and nothing is lost.
    assert browser.page.clicks == ["/admin"] and browser.page.in_app == []
    assert _paths(refs) == {"/static/main.js", "/static/admin.chunk.js"}
    assert collector.cap_events == []
