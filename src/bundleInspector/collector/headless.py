"""
Headless browser-based JS collector.

Uses Playwright to render pages and capture network requests.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import logging
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from heapq import heappush, heapreplace
from inspect import isawaitable
from typing import Any, Literal, TypedDict
from urllib.parse import urlunsplit

from bs4 import BeautifulSoup

from bundleInspector.collector.base import BaseCollector
from bundleInspector.collector.scope import ScopePolicy, is_js_url, normalize_url
from bundleInspector.config import AuthConfig, CrawlerConfig
from bundleInspector.core.completeness_limits import (
    MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS,
    MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS,
)
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.rate_limiter import RateLimiter
from bundleInspector.core.runtime_observation import (
    HTTP_REQUEST_EVIDENCE,
    HTTP_RESPONSE_EVIDENCE,
    RUNTIME_EVIDENCE_VERSION,
    WEBSOCKET_EVIDENCE,
    canonical_runtime_url_identity,
    is_ijson_string,
    join_evidence_facts,
    normalize_evidence_facts,
    runtime_evidence_order_key,
)
from bundleInspector.core.safe_http import normalized_origin
from bundleInspector.core.safe_socks import ValidatingSocksProxy
from bundleInspector.core.security import is_url_safe
from bundleInspector.core.url_utils import safe_urlparse as urlparse
from bundleInspector.storage.models import (
    AssetProvenance,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
)

logger = logging.getLogger(__name__)

_RUNTIME_RESUME_KEY = "runtime_observation"
_RUNTIME_RESUME_VERSION = RUNTIME_EVIDENCE_VERSION
_MAX_RESUME_RUNTIME_REQUESTS = MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS
_MAX_RESUME_RUNTIME_WEBSOCKETS = MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS
_MAX_RESUME_RUNTIME_URL_LENGTH = 8192
_MAX_RESUME_HTTP_METHOD_LENGTH = 32
_REFERENCE_RESUME_VERSION = 3
_LEGACY_RAW_REFERENCE_RESUME_VERSION = 2
_REFERENCE_RESUME_VERSION_KEY = "reference_resume_version"
_COLLECTED_REF_KEYS_KEY = "collected_js_ref_keys"
_MAX_RESUME_REFERENCE_FIELD_LENGTH = 8192
ReferenceBodyKind = Literal["captured_bytes", "inline_utf8"]
ReferenceBodySink = Callable[
    [bytes, str, ReferenceBodyKind],
    Awaitable[JSReferenceBodyRef],
]
_HTTP_METHOD_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)


class _ReverseOrder:
    """Heap wrapper whose root is the greatest retained runtime observation."""

    __slots__ = ("key", "value")

    def __init__(self, value: Any) -> None:
        self.value = value
        self.key = runtime_evidence_order_key(value)

    def __lt__(self, other: _ReverseOrder) -> bool:
        return self.key > other.key


def _retain_bounded_smallest(
    values: set[Any],
    heap: list[_ReverseOrder],
    value: Any,
    limit: int,
) -> bool:
    """Retain the deterministic smallest values and report unique overflow."""
    if value in values:
        return False
    if limit <= 0:
        return True

    wrapped = _ReverseOrder(value)
    if len(values) < limit:
        values.add(value)
        heappush(heap, wrapped)
        return False

    greatest = heap[0].value
    if runtime_evidence_order_key(value) < runtime_evidence_order_key(greatest):
        removed = heapreplace(heap, wrapped).value
        values.remove(removed)
        values.add(value)
    return True


def _decode_link_payload(payload: Any, limit: int) -> tuple[list[str], int]:
    """Decode bounded browser telemetry while accepting legacy list-shaped test doubles."""
    if isinstance(payload, dict):
        raw_links = payload.get("links", [])
        raw_discovered = payload.get("discovered", 0)
    else:
        raw_links = payload
        raw_discovered = len(payload) if isinstance(payload, list) else 0
    links = (
        [item for item in raw_links if isinstance(item, str) and item]
        if isinstance(raw_links, list)
        else []
    )
    try:
        discovered = max(len(links), int(raw_discovered))
    except (TypeError, ValueError):
        discovered = len(links)
    return links[: max(0, limit)], discovered


def _valid_runtime_url(value: Any, *, websocket: bool) -> str | None:
    return canonical_runtime_url_identity(
        value,
        websocket=websocket,
        max_length=_MAX_RESUME_RUNTIME_URL_LENGTH,
    )


def _valid_runtime_method(value: Any) -> str | None:
    if not isinstance(value, str) or not is_ijson_string(
        value, max_length=_MAX_RESUME_HTTP_METHOD_LENGTH
    ):
        return None
    method = value.strip().upper()
    if (
        not method
        or len(method) > _MAX_RESUME_HTTP_METHOD_LENGTH
        or any(char not in _HTTP_METHOD_TOKEN_CHARS for char in method)
    ):
        return None
    return method


def _runtime_resume_payload(
    requests: set[tuple[str, str]],
    websockets: set[str],
    *,
    request_evidence: dict[tuple[str, str], frozenset[str]] | None = None,
    dispatched_requests: set[tuple[str, str]] | None = None,
    websocket_evidence: dict[str, frozenset[str]] | None = None,
    dispatched_websockets: set[str] | None = None,
    blocked_state_change_count: int = 0,
    state_change_attempt_count: int = 0,
    state_change_attempts_dropped: int = 0,
    invalid: bool = False,
    truncated: bool = False,
) -> dict[str, Any]:
    sorted_requests = sorted(requests, key=runtime_evidence_order_key)
    sorted_websockets = sorted(websockets, key=runtime_evidence_order_key)
    sorted_dispatched_requests = sorted(
        dispatched_requests or set(), key=runtime_evidence_order_key
    )
    sorted_dispatched_websockets = sorted(
        dispatched_websockets or set(), key=runtime_evidence_order_key
    )
    return {
        "version": _RUNTIME_RESUME_VERSION,
        "observed_requests": [
            {
                "method": method,
                "url": request_url,
                "evidence": sorted(
                    (request_evidence or {}).get(
                        (method, request_url), frozenset({"response_unknown"})
                    )
                ),
            }
            for method, request_url in sorted_requests[:_MAX_RESUME_RUNTIME_REQUESTS]
            if _valid_runtime_method(method) is not None
            and _valid_runtime_url(request_url, websocket=False) is not None
        ],
        "request_evidence": [
            {
                "method": method,
                "url": request_url,
                "evidence": sorted(facts),
            }
            for (method, request_url), facts in sorted(
                (request_evidence or {}).items(),
                key=lambda item: runtime_evidence_order_key(item[0]),
            )[:_MAX_RESUME_RUNTIME_REQUESTS]
        ],
        "dispatched_requests": [
            {"method": method, "url": request_url}
            for method, request_url in sorted_dispatched_requests[
                :_MAX_RESUME_RUNTIME_REQUESTS
            ]
            if _valid_runtime_method(method) is not None
            and _valid_runtime_url(request_url, websocket=False) is not None
        ],
        "observed_websockets": [
            websocket_url
            for websocket_url in sorted_websockets[:_MAX_RESUME_RUNTIME_WEBSOCKETS]
            if _valid_runtime_url(websocket_url, websocket=True) is not None
        ],
        "dispatched_websockets": [
            websocket_url
            for websocket_url in sorted_dispatched_websockets[
                :_MAX_RESUME_RUNTIME_WEBSOCKETS
            ]
            if _valid_runtime_url(websocket_url, websocket=True) is not None
        ],
        "websocket_evidence": [
            {
                "url": websocket_url,
                "evidence": sorted(
                    (websocket_evidence or {}).get(
                        websocket_url, frozenset({"handshake_confirmed"})
                    )
                ),
            }
            for websocket_url in sorted(
                (websocket_evidence or {}), key=runtime_evidence_order_key
            )[:_MAX_RESUME_RUNTIME_WEBSOCKETS]
        ],
        "blocked_state_change_count": max(0, blocked_state_change_count),
        "state_change_attempt_count": max(0, state_change_attempt_count),
        "state_change_attempts_dropped": max(0, state_change_attempts_dropped),
        "invalid": invalid,
        "truncated": truncated or (
            len(sorted_requests) > _MAX_RESUME_RUNTIME_REQUESTS
            or len(sorted_websockets) > _MAX_RESUME_RUNTIME_WEBSOCKETS
            or len(sorted_dispatched_requests) > _MAX_RESUME_RUNTIME_REQUESTS
            or len(sorted_dispatched_websockets) > _MAX_RESUME_RUNTIME_WEBSOCKETS
        ),
    }


def _response_status(response: Any) -> int | None:
    """Return a browser response status without assuming a full Playwright object."""
    if response is None:
        return None
    try:
        return int(response.status)
    except (AttributeError, TypeError, ValueError):
        return None


def _response_evidence(response: Any) -> str:
    """Map a browser response into the closed HTTP evidence lattice."""
    status = _response_status(response)
    if status is None:
        return "response_unknown"
    if 200 <= status <= 299:
        return "response_success"
    if 300 <= status <= 399:
        return "response_redirect"
    if status in {401, 403}:
        return "response_auth"
    if status in {404, 410}:
        return "response_absent"
    if 400 <= status <= 499:
        return "response_client_error"
    if 500 <= status <= 599:
        return "response_server_error"
    return "response_unknown"


def _reference_content_identity(ref: JSReference) -> str:
    if ref.body_ref is not None:
        kind = (
            "captured"
            if ref.body_ref.kind == "captured_bytes"
            else "inline"
        )
        return f"{kind}:{ref.body_ref.sha256}"
    if ref.captured_content is not None:
        return f"captured:{hashlib.sha256(ref.captured_content).hexdigest()}"
    if ref.inline_content is not None:
        return f"inline:{hashlib.sha256(ref.inline_content.encode('utf-8')).hexdigest()}"
    return "bodyless"


def _reference_variant_identity(ref: JSReference) -> tuple[str, str]:
    return (
        DedupCache.resource_url_identity(ref.url),
        _reference_content_identity(ref),
    )


def _reference_resume_identity(ref: JSReference) -> str:
    fields = (
        *_reference_variant_identity(ref),
        ref.initiator,
        ref.load_context,
        ref.method.value,
    )
    digest = hashlib.sha256()
    for field_value in fields:
        encoded = field_value.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return f"v2:{digest.hexdigest()}"


def _serialize_provenance(item: AssetProvenance) -> dict[str, str]:
    return {
        "url": item.url,
        "initiator": item.initiator,
        "load_context": item.load_context,
        "method": item.method.value,
    }


def _deserialize_provenance(payload: Any) -> AssetProvenance | None:
    if not isinstance(payload, dict):
        return None
    url = payload.get("url")
    if (
        not isinstance(url, str)
        or not url.strip()
        or len(url.strip()) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or urlparse(url.strip()).scheme not in {"http", "https"}
    ):
        return None
    method_value = payload.get("method", LoadMethod.SCRIPT_TAG.value)
    try:
        method = LoadMethod(method_value)
    except (TypeError, ValueError):
        return None
    initiator = payload.get("initiator", "")
    load_context = payload.get("load_context", "")
    if (
        not isinstance(initiator, str)
        or not isinstance(load_context, str)
        or len(initiator) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or len(load_context) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
    ):
        return None
    return AssetProvenance(
        url=url.strip(),
        initiator=initiator,
        load_context=load_context,
        method=method,
    )


def _primary_provenance(ref: JSReference) -> AssetProvenance:
    return AssetProvenance(
        url=ref.url,
        initiator=ref.initiator,
        load_context=ref.load_context,
        method=ref.method,
    )


def _merge_reference_provenance(target: JSReference, source: JSReference) -> bool:
    existing = {
        (
            item.url,
            item.initiator,
            item.load_context,
            item.method.value,
        )
        for item in [_primary_provenance(target), *target.provenance]
    }
    changed = False
    for item in [_primary_provenance(source), *source.provenance]:
        key = (item.url, item.initiator, item.load_context, item.method.value)
        if key in existing:
            continue
        target.provenance.append(item)
        existing.add(key)
        changed = True
    target.provenance.sort(
        key=lambda item: (
            item.url,
            item.initiator,
            item.load_context,
            item.method.value,
        )
    )
    return changed


class _RequestPolicyBlock(Exception):
    """Expected browser request rejection with a telemetry-safe reason."""


try:
    from playwright._impl._api_structures import SetCookieParam
    from playwright.async_api import (
        Browser,
        BrowserContext,
        Page,
        Playwright,
        Request,
        Response,
        Route,
        StorageState,
        WebSocket,
        async_playwright,
    )
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


def _serialize_reference(ref: JSReference) -> dict[str, Any]:
    """Serialize a discovered JS reference into resume-friendly state."""
    payload: dict[str, Any] = {"url": ref.url}
    if ref.initiator:
        payload["initiator"] = ref.initiator
    if ref.load_context:
        payload["load_context"] = ref.load_context
    if ref.method != LoadMethod.SCRIPT_TAG:
        payload["method"] = ref.method.value
    if ref.headers:
        payload["headers"] = dict(ref.headers)
    if ref.captured_content is not None:
        payload["captured_content"] = base64.b64encode(ref.captured_content).decode("ascii")
        payload["captured_status_code"] = ref.captured_status_code
    if ref.body_ref is not None:
        payload["body_ref"] = ref.body_ref.model_dump(mode="json")
        payload["captured_status_code"] = ref.captured_status_code
    if ref.provenance:
        payload["provenance"] = [
            _serialize_provenance(item)
            for item in ref.provenance
        ]
    return payload


def _deserialize_reference(payload: Any) -> JSReference | None:
    """Restore a serialized JS reference from resume state."""
    if not isinstance(payload, dict):
        return None
    url = payload.get("url")
    if (
        not isinstance(url, str)
        or not url.strip()
        or len(url.strip()) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or urlparse(url.strip()).scheme not in {"http", "https"}
    ):
        return None
    method_value = payload.get("method", LoadMethod.SCRIPT_TAG.value)
    try:
        method = LoadMethod(method_value)
    except ValueError:
        method = LoadMethod.SCRIPT_TAG
    headers = payload.get("headers")
    captured_content: bytes | None = None
    encoded_content = payload.get("captured_content")
    if isinstance(encoded_content, str):
        try:
            captured_content = base64.b64decode(encoded_content, validate=True)
        except ValueError:
            captured_content = None
    body_ref_payload = payload.get("body_ref")
    body_ref: JSReferenceBodyRef | None = None
    if body_ref_payload is not None:
        try:
            body_ref = JSReferenceBodyRef.model_validate(body_ref_payload)
        except (TypeError, ValueError):
            return None
        if captured_content is not None:
            return None
    try:
        captured_status_code = int(payload.get("captured_status_code", 200))
    except (TypeError, ValueError):
        captured_status_code = 200
    provenance_payload = payload.get("provenance", [])
    provenance = (
        [
            item
            for item in (
                _deserialize_provenance(candidate)
                for candidate in provenance_payload
            )
            if item is not None
        ]
        if isinstance(provenance_payload, list)
        else []
    )
    return JSReference(
        url=url.strip(),
        initiator=payload.get("initiator", "") if isinstance(payload.get("initiator"), str) else "",
        load_context=payload.get("load_context", "") if isinstance(payload.get("load_context"), str) else "",
        method=method,
        headers=dict(headers) if isinstance(headers, dict) else {},
        captured_content=captured_content,
        captured_status_code=captured_status_code,
        body_ref=body_ref,
        provenance=provenance,
    )


_RouteTaskGroupState = Literal["open", "closing", "closed"]


def _is_expected_browser_close_exception(exc: BaseException) -> bool:
    """Recognize Playwright's stable already-closed/settled failure shapes."""
    if isinstance(exc, asyncio.CancelledError):
        return True
    if type(exc).__name__.lower() == "targetclosederror":
        return True
    message = str(exc).lower()
    return any(
        marker in message
        for marker in (
            "target page, context or browser has been closed",
            "target closed",
            "page has been closed",
            "page closed",
            "context has been closed",
            "context closed",
            "browser has been closed",
            "route is already handled",
            "route already handled",
        )
    )


@dataclass(frozen=True, slots=True)
class _RouteTaskGroupSnapshot:
    """Raw-free route ownership state suitable for lifecycle assertions."""

    state: _RouteTaskGroupState
    admitted: int
    late_admitted: int
    late_rejected: int
    completed: int
    cancelled: int
    expected_close_exceptions: int
    unexpected_exceptions: int
    pending: int


class _RouteTaskGroup:
    """Own every asynchronous route callback for one browser context."""

    def __init__(self) -> None:
        self._state: _RouteTaskGroupState = "open"
        self._tasks: set[asyncio.Task[Any]] = set()
        self._admitted = 0
        self._late_admitted = 0
        self._late_rejected = 0
        self._completed = 0
        self._cancelled = 0
        self._expected_close_exceptions = 0
        self._unexpected_exceptions = 0

    @property
    def snapshot(self) -> _RouteTaskGroupSnapshot:
        return _RouteTaskGroupSnapshot(
            state=self._state,
            admitted=self._admitted,
            late_admitted=self._late_admitted,
            late_rejected=self._late_rejected,
            completed=self._completed,
            cancelled=self._cancelled,
            expected_close_exceptions=self._expected_close_exceptions,
            unexpected_exceptions=self._unexpected_exceptions,
            pending=len(self._tasks),
        )

    def admit(self, task: asyncio.Task[Any]) -> bool:
        """Register before the callback's first await; False means settle-only work."""
        if self._state == "closed":
            self._late_rejected += 1
            return False
        if task not in self._tasks:
            self._tasks.add(task)
            task.add_done_callback(self._consume_terminal_exception)
            if self._state == "open":
                self._admitted += 1
            else:
                self._late_admitted += 1
        return self._state == "open"

    def complete(
        self,
        task: asyncio.Task[Any],
        *,
        cancelled: bool = False,
        exception: BaseException | None = None,
    ) -> None:
        if task not in self._tasks:
            return
        self._tasks.discard(task)
        if cancelled:
            self._cancelled += 1
        else:
            self._completed += 1
        if exception is not None:
            if _is_expected_browser_close_exception(exception):
                self._expected_close_exceptions += 1
            else:
                self._unexpected_exceptions += 1

    def note_expected_close_exception(self) -> None:
        self._expected_close_exceptions += 1

    def note_unexpected_exception(self) -> None:
        self._unexpected_exceptions += 1

    def seal(self) -> None:
        if self._state == "open":
            self._state = "closing"

    def pending_tasks(self) -> tuple[asyncio.Task[Any], ...]:
        return tuple(self._tasks)

    def cancel_remaining(self) -> tuple[asyncio.Task[Any], ...]:
        pending = self.pending_tasks()
        for task in pending:
            if not task.done():
                task.cancel()
        return pending

    async def drain_until(self, deadline: float) -> bool:
        """Drain current and close-race admissions against one monotonic deadline."""
        loop = asyncio.get_running_loop()
        empty_turns = 0
        while loop.time() < deadline:
            pending = self.pending_tasks()
            if not pending:
                empty_turns += 1
                if empty_turns >= 2:
                    return True
                await asyncio.sleep(0)
                continue
            empty_turns = 0
            _done, still_pending = await asyncio.wait(
                pending,
                timeout=max(0.0, deadline - loop.time()),
            )
            if still_pending:
                return False
        return not self._tasks

    def mark_closed(self) -> None:
        self._state = "closed"

    def _consume_terminal_exception(self, task: asyncio.Task[Any]) -> None:
        """Consume terminal exceptions even when Playwright does not await its callback."""
        if task in self._tasks:
            if task.cancelled():
                self.complete(task, cancelled=True)
            else:
                self.complete(task, exception=task.exception())
        try:
            if not task.cancelled():
                task.exception()
        except asyncio.CancelledError:
            return


class _HeadlessCleanupFailure(TypedDict):
    """Allowlisted cleanup failure without URL, request, or exception material."""

    code: Literal["headless_context_cleanup_deadline"]
    reason: Literal["headless context cleanup deadline exceeded"]
    retryable: Literal[True]
    phase: str
    route_group_state: _RouteTaskGroupState
    admitted_tasks: int
    completed_tasks: int
    cancelled_tasks: int
    pending_tasks: int


@dataclass(slots=True)
class _ContextLease:
    """Retain every handle needed to close one context exactly once."""

    context: BrowserContext
    route_group: _RouteTaskGroup = field(default_factory=_RouteTaskGroup)
    route_handler: Callable[[Route, Request], Awaitable[None]] | None = None
    pages: list[Page] = field(default_factory=list)
    page_listeners: list[tuple[Page, str, Callable[..., Any]]] = field(
        default_factory=list
    )
    close_task: asyncio.Task[None] | None = None


class HeadlessCollector(BaseCollector):
    """
    Collect JS references using headless browser.

    This is Tier B collection - captures dynamically loaded JS
    through actual browser rendering.
    """

    name = "headless"
    _INTERACTIVE_SELECTORS = [
        'button:not([disabled])',
        '[role="tab"]',
        '[role="button"]',
        '.nav-link',
        '.tab',
    ]
    # Non-idempotent HTTP methods that mutate server state. Requests using these that are
    # induced by interactive clicking are blocked (or confirmed) so a scan never changes the
    # target's state.
    _MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
    _LOCAL_SCHEMES = frozenset({"about", "blob", "data"})
    _MAX_BLOCKED_REQUESTS = 100
    _MAX_STATE_CHANGE_ATTEMPTS = 100
    _MAX_RUNTIME_PROGRESS_NOTIFICATIONS = 64

    def __init__(
        self,
        crawler_config: CrawlerConfig,
        auth_config: AuthConfig | None = None,
        *,
        allow_private_ips: bool = False,
        rate_limiter: RateLimiter | None = None,
        body_sink: ReferenceBodySink | None = None,
    ) -> None:
        if not PLAYWRIGHT_AVAILABLE:
            raise ImportError(
                "Playwright is required for headless collection. "
                "Install with: pip install playwright && playwright install chromium"
            )

        self.config = crawler_config
        self.auth = auth_config or AuthConfig()
        self.allow_private_ips = allow_private_ips
        self.rate_limiter = rate_limiter
        self._body_sink = body_sink
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._socks_proxy: ValidatingSocksProxy | None = None
        self._proxy_lock = asyncio.Lock()
        self._request_semaphore = asyncio.Semaphore(max(1, self.config.max_concurrent))
        self._body_capture_semaphore = asyncio.Semaphore(max(1, self.config.max_concurrent))
        self._response_body_queue: asyncio.Queue[
            tuple[Response, JSReference]
        ] = asyncio.Queue(maxsize=max(1, self.config.max_js_files))
        self._response_body_capture_discovered = 0
        self._response_body_capture_admitted = 0
        self._response_body_capture_dropped = 0
        self._response_body_cap_reported_discovered = 0
        self._response_body_cap_reported_admitted = 0
        self._response_body_cap_reported_dropped = 0
        self._response_body_first_dropped_url = ""
        self.on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None
        self._discovered_refs: list[JSReference] = []
        self._discovered_ref_index: int = 0
        self._discovered_refs_complete: bool = False
        self._discovered_ref_keys: set[str] = set()
        self._discovered_variant_indexes: dict[tuple[str, str], int] = {}
        self._route_links: list[str] = []
        self._route_index: int = 0
        self._route_links_complete: bool = False
        self._route_current_url: str = ""
        self._route_return_pending: bool = False
        self._route_explored_count: int = 0
        self._interactive_selector_index: int = 0
        self._interactive_element_index: int = 0
        self._interactive_pending_selector_index: int | None = None
        self._interactive_pending_element_index: int | None = None
        self._interactive_complete: bool = False
        self._browser_storage_state: StorageState | None = None
        self._current_page_url: str = ""
        self._active_context: BrowserContext | None = None
        self._active_page: Page | None = None
        self._context_leases: dict[int, _ContextLease] = {}
        self._closed_context_ids: set[int] = set()
        self._last_route_task_group_snapshot = _RouteTaskGroupSnapshot(
            state="closed",
            admitted=0,
            late_admitted=0,
            late_rejected=0,
            completed=0,
            cancelled=0,
            expected_close_exceptions=0,
            unexpected_exceptions=0,
            pending=0,
        )
        self._cleanup_failures: list[_HeadlessCleanupFailure] = []
        self._resume_loaded: bool = False
        self._collection_finished: bool = False
        self._progress_tasks: set[asyncio.Task[None]] = set()
        self._response_body_tasks: set[asyncio.Task[None]] = set()
        self._response_body_expected_cancellations: set[asyncio.Task[None]] = set()
        self._response_body_failure: BaseException | None = None
        self._logged_progress_task_ids: set[int] = set()
        self._progress_failure: BaseException | None = None
        self._ref_progress_event_count = 0
        self._ref_progress_dirty = False
        self._ref_progress_scheduled = False
        # enh2: URLs the running app actually requested (xhr/fetch), as (METHOD, url).
        # Accumulates for the collector's lifetime -- deliberately NOT cleared by
        # reset_resume_state so observations survive per-page route exploration.
        self._runtime_request_keys: set[tuple[str, str]] = set()
        self._runtime_request_heap: list[_ReverseOrder] = []
        self._request_evidence: dict[tuple[str, str], frozenset[str]] = {}
        # WebSocket request, handshake, frame, and error facts share one bounded keyspace.
        self._websocket_keys: set[str] = set()
        self._websocket_heap: list[_ReverseOrder] = []
        self._websocket_evidence: dict[str, frozenset[str]] = {}
        self._runtime_observation_invalid = False
        self._runtime_observation_truncated = False
        # Safety: while True, state-changing requests induced by interactive clicking are
        # intercepted at the network layer. Confirmation handler (if set) is asked before
        # allowing one; otherwise it is blocked. _blocked_state_changes records what was stopped.
        self._suppress_mutations: bool = False
        self._state_change_attempts: list[dict[str, Any]] = []
        self._state_change_attempt_count = 0
        self._state_change_attempts_dropped = 0
        self._blocked_state_change_count = 0
        self._blocked_requests: list[dict[str, Any]] = []
        self._blocked_request_count = 0
        self._blocked_requests_dropped = 0
        self._terminal_navigation_block: str | None = None
        self._runtime_progress_dirty = False
        self._runtime_progress_scheduled = False
        self._runtime_progress_notifications = 0
        self.on_state_change_attempt: (
            Callable[[dict[str, Any]], Awaitable[bool] | bool] | None
        ) = None

    @property
    def route_task_group_snapshot(self) -> _RouteTaskGroupSnapshot:
        """Expose only counters/state, never route, request, or URL material."""
        if self._context_leases:
            lease = next(reversed(self._context_leases.values()))
            return lease.route_group.snapshot
        return self._last_route_task_group_snapshot

    @property
    def active_context_lease_count(self) -> int:
        return len(self._context_leases)

    @property
    def cleanup_failures(self) -> tuple[_HeadlessCleanupFailure, ...]:
        return tuple(failure.copy() for failure in self._cleanup_failures)

    def _ensure_context_lease(self, context: BrowserContext) -> _ContextLease:
        context_id = id(context)
        lease = self._context_leases.get(context_id)
        if lease is not None:
            return lease
        self._closed_context_ids.discard(context_id)
        lease = _ContextLease(context=context)
        self._context_leases[context_id] = lease
        self._last_route_task_group_snapshot = lease.route_group.snapshot
        return lease

    def _track_context_page(self, context: BrowserContext, page: Page) -> None:
        """Retain an explicitly owned page until its context close completes."""
        lease = self._ensure_context_lease(context)
        if all(candidate is not page for candidate in lease.pages):
            lease.pages.append(page)

    def _listen_on_context_page(
        self,
        context: BrowserContext,
        page: Page,
        event: str,
        handler: Callable[..., Any],
    ) -> None:
        """Attach a listener while retaining the exact callback needed by page.off."""
        on = getattr(page, "on", None)
        if not callable(on):
            return
        on(event, handler)
        lease = self._ensure_context_lease(context)
        lease.page_listeners.append((page, event, handler))

    @staticmethod
    async def _await_cleanup_result(
        result: Any,
        *,
        deadline: float,
        max_wait: float | None = None,
    ) -> None:
        if not isawaitable(result):
            return
        loop = asyncio.get_running_loop()
        remaining = max(0.0, deadline - loop.time())
        if max_wait is not None:
            remaining = min(remaining, max(0.0, max_wait))
        if remaining <= 0:
            close = getattr(result, "close", None)
            if callable(close):
                close()
            raise asyncio.TimeoutError
        await asyncio.wait_for(result, timeout=remaining)

    def _record_cleanup_deadline_failure(self, group: _RouteTaskGroup) -> None:
        snapshot = group.snapshot
        failure: _HeadlessCleanupFailure = {
            "code": "headless_context_cleanup_deadline",
            "reason": "headless context cleanup deadline exceeded",
            "retryable": True,
            "phase": self.name,
            "route_group_state": snapshot.state,
            "admitted_tasks": snapshot.admitted + snapshot.late_admitted,
            "completed_tasks": snapshot.completed,
            "cancelled_tasks": snapshot.cancelled,
            "pending_tasks": snapshot.pending,
        }
        if failure not in self._cleanup_failures:
            self._cleanup_failures.append(failure)
        self._record_retryable_failure("", failure["reason"])

    @staticmethod
    def _remember_cleanup_exception(
        group: _RouteTaskGroup,
        current: BaseException | None,
        exc: BaseException,
    ) -> BaseException | None:
        if _is_expected_browser_close_exception(exc):
            group.note_expected_close_exception()
            return current
        group.note_unexpected_exception()
        return current if current is not None else exc

    async def _close_context_lease(self, lease: _ContextLease) -> None:
        """Close one context in a fixed order against one monotonic deadline."""
        group = lease.route_group
        group.seal()
        loop = asyncio.get_running_loop()
        cleanup_timeout = self._response_body_drain_timeout()
        deadline = loop.time() + cleanup_timeout
        step_wait = max(0.001, cleanup_timeout / 8.0)
        deadline_failed = False
        first_unexpected: BaseException | None = None

        for page, event, handler in list(lease.page_listeners):
            off = getattr(page, "off", None)
            if not callable(off):
                continue
            try:
                await self._await_cleanup_result(
                    off(event, handler),
                    deadline=deadline,
                    max_wait=step_wait,
                )
            except asyncio.TimeoutError:
                deadline_failed = deadline_failed or loop.time() >= deadline
            except BaseException as exc:
                first_unexpected = self._remember_cleanup_exception(
                    group,
                    first_unexpected,
                    exc,
                )

        unroute_all = getattr(lease.context, "unroute_all", None)
        exact_unroute_needed = not callable(unroute_all)
        if callable(unroute_all):
            try:
                result = unroute_all(behavior="wait")
            except TypeError:
                exact_unroute_needed = True
            except BaseException as exc:
                first_unexpected = self._remember_cleanup_exception(
                    group,
                    first_unexpected,
                    exc,
                )
            else:
                try:
                    await self._await_cleanup_result(
                        result,
                        deadline=deadline,
                        max_wait=max(step_wait, cleanup_timeout / 4.0),
                    )
                except asyncio.TimeoutError:
                    exact_unroute_needed = True
                    deadline_failed = deadline_failed or loop.time() >= deadline
                except BaseException as exc:
                    first_unexpected = self._remember_cleanup_exception(
                        group,
                        first_unexpected,
                        exc,
                    )

        unroute = getattr(lease.context, "unroute", None)
        if exact_unroute_needed and callable(unroute) and lease.route_handler is not None:
            try:
                await self._await_cleanup_result(
                    unroute("**/*", lease.route_handler),
                    deadline=deadline,
                    max_wait=step_wait,
                )
            except asyncio.TimeoutError:
                deadline_failed = deadline_failed or loop.time() >= deadline
            except BaseException as exc:
                first_unexpected = self._remember_cleanup_exception(
                    group,
                    first_unexpected,
                    exc,
                )

        route_drain_deadline = min(
            deadline,
            loop.time() + max(step_wait, cleanup_timeout * 0.4),
        )
        drained = await group.drain_until(route_drain_deadline)
        if not drained:
            pending = group.cancel_remaining()
            if pending:
                try:
                    await self._await_cleanup_result(
                        asyncio.gather(*pending, return_exceptions=True),
                        deadline=deadline,
                        max_wait=max(step_wait, cleanup_timeout * 0.15),
                    )
                except asyncio.TimeoutError:
                    deadline_failed = True

        for page in list(lease.pages):
            close_page = getattr(page, "close", None)
            if not callable(close_page):
                continue
            try:
                await self._await_cleanup_result(
                    close_page(),
                    deadline=deadline,
                    max_wait=step_wait,
                )
            except asyncio.TimeoutError:
                deadline_failed = deadline_failed or loop.time() >= deadline
            except BaseException as exc:
                first_unexpected = self._remember_cleanup_exception(
                    group,
                    first_unexpected,
                    exc,
                )

        close_context = getattr(lease.context, "close", None)
        if callable(close_context):
            try:
                await self._await_cleanup_result(
                    close_context(),
                    deadline=deadline,
                )
            except asyncio.TimeoutError:
                deadline_failed = True
            except BaseException as exc:
                first_unexpected = self._remember_cleanup_exception(
                    group,
                    first_unexpected,
                    exc,
                )

        remaining = group.cancel_remaining()
        if remaining:
            try:
                await self._await_cleanup_result(
                    asyncio.gather(*remaining, return_exceptions=True),
                    deadline=deadline,
                )
            except asyncio.TimeoutError:
                deadline_failed = True

        group.mark_closed()
        self._last_route_task_group_snapshot = group.snapshot
        if group.snapshot.unexpected_exceptions:
            self._record_retryable_failure(
                "",
                "headless route or context cleanup failed",
            )
        if deadline_failed or group.snapshot.pending or loop.time() > deadline:
            self._record_cleanup_deadline_failure(group)

        lease.page_listeners.clear()
        lease.pages.clear()
        lease.route_handler = None
        if first_unexpected is not None:
            raise first_unexpected

    async def _close_context(self, context: BrowserContext) -> None:
        """Idempotently retain and shield finite cleanup before surfacing cancellation."""
        context_id = id(context)
        if context_id in self._closed_context_ids:
            return
        lease = self._ensure_context_lease(context)
        if lease.close_task is None:
            close_task = asyncio.create_task(
                self._close_context_lease(lease),
                name="bundleinspector-headless-context-close",
            )
            lease.close_task = close_task

            def _close_done(task: asyncio.Task[None]) -> None:
                try:
                    if not task.cancelled():
                        task.exception()
                except asyncio.CancelledError:
                    pass
                self._last_route_task_group_snapshot = lease.route_group.snapshot
                if self._context_leases.get(context_id) is lease:
                    self._context_leases.pop(context_id, None)
                self._closed_context_ids.add(context_id)

            close_task.add_done_callback(_close_done)

        close_task = lease.close_task
        cancellation_seen = False
        while not close_task.done():
            try:
                await asyncio.shield(close_task)
            except asyncio.CancelledError:
                cancellation_seen = True
            except BaseException:
                break

        close_failure: BaseException | None = None
        if close_task.cancelled():
            cancellation_seen = True
        else:
            close_failure = close_task.exception()
        if cancellation_seen:
            raise asyncio.CancelledError
        if close_failure is not None:
            raise close_failure

    async def _seal_reference_body(self, ref: JSReference) -> JSReference:
        """Persist a browser body before registering or publishing its cursor."""
        if ref.body_ref is not None or self._body_sink is None:
            return ref
        if ref.captured_content is not None:
            content = ref.captured_content
            kind: ReferenceBodyKind = "captured_bytes"
            raw_updates = {"captured_content": None}
        elif ref.inline_content is not None:
            content = ref.inline_content.encode("utf-8")
            kind = "inline_utf8"
            raw_updates = {"inline_content": None}
        else:
            return ref
        descriptor = await self._body_sink(content, ref.url, kind)
        if (
            descriptor.kind != kind
            or descriptor.plaintext_size != len(content)
            or descriptor.sha256 != hashlib.sha256(content).hexdigest()
        ):
            raise ValueError("body sink returned a mismatched headless descriptor")
        return ref.model_copy(
            update={
                **raw_updates,
                "body_ref": descriptor,
            },
            deep=True,
        )

    async def setup(self) -> None:
        """Initialize browser."""
        playwright = await async_playwright().start()
        self._playwright = playwright
        try:
            self._browser = await playwright.chromium.launch(
                headless=True,
            )
        except BaseException:
            # Launch failed (commonly: the browser binary isn't installed). __aenter__ raised,
            # so __aexit__/teardown() will NOT run -- stop the driver we just started here so
            # its subprocess + pipes close WITHIN the running loop. Otherwise they leak and
            # Windows' Proactor loop prints "I/O operation on closed pipe" from transport
            # __del__ at interpreter shutdown.
            try:
                await playwright.stop()
            finally:
                self._playwright = None
            raise

    async def teardown(self) -> None:
        """Close browser."""
        cleanup_failure: BaseException | None = None
        try:
            for lease in list(self._context_leases.values()):
                try:
                    await self._close_context(lease.context)
                except BaseException as exc:
                    if cleanup_failure is None:
                        cleanup_failure = exc
            try:
                if self._browser:
                    await asyncio.wait_for(
                        self._browser.close(),
                        timeout=self._response_body_drain_timeout(),
                    )
            except BaseException as exc:
                if cleanup_failure is None:
                    cleanup_failure = exc
        finally:
            try:
                try:
                    await self._close_socks_proxy()
                except BaseException as exc:
                    if cleanup_failure is None:
                        cleanup_failure = exc
            finally:
                # Always stop the Playwright driver even if browser.close() raised
                # (e.g. the browser already crashed) -- otherwise the driver
                # subprocess leaks.
                try:
                    if self._playwright:
                        try:
                            await asyncio.wait_for(
                                self._playwright.stop(),
                                timeout=self._response_body_drain_timeout(),
                            )
                        except BaseException as exc:
                            if cleanup_failure is None:
                                cleanup_failure = exc
                finally:
                    self._browser = None
                    self._playwright = None
        if cleanup_failure is not None:
            raise cleanup_failure

    async def collect(
        self,
        url: str,
        scope: ScopePolicy,
    ) -> AsyncIterator[JSReference]:
        """
        Collect JS references by rendering page.

        Args:
            url: Page URL to render
            scope: Scope policy

        Yields:
            JSReference for each discovered JS file
        """
        if not self._resume_loaded:
            self.reset_resume_state()
        self._resume_loaded = False
        self._collection_finished = False

        if not self._browser:
            await self.setup()

        # Create browser context with auth
        context = await self._create_context(url, scope)
        self._active_context = context

        try:
            page = await context.new_page()
            self._track_context_page(context, page)
            self._active_page = page

            # Set up response handler
            def response_handler(res: Response) -> None:
                self._on_response(res, url, scope)

            self._listen_on_context_page(
                context,
                page,
                "response",
                response_handler,
            )
            # enh7: capture runtime WebSocket endpoints (pure observation, no state change).
            self._listen_on_context_page(
                context,
                page,
                "websocket",
                self._on_websocket,
            )

            seen_urls: set[str] = set()
            async for ref in self._drain_discovered_refs(scope, seen_urls):
                yield ref

            # Navigate to page. Each configured retry gets both wait strategies; policy blocks are
            # terminal and never retried because no amount of backoff can make them permissible.
            navigation_succeeded = False
            resume_url = self._current_page_url or url
            self._terminal_navigation_block = None
            terminal_http_status: int | None = None
            transient_http_status: int | None = None
            attempts = max(0, self.config.max_retries) + 1
            for attempt in range(attempts):
                try:
                    navigation_response = await page.goto(
                        resume_url,
                        wait_until="networkidle",
                        timeout=int(self.config.page_timeout * 1000),
                    )
                    status = _response_status(navigation_response)
                    if status is not None and self._is_transient_http_status(status):
                        transient_http_status = status
                        if attempt + 1 < attempts:
                            await asyncio.sleep(max(0.0, self.config.retry_delay))
                            continue
                        break
                    if status is not None and status >= 400:
                        terminal_http_status = status
                        self._record_terminal_failure(
                            resume_url,
                            f"HTTP {status}",
                            "headless_navigation_http_terminal",
                            status,
                        )
                        break
                    navigation_succeeded = True
                    break
                except Exception as e:
                    if self._terminal_navigation_block is not None:
                        break
                    logger.debug(
                        f"networkidle timeout for {resume_url}, trying domcontentloaded: {e}"
                    )
                    try:
                        navigation_response = await page.goto(
                            resume_url,
                            wait_until="domcontentloaded",
                            timeout=int(self.config.page_timeout * 1000),
                        )
                        status = _response_status(navigation_response)
                        if status is not None and self._is_transient_http_status(status):
                            transient_http_status = status
                            if attempt + 1 < attempts:
                                await asyncio.sleep(max(0.0, self.config.retry_delay))
                                continue
                            break
                        if status is not None and status >= 400:
                            terminal_http_status = status
                            self._record_terminal_failure(
                                resume_url,
                                f"HTTP {status}",
                                "headless_navigation_http_terminal",
                                status,
                            )
                            break
                        navigation_succeeded = True
                        break
                    except Exception as e2:
                        if self._terminal_navigation_block is not None:
                            break
                        if attempt + 1 >= attempts:
                            logger.warning(f"Failed to navigate to {resume_url}: {e2}")
                        else:
                            await asyncio.sleep(max(0.0, self.config.retry_delay))

            if not navigation_succeeded:
                # A timed-out/aborted navigation may still have delivered executable responses.
                # Preserve that monotonic evidence before surfacing the incomplete navigation.
                await self._wait_for_response_bodies()
                async for ref in self._drain_discovered_refs(scope, seen_urls):
                    yield ref
                if self._terminal_navigation_block is not None:
                    self._record_terminal_failure(
                        resume_url,
                        self._terminal_navigation_block,
                        "navigation_policy_blocked",
                    )
                elif transient_http_status is not None:
                    self._record_retryable_failure(
                        resume_url,
                        f"HTTP {transient_http_status}",
                        transient_http_status,
                    )
                elif terminal_http_status is None:
                    self._record_retryable_failure(resume_url, "navigation failed")
                return

            self._current_page_url = str(getattr(page, "url", "") or resume_url)

            # Wait a bit for late-loading scripts
            await asyncio.sleep(self.config.headless_wait_time)

            # Explore routes if enabled
            if self.config.explore_routes:
                await self._explore_routes(page, url, scope)

            self._discovered_refs_complete = True
            await self._wait_for_response_bodies()
            await self._notify_progress()

            async for ref in self._drain_discovered_refs(scope, seen_urls):
                yield ref

        finally:
            active_failure = sys.exc_info()[1]
            body_failure: BaseException | None = None
            progress_failure: BaseException | None = None
            cleanup_failure: BaseException | None = None
            try:
                try:
                    await self._wait_for_response_bodies()
                except BaseException as exc:
                    body_failure = exc
                try:
                    await self._wait_for_progress_notifications()
                except BaseException as exc:
                    progress_failure = exc
                if self._runtime_progress_dirty and self.on_progress is not None:
                    self._runtime_progress_dirty = False
                    try:
                        await self._notify_progress()
                    except BaseException as exc:
                        if progress_failure is None:
                            progress_failure = exc
            finally:
                self._collection_finished = True
                self.reset_resume_state()
                try:
                    await self._close_context(context)
                except BaseException as exc:
                    cleanup_failure = exc
                finally:
                    self._active_page = None
                    self._active_context = None
            if active_failure is None:
                if body_failure is not None:
                    raise body_failure
                if progress_failure is not None:
                    raise progress_failure
                if cleanup_failure is not None:
                    raise cleanup_failure

    def _record_request_fact(
        self,
        identity: tuple[str, str],
        fact: str,
    ) -> bool:
        if fact not in HTTP_REQUEST_EVIDENCE:
            return False
        previous_greatest = (
            self._runtime_request_heap[0].value
            if len(self._runtime_request_keys) >= _MAX_RESUME_RUNTIME_REQUESTS
            else None
        )
        overflow = _retain_bounded_smallest(
            self._runtime_request_keys,
            self._runtime_request_heap,
            identity,
            _MAX_RESUME_RUNTIME_REQUESTS,
        )
        if overflow:
            self._runtime_observation_truncated = True
        if previous_greatest is not None and previous_greatest not in self._runtime_request_keys:
            self._request_evidence.pop(previous_greatest, None)
        if identity not in self._runtime_request_keys:
            return False
        prior = self._request_evidence.get(identity)
        joined = join_evidence_facts(
            prior,
            (fact,),
            allowed=HTTP_REQUEST_EVIDENCE,
        )
        if joined == prior:
            return False
        self._request_evidence[identity] = joined
        return True

    def _record_websocket_fact(self, identity: str, fact: str) -> bool:
        if fact not in WEBSOCKET_EVIDENCE:
            return False
        previous_greatest = (
            self._websocket_heap[0].value
            if len(self._websocket_keys) >= _MAX_RESUME_RUNTIME_WEBSOCKETS
            else None
        )
        overflow = _retain_bounded_smallest(
            self._websocket_keys,
            self._websocket_heap,
            identity,
            _MAX_RESUME_RUNTIME_WEBSOCKETS,
        )
        if overflow:
            self._runtime_observation_truncated = True
        if previous_greatest is not None and previous_greatest not in self._websocket_keys:
            self._websocket_evidence.pop(previous_greatest, None)
        if identity not in self._websocket_keys:
            return False
        prior = self._websocket_evidence.get(identity)
        joined = join_evidence_facts(
            prior,
            (fact,),
            allowed=WEBSOCKET_EVIDENCE,
        )
        if joined == prior:
            return False
        self._websocket_evidence[identity] = joined
        return True

    def _on_websocket(self, ws: WebSocket) -> None:
        """Track request-sent separately from frame-confirmed WebSocket evidence."""
        if self._collection_finished:
            return
        try:
            websocket_url = _valid_runtime_url(getattr(ws, "url", None), websocket=True)
            if websocket_url is None:
                return
            was_truncated = self._runtime_observation_truncated
            changed = self._record_websocket_fact(websocket_url, "request_sent")

            def _record_frame(fact: str) -> None:
                if self._collection_finished:
                    return
                changed_frame = self._record_websocket_fact(
                    websocket_url, "handshake_confirmed"
                )
                changed_frame = self._record_websocket_fact(
                    websocket_url, fact
                ) or changed_frame
                if changed_frame:
                    self._schedule_runtime_observation_progress()

            def _record_sent(_payload: bytes | str) -> None:
                _record_frame("frame_sent")

            def _record_received(_payload: bytes | str) -> None:
                _record_frame("frame_received")

            def _record_error(_error: str) -> None:
                if not self._collection_finished and self._record_websocket_fact(
                    websocket_url, "socket_error"
                ):
                    self._schedule_runtime_observation_progress()

            ws.on("framesent", _record_sent)
            ws.on("framereceived", _record_received)
            ws.on("socketerror", _record_error)
            if changed or self._runtime_observation_truncated != was_truncated:
                self._schedule_runtime_observation_progress()
        except Exception as e:
            logger.debug(f"websocket evidence capture failed: {e}")

    @property
    def observed_requests(self) -> set[tuple[str, str]]:
        """enh2: (METHOD, url) pairs the running app actually requested via xhr/fetch."""
        return {
            identity
            for identity, facts in self._request_evidence.items()
            if facts & HTTP_RESPONSE_EVIDENCE
        }

    @property
    def observed_request_evidence(
        self,
    ) -> dict[tuple[str, str], frozenset[str]]:
        return {
            identity: facts
            for identity, facts in self._request_evidence.items()
            if facts & HTTP_RESPONSE_EVIDENCE
        }

    @property
    def runtime_request_evidence(
        self,
    ) -> dict[tuple[str, str], frozenset[str]]:
        return dict(self._request_evidence)

    @property
    def dispatched_requests(self) -> set[tuple[str, str]]:
        """XHR/fetch requests handed to the browser stack, whether or not they received a response."""
        return {
            identity
            for identity, facts in self._request_evidence.items()
            if "request_dispatched" in facts
        }

    @property
    def attempted_state_changes(self) -> list[dict[str, Any]]:
        """State-changing UI requests considered by the confirmation guard."""
        return [dict(item) for item in self._state_change_attempts]

    @property
    def blocked_state_changes(self) -> list[dict[str, Any]]:
        return [dict(item) for item in self._state_change_attempts if not item["allowed"]]

    @property
    def _blocked_state_changes(self) -> list[dict[str, Any]]:
        """Compatibility view backed by the single state-change journal."""
        return self.blocked_state_changes

    @property
    def state_change_attempt_count(self) -> int:
        return self._state_change_attempt_count

    @property
    def state_change_attempts_dropped(self) -> int:
        return self._state_change_attempts_dropped

    @property
    def blocked_state_change_count(self) -> int:
        return self._blocked_state_change_count

    @property
    def observed_websockets(self) -> set[str]:
        """enh7: WebSocket URLs the running app opened at runtime."""
        return {
            identity
            for identity, facts in self._websocket_evidence.items()
            if "handshake_confirmed" in facts
        }

    @property
    def dispatched_websockets(self) -> set[str]:
        return {
            identity
            for identity, facts in self._websocket_evidence.items()
            if "request_sent" in facts
        }

    @property
    def websocket_evidence(self) -> dict[str, frozenset[str]]:
        return dict(self._websocket_evidence)

    def reset_resume_state(self) -> None:
        """Reset in-flight route exploration resume state."""
        self._discovered_refs = []
        self._discovered_ref_index = 0
        self._discovered_refs_complete = False
        self._discovered_ref_keys = set()
        self._discovered_variant_indexes = {}
        self._route_links = []
        self._route_index = 0
        self._route_links_complete = False
        self._route_current_url = ""
        self._route_return_pending = False
        self._route_explored_count = 0
        self._interactive_selector_index = 0
        self._interactive_element_index = 0
        self._interactive_pending_selector_index = None
        self._interactive_pending_element_index = None
        self._interactive_complete = False
        self._browser_storage_state = None
        self._current_page_url = ""
        self._progress_failure = None
        self._logged_progress_task_ids.clear()
        self._ref_progress_event_count = 0
        self._ref_progress_dirty = False
        self._ref_progress_scheduled = False
        self._response_body_queue = asyncio.Queue(
            maxsize=max(1, self.config.max_js_files)
        )
        self._response_body_capture_discovered = 0
        self._response_body_capture_admitted = 0
        self._response_body_capture_dropped = 0
        self._response_body_cap_reported_discovered = 0
        self._response_body_cap_reported_admitted = 0
        self._response_body_cap_reported_dropped = 0
        self._response_body_first_dropped_url = ""
        self._response_body_expected_cancellations.clear()

    def _response_body_capture_timeout(self) -> float:
        """Return the finite deadline for one browser body capture and seal."""
        return max(0.1, float(self.config.request_timeout))

    def _response_body_drain_timeout(self) -> float:
        """Return a fixed global deadline for body drain and browser cleanup."""
        return max(
            self._response_body_capture_timeout(),
            float(self.config.page_timeout),
        )

    def _start_response_body_workers(self) -> None:
        """Run a fixed number of workers over the bounded response-body queue."""
        self._response_body_tasks = {
            task
            for task in self._response_body_tasks
            if not task.done()
        }
        target = min(
            max(1, self.config.max_concurrent),
            self._response_body_queue.qsize(),
        )
        while len(self._response_body_tasks) < target:
            task = asyncio.create_task(self._response_body_worker())
            self._response_body_tasks.add(task)
            task.add_done_callback(self._on_response_body_task_done)

    async def _response_body_worker(self) -> None:
        """Capture and seal queued bodies without allocating one task per response."""
        while not self._response_body_queue.empty():
            response, ref = await self._response_body_queue.get()
            try:
                await asyncio.wait_for(
                    self._capture_and_register_response(response, ref),
                    timeout=self._response_body_capture_timeout(),
                )
            except asyncio.TimeoutError:
                self._record_retryable_failure(
                    ref.url,
                    "browser response body capture timed out",
                )
            except asyncio.CancelledError:
                task = asyncio.current_task()
                if task in self._response_body_expected_cancellations:
                    self._record_retryable_failure(
                        ref.url,
                        "browser response body capture timed out",
                    )
                raise
            except BaseException as exc:
                if self._response_body_failure is None:
                    self._response_body_failure = exc
            finally:
                self._response_body_queue.task_done()

    async def _cancel_response_body_workers(self) -> None:
        """Cancel timed-out workers and account for every body not yet captured."""
        pending = [task for task in self._response_body_tasks if not task.done()]
        self._response_body_expected_cancellations.update(pending)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._response_body_tasks.difference_update(pending)

        while True:
            try:
                _response, ref = self._response_body_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            try:
                self._record_retryable_failure(
                    ref.url,
                    "browser response body capture timed out",
                )
            finally:
                self._response_body_queue.task_done()

    def _flush_response_body_admission_cap(self) -> None:
        dropped = (
            self._response_body_capture_dropped
            - self._response_body_cap_reported_dropped
        )
        if dropped <= 0:
            return
        discovered = (
            self._response_body_capture_discovered
            - self._response_body_cap_reported_discovered
        )
        admitted = (
            self._response_body_capture_admitted
            - self._response_body_cap_reported_admitted
        )
        cap_url = self._response_body_first_dropped_url
        self._record_cap_event(
            code="headless_response_body_admission_cap",
            url=cap_url,
            discovered=discovered,
            retained=admitted,
            dropped=dropped,
            resumable=False,
            unit=cap_url,
        )
        self._response_body_cap_reported_discovered = (
            self._response_body_capture_discovered
        )
        self._response_body_cap_reported_admitted = (
            self._response_body_capture_admitted
        )
        self._response_body_cap_reported_dropped = (
            self._response_body_capture_dropped
        )

    async def _wait_for_response_bodies(self) -> None:
        """Drain bounded browser-body workers before publishing reference cursors."""
        failure = self._response_body_failure
        self._response_body_failure = None
        if not self._response_body_queue.empty():
            self._start_response_body_workers()
        try:
            await asyncio.wait_for(
                self._response_body_queue.join(),
                timeout=self._response_body_drain_timeout(),
            )
        except asyncio.TimeoutError:
            logger.warning("timed out draining browser response bodies")
            await self._cancel_response_body_workers()
        while self._response_body_tasks:
            pending = list(self._response_body_tasks)
            results = await asyncio.gather(*pending, return_exceptions=True)
            self._response_body_tasks.difference_update(pending)
            for result in results:
                if failure is None and isinstance(result, BaseException):
                    failure = result
            if failure is None and self._response_body_failure is not None:
                failure = self._response_body_failure
            self._response_body_failure = None
        if failure is None and self._response_body_failure is not None:
            failure = self._response_body_failure
        self._response_body_failure = None
        self._flush_response_body_admission_cap()
        if failure is not None:
            raise failure

    def load_resume_state(self, state: dict[str, Any]) -> None:
        """Load persisted route-exploration progress for a partial headless page."""
        self.reset_resume_state()
        if not isinstance(state, dict):
            self._resume_loaded = True
            return

        raw_resume_version = state.get(_REFERENCE_RESUME_VERSION_KEY)
        known_resume_version = raw_resume_version == _REFERENCE_RESUME_VERSION
        legacy_raw_resume_version = (
            raw_resume_version == _LEGACY_RAW_REFERENCE_RESUME_VERSION
        )
        resume_frontier_is_trusted = (
            known_resume_version
            or legacy_raw_resume_version
            or raw_resume_version is None
        )
        if raw_resume_version is not None and not resume_frontier_is_trusted:
            self._record_retryable_failure(
                "",
                "unsupported headless reference resume version",
            )
            self._resume_loaded = True
            return
        raw_discovered_refs = state.get("discovered_refs", [])
        try:
            raw_ref_index = max(0, int(state.get("next_ref_index", 0)))
        except (TypeError, ValueError):
            raw_ref_index = 0
        restored_ref_index = 0
        invalid_body_descriptor = False
        if (
            resume_frontier_is_trusted
            and isinstance(raw_discovered_refs, list)
        ):
            for position, item in enumerate(raw_discovered_refs):
                ref = _deserialize_reference(item)
                if ref is None:
                    if (
                        isinstance(item, dict)
                        and item.get("body_ref") is not None
                    ):
                        invalid_url = item.get("url")
                        self._record_retryable_failure(
                            (
                                invalid_url
                                if isinstance(invalid_url, str)
                                and len(invalid_url)
                                <= _MAX_RESUME_REFERENCE_FIELD_LENGTH
                                else ""
                            ),
                            (
                                "invalid headless reference body descriptor "
                                "requires live replay"
                            ),
                        )
                        invalid_body_descriptor = True
                        break
                    continue
                if (
                    ref.method == LoadMethod.NETWORK_CAPTURE
                    and ref.captured_content is None
                    and ref.body_ref is None
                ):
                    self._record_retryable_failure(
                        ref.url,
                        "legacy bodyless browser response requires headless replay",
                    )
                    continue
                self._discovered_refs.append(ref)
                if position < raw_ref_index:
                    restored_ref_index += 1
        self._discovered_ref_keys = {
            _reference_resume_identity(ref)
            for ref in self._discovered_refs
        }
        self._discovered_variant_indexes = {}
        for index, ref in enumerate(self._discovered_refs):
            self._discovered_variant_indexes.setdefault(
                _reference_variant_identity(ref),
                index,
            )
        self._discovered_ref_index = (
            min(restored_ref_index, len(self._discovered_refs))
            if resume_frontier_is_trusted
            else 0
        )
        self._discovered_refs_complete = (
            bool(state.get("refs_complete"))
            and resume_frontier_is_trusted
            and not invalid_body_descriptor
        )

        self._route_links = [
            link.strip()
            for link in state.get("route_links", [])
            if isinstance(link, str)
            and link.strip()
            and len(link.strip()) <= _MAX_RESUME_RUNTIME_URL_LENGTH
        ][:50]
        try:
            self._route_index = max(0, int(state.get("next_route_index", 0)))
        except (TypeError, ValueError):
            self._route_index = 0
        self._route_index = min(self._route_index, len(self._route_links))
        self._route_current_url = (
            state.get("current_route_url", "").strip()
            if isinstance(state.get("current_route_url"), str)
            and len(state.get("current_route_url", "").strip())
            <= _MAX_RESUME_RUNTIME_URL_LENGTH
            else ""
        )
        self._route_return_pending = bool(state.get("route_return_pending")) and bool(self._route_current_url)
        self._route_links_complete = (
            bool(state.get("route_links_complete"))
            or bool(self._route_links)
            or self._route_index > 0
        )
        raw_explored_count = state.get("route_explored_count")
        if raw_explored_count is None:
            # Legacy checkpoints did not distinguish skipped candidates from actual route actions.
            # Conservatively charge every advanced candidate (plus an in-flight action) so a resume
            # can never exceed the configured global-per-page exploration budget.
            raw_explored_count = self._route_index + int(self._route_return_pending)
        try:
            explored_count = max(0, int(raw_explored_count))
        except (TypeError, ValueError):
            explored_count = self._route_index + int(self._route_return_pending)
        explored_count = max(explored_count, int(self._route_return_pending))
        self._route_explored_count = min(
            explored_count,
            max(0, self.config.max_route_exploration),
        )
        try:
            self._interactive_selector_index = max(0, int(state.get("interactive_selector_index", 0)))
        except (TypeError, ValueError):
            self._interactive_selector_index = 0
        try:
            self._interactive_element_index = max(0, int(state.get("interactive_element_index", 0)))
        except (TypeError, ValueError):
            self._interactive_element_index = 0
        pending_selector_index = state.get("interactive_pending_selector_index")
        if pending_selector_index is None:
            self._interactive_pending_selector_index = None
        else:
            try:
                self._interactive_pending_selector_index = max(0, int(pending_selector_index))
            except (TypeError, ValueError):
                self._interactive_pending_selector_index = None
        pending_element_index = state.get("interactive_pending_element_index")
        if pending_element_index is None:
            self._interactive_pending_element_index = None
        else:
            try:
                self._interactive_pending_element_index = max(0, int(pending_element_index))
            except (TypeError, ValueError):
                self._interactive_pending_element_index = None
        self._interactive_complete = bool(state.get("interactive_complete"))
        # Browser cookies and local/session storage values are credentials, not resumable progress.
        # Older checkpoints may contain a plaintext `browser_storage_state`; deliberately ignore it
        # so loading and re-exporting a legacy file cannot perpetuate that secret-bearing contract.
        self._current_page_url = (
            state.get("current_page_url", "").strip()
            if isinstance(state.get("current_page_url"), str)
            and len(state.get("current_page_url", "").strip())
            <= _MAX_RESUME_RUNTIME_URL_LENGTH
            else ""
        )
        self._load_runtime_observation_payload(state.get(_RUNTIME_RESUME_KEY))
        self._resume_loaded = True

    def export_resume_state(self) -> dict[str, Any]:
        """Export in-flight route-exploration progress for resume checkpoints."""
        state: dict[str, Any] = {
            _REFERENCE_RESUME_VERSION_KEY: _REFERENCE_RESUME_VERSION,
        }
        if self._discovered_refs or self._discovered_ref_index or self._discovered_refs_complete:
            state["discovered_refs"] = [
                _serialize_reference(ref)
                for ref in self._discovered_refs
            ]
            state["next_ref_index"] = self._discovered_ref_index
            state["refs_complete"] = self._discovered_refs_complete
        if (
            self._route_links
            or self._route_index
            or self._route_links_complete
            or self._route_current_url
            or self._route_return_pending
        ):
            state["route_links"] = list(self._route_links)
            state["next_route_index"] = self._route_index
            state["route_links_complete"] = self._route_links_complete
            state["route_explored_count"] = self._route_explored_count
            if self._route_current_url:
                state["current_route_url"] = self._route_current_url
            if self._route_return_pending:
                state["route_return_pending"] = True
        if (
            self._interactive_selector_index
            or self._interactive_element_index
            or self._interactive_pending_selector_index is not None
            or self._interactive_pending_element_index is not None
            or self._interactive_complete
        ):
            state["interactive_selector_index"] = self._interactive_selector_index
            state["interactive_element_index"] = self._interactive_element_index
            if self._interactive_pending_selector_index is not None:
                state["interactive_pending_selector_index"] = self._interactive_pending_selector_index
            if self._interactive_pending_element_index is not None:
                state["interactive_pending_element_index"] = self._interactive_pending_element_index
            state["interactive_complete"] = self._interactive_complete
        if self._browser_storage_state:
            state["browser_storage_state_redacted"] = self._storage_state_summary(
                self._browser_storage_state
            )
        if self._current_page_url:
            state["current_page_url"] = self._current_page_url
        if (
            self._request_evidence
            or self._websocket_evidence
            or self._state_change_attempt_count
            or self._runtime_observation_invalid
            or self._runtime_observation_truncated
        ):
            state[_RUNTIME_RESUME_KEY] = _runtime_resume_payload(
                self.observed_requests,
                self.observed_websockets,
                request_evidence=self._request_evidence,
                dispatched_requests=self.dispatched_requests,
                websocket_evidence=self._websocket_evidence,
                dispatched_websockets=self.dispatched_websockets,
                blocked_state_change_count=self._blocked_state_change_count,
                state_change_attempt_count=self._state_change_attempt_count,
                state_change_attempts_dropped=self._state_change_attempts_dropped,
                invalid=self._runtime_observation_invalid,
                truncated=self._runtime_observation_truncated,
            )
        return state

    def _load_runtime_observation_payload(self, payload: Any) -> None:
        """Restore bounded v2 evidence; migrate v1 positives without trusting absence."""
        if payload is None:
            return
        if not isinstance(payload, dict):
            self._runtime_observation_invalid = True
            return
        version = payload.get("version")
        legacy_v1 = isinstance(version, int) and not isinstance(version, bool) and version == 1
        if not legacy_v1 and version != _RUNTIME_RESUME_VERSION:
            self._runtime_observation_invalid = True
            return
        raw_invalid = payload.get("invalid", False)
        if legacy_v1:
            self._runtime_observation_invalid = True
        elif not isinstance(raw_invalid, bool):
            self._runtime_observation_invalid = True
        elif raw_invalid:
            self._runtime_observation_invalid = True
        raw_truncated = payload.get("truncated", False)
        if not isinstance(raw_truncated, bool):
            self._runtime_observation_invalid = True
        elif raw_truncated:
            self._runtime_observation_truncated = True

        def _bounded_records(raw: Any, limit: int) -> Iterator[Any]:
            if not isinstance(raw, (list, tuple)):
                if raw is not None:
                    self._runtime_observation_invalid = True
                return
            try:
                for index, item in enumerate(raw):
                    if index >= limit:
                        self._runtime_observation_truncated = True
                        break
                    yield item
            except Exception:
                self._runtime_observation_invalid = True

        def _request_identity(raw: Any) -> tuple[tuple[str, str] | None, Any]:
            if type(raw) is dict:
                raw_method, raw_url = raw.get("method"), raw.get("url")
                raw_facts = raw.get("evidence")
            elif type(raw) in (list, tuple):
                if len(raw) != 2:
                    return None, None
                raw_method, raw_url = raw[0], raw[1]
                raw_facts = None
            else:
                return None, None
            method = _valid_runtime_method(raw_method)
            request_url = _valid_runtime_url(raw_url, websocket=False)
            return (
                ((method, request_url) if method is not None and request_url is not None else None),
                raw_facts,
            )

        evidence_records = payload.get("request_evidence") if not legacy_v1 else None
        if evidence_records is not None:
            for raw in _bounded_records(evidence_records, _MAX_RESUME_RUNTIME_REQUESTS):
                identity, raw_facts = _request_identity(raw)
                facts = normalize_evidence_facts(
                    raw_facts,
                    allowed=HTTP_REQUEST_EVIDENCE,
                )
                if identity is None or facts is None:
                    self._runtime_observation_invalid = True
                    continue
                for fact in facts:
                    self._record_request_fact(identity, fact)

        raw_requests = payload.get("observed_requests", [])
        for raw in _bounded_records(raw_requests, _MAX_RESUME_RUNTIME_REQUESTS):
            identity, raw_facts = _request_identity(raw)
            if identity is None:
                self._runtime_observation_invalid = True
                continue
            if (
                not legacy_v1
                and raw_facts is None
                and self._request_evidence.get(identity, frozenset())
                & HTTP_RESPONSE_EVIDENCE
            ):
                continue
            facts = None if legacy_v1 else normalize_evidence_facts(
                raw_facts,
                allowed=HTTP_RESPONSE_EVIDENCE,
            )
            if facts is None:
                facts = frozenset({"response_unknown"})
                self._runtime_observation_invalid = True
            for fact in facts:
                self._record_request_fact(identity, fact)
        if not legacy_v1:
            for raw in _bounded_records(
                payload.get("dispatched_requests", []),
                _MAX_RESUME_RUNTIME_REQUESTS,
            ):
                identity, _ = _request_identity(raw)
                if identity is None:
                    self._runtime_observation_invalid = True
                    continue
                self._record_request_fact(identity, "request_dispatched")

        websocket_records = payload.get("websocket_evidence") if not legacy_v1 else None
        if websocket_records is not None:
            for raw in _bounded_records(
                websocket_records, _MAX_RESUME_RUNTIME_WEBSOCKETS
            ):
                if type(raw) is not dict:
                    self._runtime_observation_invalid = True
                    continue
                websocket_url = _valid_runtime_url(raw.get("url"), websocket=True)
                facts = normalize_evidence_facts(
                    raw.get("evidence"), allowed=WEBSOCKET_EVIDENCE
                )
                if websocket_url is None or facts is None:
                    self._runtime_observation_invalid = True
                    continue
                for fact in facts:
                    self._record_websocket_fact(websocket_url, fact)

        for raw_url in _bounded_records(
            payload.get("observed_websockets", []),
            _MAX_RESUME_RUNTIME_WEBSOCKETS,
        ):
            websocket_url = _valid_runtime_url(raw_url, websocket=True)
            if websocket_url is None:
                self._runtime_observation_invalid = True
                continue
            self._record_websocket_fact(websocket_url, "request_sent")
            if not legacy_v1:
                self._record_websocket_fact(websocket_url, "handshake_confirmed")
        if not legacy_v1:
            for raw_url in _bounded_records(
                payload.get("dispatched_websockets", []),
                _MAX_RESUME_RUNTIME_WEBSOCKETS,
            ):
                websocket_url = _valid_runtime_url(raw_url, websocket=True)
                if websocket_url is None:
                    self._runtime_observation_invalid = True
                    continue
                self._record_websocket_fact(websocket_url, "request_sent")

        for field_name, attribute in (
            ("state_change_attempt_count", "_state_change_attempt_count"),
            ("state_change_attempts_dropped", "_state_change_attempts_dropped"),
            ("blocked_state_change_count", "_blocked_state_change_count"),
        ):
            raw_count = payload.get(field_name, 0)
            if (
                isinstance(raw_count, bool)
                or not isinstance(raw_count, int)
                or raw_count < 0
                or raw_count > (1 << 53) - 1
            ):
                self._runtime_observation_invalid = True
                continue
            setattr(self, attribute, max(getattr(self, attribute), raw_count))

    async def _notify_progress(self) -> None:
        """Publish route-exploration progress when a callback is configured."""
        if self._collection_finished:
            return
        await self._capture_runtime_state()
        if self._collection_finished:
            return
        if not self.on_progress:
            return
        result = self.on_progress(self.export_resume_state())
        if isawaitable(result):
            await result

    async def _capture_runtime_state(self) -> None:
        """Capture page progress and keep browser credentials in memory only."""
        if self._active_page is not None:
            page_url = str(getattr(self._active_page, "url", "") or "").strip()
            if page_url:
                self._current_page_url = page_url
        if self._active_context is not None and hasattr(self._active_context, "storage_state"):
            try:
                storage_state = await self._active_context.storage_state()
            except Exception as e:
                logger.debug(f"Failed to snapshot browser storage state: {e}")
            else:
                if isinstance(storage_state, dict):
                    self._browser_storage_state = storage_state

    @staticmethod
    def _storage_state_summary(storage_state: StorageState) -> dict[str, Any]:
        """Describe omitted browser state without exposing names, origins, or values."""
        cookies = storage_state.get("cookies")
        origins = storage_state.get("origins")
        cookie_count = len(cookies) if isinstance(cookies, list) else 0
        origin_count = len(origins) if isinstance(origins, list) else 0
        local_storage_entry_count = 0
        if isinstance(origins, list):
            for origin in origins:
                if not isinstance(origin, dict):
                    continue
                entries = origin.get("localStorage")
                if isinstance(entries, list):
                    local_storage_entry_count += len(entries)
        return {
            "persisted": False,
            "cookie_count": cookie_count,
            "origin_count": origin_count,
            "local_storage_entry_count": local_storage_entry_count,
        }

    @property
    def blocked_requests(self) -> list[dict[str, Any]]:
        """Return bounded, credential-free telemetry for browser requests blocked by policy."""
        return [dict(item) for item in self._blocked_requests]

    @property
    def blocked_request_count(self) -> int:
        """Return the total number of blocked browser requests, including telemetry overflow."""
        return self._blocked_request_count

    @property
    def blocked_requests_dropped(self) -> int:
        """Return the number of blocked requests omitted from the bounded telemetry list."""
        return self._blocked_requests_dropped

    @staticmethod
    def _origin_url(origin: tuple[str, str, int]) -> str:
        scheme, host, port = origin
        try:
            is_ipv6 = ipaddress.ip_address(host).version == 6
        except ValueError:
            is_ipv6 = False
        authority = f"[{host}]" if is_ipv6 else host
        default_port = 443 if scheme == "https" else 80
        if port != default_port:
            authority = f"{authority}:{port}"
        return f"{scheme}://{authority}/"

    @staticmethod
    def _mapped_network_url(url: str) -> str | None:
        """Map WebSocket schemes to their HTTP equivalents for shared SSRF/origin policy."""
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        mapped_scheme = {"http": "http", "https": "https", "ws": "http", "wss": "https"}.get(
            scheme
        )
        if mapped_scheme is None or not parsed.netloc:
            return None
        return urlunsplit((mapped_scheme, parsed.netloc, parsed.path, parsed.query, ""))

    @staticmethod
    def _redirect_hops(request: Request, limit: int) -> int:
        """Count a Playwright redirect chain with cycle and traversal bounds."""
        current = getattr(request, "redirected_from", None)
        seen: set[int] = set()
        hops = 0
        traversal_limit = max(0, limit) + 1
        while current is not None:
            marker = id(current)
            if marker in seen:
                raise ValueError("cyclic redirect chain")
            seen.add(marker)
            hops += 1
            if hops > traversal_limit:
                return hops
            current = getattr(current, "redirected_from", None)
        return hops

    @staticmethod
    def _telemetry_url(url: str) -> str:
        """Project a URL without userinfo, query, or fragment into bounded telemetry."""
        mapped = HeadlessCollector._mapped_network_url(url)
        if mapped is None:
            scheme = (urlparse(url).scheme or "invalid").lower()
            return f"{scheme}:<redacted>"
        origin = normalized_origin(mapped)
        if origin is None:
            return "invalid:<redacted>"
        return HeadlessCollector._origin_url(origin).rstrip("/")

    def _record_blocked_request(self, request: Request, reason: str) -> None:
        resource_type = str(getattr(request, "resource_type", "") or "")
        if resource_type in {"xhr", "fetch"}:
            method = _valid_runtime_method(getattr(request, "method", None))
            request_url = _valid_runtime_url(
                getattr(request, "url", None), websocket=False
            )
            if method is not None and request_url is not None:
                was_truncated = self._runtime_observation_truncated
                changed = self._record_request_fact(
                    (method, request_url), "request_blocked"
                )
                if changed or self._runtime_observation_truncated != was_truncated:
                    self._schedule_runtime_observation_progress()
        self._blocked_request_count += 1
        if len(self._blocked_requests) >= self._MAX_BLOCKED_REQUESTS:
            self._blocked_requests_dropped += 1
            return
        self._blocked_requests.append({
            "method": str(getattr(request, "method", "") or "").upper()[:16],
            "resource_type": resource_type[:32],
            "url": self._telemetry_url(str(getattr(request, "url", "") or "")),
            "reason": reason[:160],
        })

    async def _ensure_socks_proxy(self) -> ValidatingSocksProxy:
        async with self._proxy_lock:
            if self._socks_proxy is not None:
                return self._socks_proxy
            proxy = ValidatingSocksProxy(
                allow_private_ips=self.allow_private_ips,
                connect_timeout=max(0.1, self.config.request_timeout),
                max_clients=self.config.max_concurrent,
            )
            try:
                await proxy.start()
            except BaseException:
                try:
                    await proxy.close()
                except Exception:
                    logger.debug("Failed to close an unstarted SOCKS proxy", exc_info=True)
                raise
            self._socks_proxy = proxy
            return proxy

    async def _close_socks_proxy(self) -> None:
        async with self._proxy_lock:
            proxy = self._socks_proxy
            self._socks_proxy = None
            if proxy is not None:
                await proxy.close()

    async def _create_context(
        self,
        target_url: str,
        scope: ScopePolicy,
    ) -> BrowserContext:
        """Create a TLS-verifying, DNS-pinned browser context with exact-origin auth."""
        # Fresh page: start with the mutation guard DISARMED so this page's initial load renders
        # normally; _explore_routes re-arms it and deliberately leaves it armed for the rest of the
        # page's lifetime to catch click-scheduled deferred mutations.
        self._suppress_mutations = False
        browser = self._browser
        if browser is None:
            raise RuntimeError("Headless browser is not initialized")
        target_origin = normalized_origin(target_url)
        if target_origin is None:
            raise ValueError("headless target must be an absolute HTTP(S) origin")
        proxy = await self._ensure_socks_proxy()
        context_options: dict[str, Any] = {
            "user_agent": self.config.user_agent,
            "viewport": {"width": 1920, "height": 1080},
            "ignore_https_errors": False,
            # Playwright routes do not see requests intercepted by service workers.
            "service_workers": "block",
            "proxy": {"server": proxy.url, "bypass": "<-loopback>"},
        }
        if self._browser_storage_state is not None:
            context_options["storage_state"] = self._browser_storage_state
        try:
            context = await browser.new_context(**context_options)
        except BaseException:
            try:
                await self._close_socks_proxy()
            except Exception:
                logger.debug("Failed to close SOCKS proxy after context failure", exc_info=True)
            raise
        lease = self._ensure_context_lease(context)

        configured_auth_headers = self.auth.get_auth_headers()
        auth_by_lower: dict[str, tuple[str, str]] = {}
        for name, value in configured_auth_headers.items():
            lowered = name.lower()
            if lowered not in {"host", "content-length", "transfer-encoding", "cookie"}:
                auth_by_lower[lowered] = (name, value)
        configured_header_names = {
            name.lower()
            for name in configured_auth_headers
        }
        guard_state_changes = bool(self.config.block_state_changing_requests)

        def _is_main_document_request(request: Request) -> bool:
            if str(getattr(request, "resource_type", "")) != "document":
                return False
            navigation_marker = getattr(request, "is_navigation_request", None)
            try:
                if callable(navigation_marker) and not navigation_marker():
                    return False
                frame = getattr(request, "frame", None)
                return frame is None or getattr(frame, "parent_frame", None) is None
            except Exception:
                return False

        async def _abort_route(route: Route) -> None:
            try:
                await route.abort()
            except asyncio.CancelledError:
                raise
            except Exception:
                # The page/context may close after the policy decision but before
                # Playwright settles the route. There is no live route left to abort.
                return

        async def _route_handler_impl(route: Route, request: Request) -> None:
            request_url = str(getattr(request, "url", "") or "")
            request_headers = {
                name: value
                for name, value in dict(getattr(request, "headers", {}) or {}).items()
                if name.lower() not in configured_header_names
            }
            scheme = (urlparse(request_url).scheme or "").lower()
            if scheme in self._LOCAL_SCHEMES:
                await route.continue_(headers=request_headers)
                return
            mapped_url = self._mapped_network_url(request_url)
            if mapped_url is None:
                self._record_blocked_request(request, "unsupported network scheme")
                await _abort_route(route)
                return
            try:
                redirect_hops = self._redirect_hops(request, self.config.max_redirects)
                if redirect_hops and not self.config.follow_redirects:
                    raise _RequestPolicyBlock("redirects are disabled")
                if redirect_hops > self.config.max_redirects:
                    raise _RequestPolicyBlock("redirect limit exceeded")
                is_safe, _ = is_url_safe(
                    mapped_url,
                    resolve_dns=False,
                    allow_private_ips=self.allow_private_ips,
                )
                if not is_safe:
                    raise _RequestPolicyBlock("SSRF policy rejected request")
                if not scope.is_allowed(mapped_url):
                    raise _RequestPolicyBlock("URL is outside configured scope")
            except asyncio.CancelledError:
                raise
            except _RequestPolicyBlock as exc:
                self._record_blocked_request(request, str(exc))
                if _is_main_document_request(request):
                    self._terminal_navigation_block = str(exc)
                await _abort_route(route)
                return
            except Exception as exc:
                self._record_blocked_request(
                    request,
                    f"request validation failed: {type(exc).__name__}",
                )
                await _abort_route(route)
                return

            if (
                guard_state_changes
                and self._suppress_mutations
                and request.method.upper() in self._MUTATING_HTTP_METHODS
                and not await self._confirm_state_change(request)
            ):
                await _abort_route(route)
                return

            if normalized_origin(mapped_url) == target_origin:
                for _, (name, value) in auth_by_lower.items():
                    request_headers[name] = value
            continue_attempted = False
            try:
                async with self._request_semaphore:
                    if self.rate_limiter is not None:
                        await self.rate_limiter.acquire(mapped_url)
                    continue_attempted = True
                    await route.continue_(headers=request_headers)
                if str(getattr(request, "resource_type", "")) in {"xhr", "fetch"}:
                    method = _valid_runtime_method(getattr(request, "method", None))
                    dispatched_url = _valid_runtime_url(request_url, websocket=False)
                    if method is not None and dispatched_url is not None:
                        was_truncated = self._runtime_observation_truncated
                        changed = self._record_request_fact(
                            (method, dispatched_url), "request_dispatched"
                        )
                        if changed or self._runtime_observation_truncated != was_truncated:
                            self._schedule_runtime_observation_progress()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._record_blocked_request(
                    request,
                    f"request dispatch failed: {type(exc).__name__}",
                )
                if not continue_attempted:
                    await _abort_route(route)

        async def _route_handler(route: Route, request: Request) -> None:
            task = asyncio.current_task()
            if task is None:
                await _abort_route(route)
                return
            normal_admission = lease.route_group.admit(task)
            cancelled = False
            failure: BaseException | None = None
            try:
                if not normal_admission:
                    await _abort_route(route)
                    return
                await _route_handler_impl(route, request)
            except asyncio.CancelledError as exc:
                cancelled = True
                failure = exc
                if lease.route_group.snapshot.state == "open":
                    raise
            except BaseException as exc:
                failure = exc
                if not _is_expected_browser_close_exception(exc):
                    raise
            finally:
                lease.route_group.complete(
                    task,
                    cancelled=cancelled,
                    exception=failure,
                )

        try:
            if self.auth.cookies:
                cookie_url = self._origin_url(target_origin)
                cookies: list[SetCookieParam] = [
                    {
                        "name": name,
                        "value": value,
                        "url": cookie_url,
                        "secure": target_origin[0] == "https",
                    }
                    for name, value in self.auth.cookies.items()
                ]
                await context.add_cookies(cookies)
            lease.route_handler = _route_handler
            await context.route("**/*", _route_handler)
        except BaseException:
            try:
                await self._close_context(context)
            finally:
                await self._close_socks_proxy()
            raise
        return context

    async def _confirm_state_change(self, request: Request) -> bool:
        """Decide whether a state-changing request induced by UI driving may proceed.

        Default is to BLOCK (return False) so the scanner never mutates the target. If an
        ``on_state_change_attempt`` handler is set it is asked to confirm (pause-and-ask), and the
        request proceeds only if the handler approves. An attempted-but-blocked request is safety
        telemetry, not evidence that the endpoint was dispatched or reached.
        """
        method = request.method.upper()
        url = request.url
        transient_info = {
            "method": method,
            "url": url,
            "resource_type": getattr(request, "resource_type", ""),
        }
        allowed = False
        handler = self.on_state_change_attempt
        if handler is not None:
            try:
                result = handler(transient_info)
                if isawaitable(result):
                    result = await result
                allowed = bool(result)
            except Exception as e:
                logger.debug(f"state-change confirm handler error: {e}")
                allowed = False
        safe_method = _valid_runtime_method(method) or "UNKNOWN"
        safe_url = _valid_runtime_url(url, websocket=False) or self._telemetry_url(url)
        persisted = {
            "method": safe_method,
            "url": safe_url,
            "resource_type": str(getattr(request, "resource_type", "") or "")[:32],
            "allowed": allowed,
        }
        self._state_change_attempt_count += 1
        if len(self._state_change_attempts) < self._MAX_STATE_CHANGE_ATTEMPTS:
            self._state_change_attempts.append(persisted)
        else:
            self._state_change_attempts_dropped += 1
        if not allowed:
            self._blocked_state_change_count += 1
            if safe_method != "UNKNOWN" and safe_url.startswith(("http://", "https://")):
                self._record_request_fact(
                    (safe_method, safe_url), "state_change_blocked"
                )
            logger.info(
                "Blocked state-changing request during UI exploration: %s %s",
                safe_method,
                safe_url,
            )
        self._schedule_runtime_observation_progress()
        return allowed

    def _on_response(
        self,
        response: Response,
        initiator_url: str,
        scope: ScopePolicy,
    ) -> None:
        """Handle incoming response."""
        if self._collection_finished:
            return
        url = response.url

        # enh2: record API calls the running app actually made (dormant-endpoint baseline).
        # Capture xhr/fetch regardless of JS content-type or scope; the dormancy diff does
        # its own host scoping. Best-effort -- never let capture break collection.
        try:
            request = response.request
            if request.resource_type in ("xhr", "fetch"):
                method = _valid_runtime_method(getattr(request, "method", None))
                request_url = _valid_runtime_url(url, websocket=False)
                if method is not None and request_url is not None:
                    was_truncated = self._runtime_observation_truncated
                    changed = self._record_request_fact(
                        (method, request_url), _response_evidence(response)
                    )
                    if changed or self._runtime_observation_truncated != was_truncated:
                        self._schedule_runtime_observation_progress()
        except Exception as e:
            logger.debug(f"observed-request capture failed: {e}")

        # Check if it's a JS response
        content_type = response.headers.get("content-type", "")
        # Honor the browser's own classification: a resource the engine fetched AS a <script>
        # (resource_type == "script") is executable JS even when the URL is extensionless and the
        # content-type is generic (text/plain, application/octet-stream). Best-effort read.
        try:
            resource_type = response.request.resource_type
        except Exception:
            resource_type = ""
        is_js = (
            "javascript" in content_type.lower() or
            "ecmascript" in content_type.lower() or
            resource_type == "script" or
            is_js_url(url)
        )

        if not is_js:
            return

        if not scope.is_allowed(url):
            return

        # Get initiator info from request
        request = response.request
        # Request.frame RAISES for a service-worker / pre-navigation request that has no frame
        # (real Playwright: "Service Worker requests do not have an associated frame."). Honoring
        # resource_type==script above widened which such requests reach here, so guard the access
        # (mirrors the resource_type read) -- a sync page.on("response") handler must not throw.
        try:
            frame = request.frame
        except Exception:
            frame = None
        initiator = initiator_url
        load_context = initiator_url

        if frame:
            try:
                load_context = frame.url
            except Exception as e:
                logger.debug(f"Failed to get frame URL: {e}")

        normalized_url = normalize_url(url)
        if not normalized_url:
            return
        ref = JSReference(
            url=normalized_url,
            initiator=initiator,
            load_context=load_context,
            method=LoadMethod.NETWORK_CAPTURE,
            headers=dict(response.headers),
        )
        body_method = getattr(response, "body", None)
        if callable(body_method):
            self._response_body_capture_discovered += 1
            if (
                self._response_body_capture_admitted
                >= self.config.max_js_files
                or self._response_body_queue.full()
            ):
                self._response_body_capture_dropped += 1
                if not self._response_body_first_dropped_url:
                    self._response_body_first_dropped_url = ref.url
                return
            self._response_body_queue.put_nowait((response, ref))
            self._response_body_capture_admitted += 1
            self._start_response_body_workers()
            return
        self._register_discovered_ref(ref)

    def _on_response_body_task_done(self, task: asyncio.Task[None]) -> None:
        """Retain the first hard body-capture failure until the collector observes it."""
        self._response_body_tasks.discard(task)
        failure: BaseException | None = None
        if task.cancelled():
            if task in self._response_body_expected_cancellations:
                self._response_body_expected_cancellations.discard(task)
                return
            try:
                task.exception()
            except BaseException as exc:
                failure = exc
        else:
            failure = task.exception()
        if failure is not None and self._response_body_failure is None:
            self._response_body_failure = failure

    def _register_discovered_ref(self, ref: JSReference) -> bool:
        ref_key = _reference_resume_identity(ref)
        if ref_key in self._discovered_ref_keys:
            return False
        self._discovered_ref_keys.add(ref_key)
        variant_key = _reference_variant_identity(ref)
        existing_index = self._discovered_variant_indexes.get(variant_key)
        if existing_index is not None:
            changed = _merge_reference_provenance(
                self._discovered_refs[existing_index],
                ref,
            )
            if changed:
                self._schedule_progress_notification()
            return changed
        self._discovered_variant_indexes[variant_key] = len(self._discovered_refs)
        self._discovered_refs.append(ref)
        self._schedule_progress_notification()
        return True

    async def _capture_and_register_response(
        self,
        response: Response,
        ref: JSReference,
    ) -> None:
        if await self._capture_response_body(response, ref):
            ref = await self._seal_reference_body(ref)
            self._register_discovered_ref(ref)

    async def _capture_response_body(
        self,
        response: Response,
        ref: JSReference,
    ) -> bool:
        """Reuse the browser-authenticated JS body without persisting browser credentials."""
        try:
            content_length = response.headers.get("content-length")
            if content_length and int(content_length) > self.config.max_file_size:
                self._record_terminal_failure(
                    ref.url,
                    "browser response exceeded body limit",
                    "browser_response_too_large",
                )
                return False
            async with self._body_capture_semaphore:
                body = await response.body()
            if len(body) <= self.config.max_file_size:
                ref.captured_content = body
                ref.captured_status_code = int(getattr(response, "status", 200) or 200)
                return True
            else:
                self._record_terminal_failure(
                    ref.url,
                    "browser response exceeded body limit",
                    "browser_response_too_large",
                )
                return False
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug(f"browser response body capture failed for {ref.url}: {exc}")
            self._record_retryable_failure(
                ref.url,
                f"browser response body capture failed: {type(exc).__name__}",
            )
            return False

    async def _drain_discovered_refs(
        self,
        scope: ScopePolicy,
        seen_refs: set[str],
    ) -> AsyncIterator[JSReference]:
        """Yield newly discovered refs that have not yet been replayed."""
        while self._discovered_ref_index < len(self._discovered_refs):
            ref = await self._seal_reference_body(
                self._discovered_refs[self._discovered_ref_index]
            )
            self._discovered_refs[self._discovered_ref_index] = ref
            ref_key = _reference_resume_identity(ref)
            if ref_key in seen_refs or not scope.is_allowed(ref.url):
                self._discovered_ref_index += 1
                continue
            yield ref
            seen_refs.add(ref_key)
            self._discovered_ref_index += 1

    def _schedule_progress_notification(self) -> None:
        """Publish discovered-ref progress at geometric event boundaries."""
        if self._collection_finished or self.on_progress is None:
            return
        self._ref_progress_event_count += 1
        if self._ref_progress_event_count & (self._ref_progress_event_count - 1):
            return
        self._ref_progress_dirty = True
        if self._ref_progress_scheduled:
            return
        self._start_ref_progress_task()

    def _start_ref_progress_task(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._ref_progress_scheduled = True
        self._create_progress_task(loop, self._publish_ref_progress())

    async def _publish_ref_progress(self) -> None:
        await asyncio.sleep(0)
        try:
            if self._collection_finished or not self._ref_progress_dirty:
                return
            self._ref_progress_dirty = False
            await self._notify_progress()
        finally:
            self._ref_progress_scheduled = False
            if self._ref_progress_dirty:
                self._start_ref_progress_task()

    def _create_progress_task(
        self,
        loop: asyncio.AbstractEventLoop,
        notification: Awaitable[None],
    ) -> None:
        async def _run() -> None:
            try:
                await notification
            except BaseException as exc:
                if self._progress_failure is None:
                    self._progress_failure = exc
                raise

        task = loop.create_task(_run())
        self._progress_tasks.add(task)
        task.add_done_callback(self._on_progress_task_done)

    def _schedule_runtime_observation_progress(self) -> None:
        """Coalesce runtime event storms into a bounded number of checkpoint callbacks."""
        if self._collection_finished or self.on_progress is None:
            return
        self._runtime_progress_dirty = True
        if (
            self._runtime_progress_scheduled
            or self._runtime_progress_notifications
            >= self._MAX_RUNTIME_PROGRESS_NOTIFICATIONS
        ):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._runtime_progress_scheduled = True
        self._create_progress_task(
            loop,
            self._publish_runtime_observation_progress(),
        )

    async def _publish_runtime_observation_progress(self) -> None:
        await asyncio.sleep(0)
        try:
            if self._collection_finished or not self._runtime_progress_dirty:
                return
            self._runtime_progress_dirty = False
            self._runtime_progress_notifications += 1
            await self._notify_progress()
        finally:
            self._runtime_progress_scheduled = False
            if self._runtime_progress_dirty:
                self._schedule_runtime_observation_progress()

    def _on_progress_task_done(self, task: asyncio.Task[None]) -> None:
        """Collect background progress task exceptions instead of leaking warnings."""
        self._progress_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.warning("headless progress notification error: %s", exc)
        self._logged_progress_task_ids.discard(id(task))

    async def _wait_for_progress_notifications(self) -> None:
        """Drain any in-flight progress callbacks before tearing state down."""
        while self._progress_tasks:
            tasks = list(self._progress_tasks)
            await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.sleep(0)
        self._logged_progress_task_ids.clear()
        failure = self._progress_failure
        self._progress_failure = None
        if failure is not None:
            raise failure

    async def _explore_routes(
        self,
        page: Page,
        base_url: str,
        scope: ScopePolicy,
    ) -> None:
        """Explore SPA routes/UI to trigger lazy-loaded chunks.

        The tool's own UI driving (route-link clicks AND interactive button/tab clicks) can
        make the app fire state-changing requests. The guard is armed for the ENTIRE
        exploration phase (not per click) so route-link and interactive clicks are both
        covered, plus a trailing settle to catch a click's slightly-deferred request before
        disarming. Requests the app fires OUTSIDE this phase (initial page load) are not
        touched, preserving normal rendering and detection.
        """
        # Arm the guard for the REST of this page's lifetime, not just the exploration phase: a
        # click handler can schedule a state-changing request via setTimeout that fires AFTER the
        # settle below, so disarming here would let that deferred mutation through. It is reset at
        # the start of each new page's _create_context, so the next page's initial load is unaffected.
        self._suppress_mutations = True
        await self._explore_routes_impl(page, base_url, scope)
        await asyncio.sleep(0.5)  # settle: catch promptly-deferred click-induced requests

    async def _explore_routes_impl(
        self,
        page: Page,
        base_url: str,
        scope: ScopePolicy,
    ) -> None:
        if self._route_return_pending and self._route_current_url:
            await self._resume_pending_route(page, base_url)

        if not self._route_links_complete:
            try:
                raw_payload = await page.evaluate("""
                    () => {
                        const links = [];
                        document.querySelectorAll('a[href]').forEach(a => {
                            const href = a.getAttribute('href');
                            if (href && !href.startsWith('javascript:') &&
                                !href.startsWith('mailto:') &&
                                !href.startsWith('#')) {
                                links.push(href);
                            }
                        });
                        const unique = [...new Set(links)];
                        return {links: unique.slice(0, 50), discovered: unique.length};
                    }
                """)
            except Exception as e:
                logger.debug(f"Failed to extract links from page: {e}")
                return
            raw_links, discovered_count = _decode_link_payload(raw_payload, 50)
            self._route_links = raw_links
            self._record_cap_event(
                code="headless_route_discovery_limit",
                url=base_url,
                discovered=discovered_count,
                retained=len(self._route_links),
                dropped=max(0, discovered_count - len(self._route_links)),
                resumable=False,
            )
            self._route_index = min(self._route_index, len(self._route_links))
            self._route_links_complete = True
            await self._notify_progress()

        base_parsed = urlparse(base_url)

        for link in self._route_links[self._route_index:]:
            if self._route_explored_count >= self.config.max_route_exploration:
                remaining = max(0, len(self._route_links) - self._route_index)
                self._record_cap_event(
                    code="headless_route_exploration_limit",
                    url=base_url,
                    discovered=len(self._route_links),
                    retained=self._route_explored_count,
                    dropped=remaining,
                    resumable=False,
                )
                break

            # Only internal links
            full_url = normalize_url(link, base_url)
            link_parsed = urlparse(full_url)

            if link_parsed.netloc.lower() != base_parsed.netloc.lower():
                self._route_index += 1
                await self._notify_progress()
                continue

            if not scope.is_allowed(full_url):
                self._route_index += 1
                await self._notify_progress()
                continue

            try:
                # Try to click the link (for SPA navigation)
                # Escape quotes in href to prevent CSS selector injection
                escaped_link = link.replace("\\", "\\\\").replace('"', '\\"')
                link_selector = f'a[href="{escaped_link}"]'
                element = await page.query_selector(link_selector)

                if element:
                    self._route_explored_count += 1
                    self._route_current_url = full_url
                    self._route_return_pending = True
                    await self._notify_progress()
                    # Click and wait for any new JS to load
                    await element.click()
                    await asyncio.sleep(0.5)

                    # Wait for network to settle
                    try:
                        await page.wait_for_load_state(
                            "networkidle",
                            timeout=5000
                        )
                    except Exception as e:
                        logger.debug(f"Network idle timeout after clicking {link}: {e}")

                    # Navigate back to base URL for next link
                    # Using goto instead of go_back for reliability in SPA contexts
                    try:
                        await page.goto(base_url, wait_until="domcontentloaded", timeout=5000)
                    except Exception as e:
                        logger.debug(f"Failed to navigate back to {base_url}: {e}")
                    await asyncio.sleep(0.3)
                    self._route_current_url = ""
                    self._route_return_pending = False
                    await self._notify_progress()

            except Exception as e:
                logger.debug(f"Failed to explore route {link}: {e}")
            finally:
                self._route_index += 1
                await self._notify_progress()

        # Also try clicking common UI elements (buttons/tabs) that might trigger lazy loads.
        # OFF by default: these clicks are the highest-risk driver of app state changes. The
        # network guard is armed for the whole exploration phase by _explore_routes (below),
        # so any non-idempotent request these clicks induce is blocked/confirmed, not sent.
        if self.config.interactive_clicking and not self._interactive_complete:
            try:
                await self._click_interactive_elements(page)
            except Exception as e:
                logger.debug(f"Failed to click interactive elements: {e}")

    async def _click_interactive_elements(self, page: Page) -> None:
        """Click buttons/tabs that might trigger lazy loading."""
        selectors = self._INTERACTIVE_SELECTORS
        if (
            self._interactive_pending_selector_index is not None
            and self._interactive_pending_element_index is not None
        ):
            await self._resume_pending_interactive_element(page)

        for selector_index in range(self._interactive_selector_index, len(selectors)):
            selector = selectors[selector_index]
            try:
                elements = await page.query_selector_all(selector)
                start_index = self._interactive_element_index if selector_index == self._interactive_selector_index else 0
                limited_elements = elements[:5]
                current_url = str(getattr(page, "url", "") or self._current_page_url or "")
                self._record_cap_event(
                    code="headless_interactive_element_limit",
                    url=current_url,
                    discovered=len(elements),
                    retained=len(limited_elements),
                    dropped=max(0, len(elements) - len(limited_elements)),
                    resumable=False,
                    unit=f"selector:{selector_index}",
                )
                for element_index, element in enumerate(limited_elements[start_index:], start=start_index):
                    try:
                        self._interactive_pending_selector_index = selector_index
                        self._interactive_pending_element_index = element_index
                        await self._notify_progress()
                        await element.click()
                        await asyncio.sleep(0.3)
                    except Exception as e:
                        logger.debug(f"Failed to click element {selector}: {e}")
                    finally:
                        self._interactive_pending_selector_index = None
                        self._interactive_pending_element_index = None
                        self._interactive_selector_index = selector_index
                        self._interactive_element_index = element_index + 1
                        await self._notify_progress()
            except Exception as e:
                logger.debug(f"Failed to query elements {selector}: {e}")
            self._interactive_selector_index = selector_index + 1
            self._interactive_element_index = 0
            await self._notify_progress()
        self._interactive_complete = True
        await self._notify_progress()

    async def _resume_pending_interactive_element(self, page: Page) -> None:
        """Replay an interrupted interactive click before continuing the selector queue."""
        selector_index = self._interactive_pending_selector_index
        element_index = self._interactive_pending_element_index
        selectors = self._INTERACTIVE_SELECTORS
        if (
            selector_index is None
            or element_index is None
            or selector_index < 0
            or selector_index >= len(selectors)
        ):
            self._interactive_pending_selector_index = None
            self._interactive_pending_element_index = None
            return

        selector = selectors[selector_index]
        try:
            elements = await page.query_selector_all(selector)
            limited_elements = elements[:5]
            if element_index < len(limited_elements):
                await limited_elements[element_index].click()
                await asyncio.sleep(0.3)
        except Exception as e:
            logger.debug(
                f"Failed to replay interactive element {selector}[{element_index}] during resume: {e}"
            )
        finally:
            self._interactive_selector_index = selector_index
            self._interactive_element_index = element_index + 1
            self._interactive_pending_selector_index = None
            self._interactive_pending_element_index = None
            await self._notify_progress()

    async def _resume_pending_route(self, page: Page, base_url: str) -> None:
        """Replay an interrupted route action before continuing the remaining route queue."""
        pending_url = self._route_current_url
        if not pending_url:
            self._route_return_pending = False
            return

        try:
            await page.goto(pending_url, wait_until="domcontentloaded", timeout=5000)
            await asyncio.sleep(0.5)
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception as e:
                logger.debug(f"Network idle timeout while resuming route {pending_url}: {e}")
            try:
                await page.goto(base_url, wait_until="domcontentloaded", timeout=5000)
            except Exception as e:
                logger.debug(f"Failed to restore base page {base_url} after pending route resume: {e}")
            await asyncio.sleep(0.3)
        except Exception as e:
            logger.debug(f"Failed to resume pending route {pending_url}: {e}")
        finally:
            if self._route_index < len(self._route_links):
                expected_url = normalize_url(self._route_links[self._route_index], base_url)
                if expected_url and normalize_url(pending_url) == expected_url:
                    self._route_index += 1
            self._route_current_url = ""
            self._route_return_pending = False
            await self._notify_progress()


class HeadlessMultiPageCollector(BaseCollector):
    """
    Multi-page headless collector.
    """

    name = "headless_crawler"

    def __init__(
        self,
        crawler_config: CrawlerConfig,
        auth_config: AuthConfig | None = None,
        *,
        allow_private_ips: bool = False,
        rate_limiter: RateLimiter | None = None,
        body_sink: ReferenceBodySink | None = None,
    ) -> None:
        self.config = crawler_config
        self.auth = auth_config or AuthConfig()
        self._collector = HeadlessCollector(
            crawler_config,
            auth_config,
            allow_private_ips=allow_private_ips,
            rate_limiter=rate_limiter,
            body_sink=body_sink,
        )
        self._visited_urls: set[str] = set()
        self._collected_js: set[str] = set()
        self._collected_ref_keys: set[str] = set()
        self._legacy_url_only_collection = False
        self._pending_pages: list[tuple[str, int]] = []
        self._pending_page_index = 0
        self._inflight_page: tuple[str, int] | None = None
        self._inflight_refs: list[JSReference] = []
        self._inflight_ref_index: int = 0
        self._inflight_refs_complete: bool = False
        self._inflight_html: str | None = None
        self._inflight_links: list[str] = []
        self._inflight_link_index: int = 0
        self._inflight_links_complete: bool = False
        self._latest_headless_route_state: dict[str, Any] | None = None
        self._resume_loaded = False
        self._progress_event_count = 0
        self._progress_published_event_count = 0
        self.on_page_complete: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None

    @property
    def observed_requests(self) -> set[tuple[str, str]]:
        """enh2: observed xhr/fetch calls accumulated across all crawled pages."""
        return self._collector.observed_requests

    @property
    def dispatched_requests(self) -> set[tuple[str, str]]:
        return self._collector.dispatched_requests

    @property
    def observed_request_evidence(
        self,
    ) -> dict[tuple[str, str], frozenset[str]]:
        return self._collector.observed_request_evidence

    @property
    def runtime_request_evidence(
        self,
    ) -> dict[tuple[str, str], frozenset[str]]:
        return self._collector.runtime_request_evidence

    @property
    def attempted_state_changes(self) -> list[dict[str, Any]]:
        return self._collector.attempted_state_changes

    @property
    def observed_websockets(self) -> set[str]:
        """enh7: WebSocket URLs opened across all crawled pages."""
        return self._collector.observed_websockets

    @property
    def dispatched_websockets(self) -> set[str]:
        return self._collector.dispatched_websockets

    @property
    def websocket_evidence(self) -> dict[str, frozenset[str]]:
        return self._collector.websocket_evidence

    @property
    def state_change_attempt_count(self) -> int:
        return self._collector.state_change_attempt_count

    @property
    def state_change_attempts_dropped(self) -> int:
        return self._collector.state_change_attempts_dropped

    @property
    def blocked_state_change_count(self) -> int:
        return self._collector.blocked_state_change_count

    @property
    def blocked_state_changes(self) -> list[dict[str, Any]]:
        """State-changing requests blocked during interactive clicking across all pages."""
        return self._collector._blocked_state_changes

    @property
    def blocked_requests(self) -> list[dict[str, Any]]:
        """Browser requests blocked by network, redirect, scope, or limiter policy."""
        return self._collector.blocked_requests

    @property
    def blocked_request_count(self) -> int:
        return self._collector.blocked_request_count

    @property
    def blocked_requests_dropped(self) -> int:
        return self._collector.blocked_requests_dropped

    @property
    def on_state_change_attempt(
        self,
    ) -> Callable[[dict[str, Any]], Awaitable[bool] | bool] | None:
        return self._collector.on_state_change_attempt

    @on_state_change_attempt.setter
    def on_state_change_attempt(
        self,
        handler: Callable[[dict[str, Any]], Awaitable[bool] | bool] | None,
    ) -> None:
        self._collector.on_state_change_attempt = handler

    async def setup(self) -> None:
        await self._collector.setup()

    async def teardown(self) -> None:
        await self._collector.teardown()

    async def collect(
        self,
        url: str,
        scope: ScopePolicy,
    ) -> AsyncIterator[JSReference]:
        """Collect from multiple pages."""
        if not self._resume_loaded:
            self._visited_urls.clear()
            self._collected_js.clear()
            self._collected_ref_keys.clear()
            self._legacy_url_only_collection = False
            self._pending_pages = [(url, 0)]
            self._pending_page_index = 0
            self._inflight_page = None
            self._inflight_refs = []
            self._inflight_ref_index = 0
            self._inflight_refs_complete = False
            self._inflight_html = None
            self._inflight_links = []
            self._inflight_link_index = 0
            self._inflight_links_complete = False
            self._latest_headless_route_state = None
            self._progress_event_count = 0
            self._progress_published_event_count = 0
            self._collector.reset_resume_state()
        elif (
            self._pending_page_index >= len(self._pending_pages)
            and normalize_url(url) not in self._visited_urls
        ):
            self._pending_pages = [(url, 0)]
            self._pending_page_index = 0

        self._resume_loaded = False
        self._collector.on_progress = self._on_headless_progress

        try:
            while self._pending_page_index < len(self._pending_pages):
                if len(self._visited_urls) >= self.config.max_pages:
                    pending_count = (
                        len(self._pending_pages) - self._pending_page_index
                    )
                    self._record_cap_event(
                        code="headless_max_pages_reached",
                        url=url,
                        discovered=len(self._visited_urls) + pending_count,
                        retained=len(self._visited_urls),
                        dropped=pending_count,
                        resumable=False,
                    )
                    await self._notify_page_complete(force=True)
                    return
                page_url, depth = self._pending_pages[self._pending_page_index]
                self._pending_page_index += 1
                self._inflight_page = (page_url, depth)
                if not self._inflight_refs:
                    self._inflight_ref_index = 0
                    self._inflight_refs_complete = False
                if not self._inflight_links and not self._inflight_links_complete:
                    self._inflight_link_index = 0
                page_iterator = self._crawl_page(page_url, scope, depth=depth)
                try:
                    async for ref in page_iterator:
                        yield ref
                finally:
                    close = getattr(page_iterator, "aclose", None)
                    if callable(close):
                        result = close()
                        if isawaitable(result):
                            await result
                self._inflight_page = None
                self._inflight_refs = []
                self._inflight_ref_index = 0
                self._inflight_refs_complete = False
                self._inflight_html = None
                self._inflight_links = []
                self._inflight_link_index = 0
                self._inflight_links_complete = False
                self._latest_headless_route_state = None
                self._collector.reset_resume_state()
            self._pending_pages = []
            self._pending_page_index = 0
            await self._notify_page_complete(force=True)
        finally:
            self._collector.on_progress = None

    def load_resume_state(self, state: dict[str, Any]) -> None:
        """Load persisted crawl state for resuming a partial multipage crawl."""
        self._visited_urls = {
            normalized
            for normalized in (
                normalize_url(url)
                for url in state.get("visited_urls", [])
                if isinstance(url, str)
            )
            if normalized
        }
        self._collected_js = {
            url.strip()
            for url in state.get("collected_js_urls", [])
            if isinstance(url, str) and url.strip()
        }
        raw_resume_version = state.get(_REFERENCE_RESUME_VERSION_KEY)
        known_resume_version = raw_resume_version == _REFERENCE_RESUME_VERSION
        legacy_raw_resume_version = (
            raw_resume_version == _LEGACY_RAW_REFERENCE_RESUME_VERSION
        )
        resume_frontier_is_trusted = (
            known_resume_version
            or legacy_raw_resume_version
            or raw_resume_version is None
        )
        raw_ref_keys = state.get(_COLLECTED_REF_KEYS_KEY)
        self._collected_ref_keys = {
            key
            for key in raw_ref_keys
            if isinstance(key, str)
            and len(key) == 67
            and key.startswith("v2:")
            and all(char in "0123456789abcdef" for char in key[3:])
        } if (
            (known_resume_version or legacy_raw_resume_version)
            and isinstance(raw_ref_keys, list)
        ) else set()
        self._legacy_url_only_collection = raw_resume_version is None
        if raw_resume_version is not None and not resume_frontier_is_trusted:
            self._record_retryable_failure(
                "",
                "unsupported headless multipage reference resume version",
            )
            self._visited_urls.clear()
            self._collected_js.clear()
        self._pending_pages = []
        self._pending_page_index = 0
        if resume_frontier_is_trusted:
            for item in state.get("pending_pages", []):
                if not isinstance(item, dict):
                    continue
                url = item.get("url")
                depth = item.get("depth", 0)
                normalized = normalize_url(url) if isinstance(url, str) else None
                if not normalized or normalized in self._visited_urls:
                    continue
                try:
                    page_depth = int(depth)
                except (TypeError, ValueError):
                    page_depth = 0
                self._pending_pages.append((normalized, page_depth))
        self._inflight_page = None
        self._inflight_refs = []
        self._inflight_ref_index = 0
        self._inflight_refs_complete = False
        self._inflight_html = None
        self._inflight_links = []
        self._inflight_link_index = 0
        self._inflight_links_complete = False
        self._latest_headless_route_state = None
        self._collector.reset_resume_state()
        if resume_frontier_is_trusted:
            self._collector._load_runtime_observation_payload(
                state.get(_RUNTIME_RESUME_KEY)
            )
        inflight = (
            state.get("inflight_page")
            if resume_frontier_is_trusted
            else None
        )
        if isinstance(inflight, dict):
            inflight_url = inflight.get("url")
            inflight_depth = inflight.get("depth", 0)
            normalized = normalize_url(inflight_url) if isinstance(inflight_url, str) else None
            if normalized:
                try:
                    page_depth = int(inflight_depth)
                except (TypeError, ValueError):
                    page_depth = 0
                self._visited_urls.discard(normalized)
                self._pending_pages = [
                    item
                    for item in self._pending_pages
                    if item[0] != normalized
                ]
                self._pending_pages.insert(0, (normalized, page_depth))
                self._inflight_page = (normalized, page_depth)
                try:
                    raw_ref_index = max(
                        0,
                        int(inflight.get("next_ref_index", 0)),
                    )
                except (TypeError, ValueError):
                    raw_ref_index = 0
                omitted_bodyless_network = False
                invalid_body_descriptor = False
                raw_inflight_refs = inflight.get("discovered_refs", [])
                restored_ref_index = 0
                if resume_frontier_is_trusted:
                    if isinstance(raw_inflight_refs, list):
                        for position, item in enumerate(raw_inflight_refs):
                            ref = _deserialize_reference(item)
                            if ref is None:
                                if (
                                    isinstance(item, dict)
                                    and item.get("body_ref") is not None
                                ):
                                    invalid_url = item.get("url")
                                    self._record_retryable_failure(
                                        (
                                            invalid_url
                                            if isinstance(invalid_url, str)
                                            and len(invalid_url)
                                            <= _MAX_RESUME_REFERENCE_FIELD_LENGTH
                                            else ""
                                        ),
                                        (
                                            "invalid headless multipage "
                                            "reference body descriptor requires "
                                            "live replay"
                                        ),
                                    )
                                    invalid_body_descriptor = True
                                    break
                                continue
                            if (
                                ref.method == LoadMethod.NETWORK_CAPTURE
                                and ref.captured_content is None
                                and ref.body_ref is None
                            ):
                                omitted_bodyless_network = True
                                self._record_retryable_failure(
                                    ref.url,
                                    "legacy bodyless browser response requires headless replay",
                                )
                                continue
                            self._inflight_refs.append(ref)
                            if position < raw_ref_index:
                                restored_ref_index += 1
                self._inflight_ref_index = min(
                    restored_ref_index,
                    len(self._inflight_refs),
                )
                self._inflight_refs_complete = (
                    bool(inflight.get("refs_complete"))
                    and not omitted_bodyless_network
                    and not invalid_body_descriptor
                    and resume_frontier_is_trusted
                )
                html_snapshot = inflight.get("html_snapshot")
                if isinstance(html_snapshot, str):
                    self._inflight_html = html_snapshot
                self._inflight_links = [
                    normalized_link
                    for normalized_link in (
                        normalize_url(link)
                        for link in inflight.get("discovered_links", [])
                        if isinstance(link, str)
                    )
                    if normalized_link
                ]
                try:
                    self._inflight_link_index = max(0, int(inflight.get("next_link_index", 0)))
                except (TypeError, ValueError):
                    self._inflight_link_index = 0
                self._inflight_links_complete = (
                    bool(inflight.get("links_complete"))
                    or bool(self._inflight_links)
                    or self._inflight_link_index > 0
                )
                headless_route_state = inflight.get("headless_route_state")
                if (
                    isinstance(headless_route_state, dict)
                    and not invalid_body_descriptor
                ):
                    self._latest_headless_route_state = headless_route_state
                    self._collector.load_resume_state(headless_route_state)
        self._progress_event_count = 0
        self._progress_published_event_count = 0
        self._resume_loaded = True

    def export_resume_state(self) -> dict[str, Any]:
        """Export the current multipage crawl state."""
        collected_ref_keys = set(self._collected_ref_keys)
        collected_urls = set(self._collected_js)
        for ref in self._inflight_refs[: self._inflight_ref_index]:
            collected_ref_keys.add(_reference_resume_identity(ref))
            collected_urls.add(ref.url)
        state = {
            _REFERENCE_RESUME_VERSION_KEY: _REFERENCE_RESUME_VERSION,
            "visited_urls": sorted(self._visited_urls),
            "collected_js_urls": sorted(collected_urls),
            _COLLECTED_REF_KEYS_KEY: sorted(collected_ref_keys),
            "pending_pages": [
                {"url": page_url, "depth": depth}
                for page_url, depth in self._pending_pages[self._pending_page_index:]
            ],
        }
        if (
            self._collector._request_evidence
            or self._collector._websocket_evidence
            or self.state_change_attempt_count
            or self._collector._runtime_observation_invalid
            or self._collector._runtime_observation_truncated
        ):
            state[_RUNTIME_RESUME_KEY] = _runtime_resume_payload(
                self.observed_requests,
                self.observed_websockets,
                request_evidence=self._collector._request_evidence,
                dispatched_requests=self.dispatched_requests,
                websocket_evidence=self.websocket_evidence,
                dispatched_websockets=self.dispatched_websockets,
                blocked_state_change_count=self._collector._blocked_state_change_count,
                state_change_attempt_count=self.state_change_attempt_count,
                state_change_attempts_dropped=self.state_change_attempts_dropped,
                invalid=self._collector._runtime_observation_invalid,
                truncated=self._collector._runtime_observation_truncated,
            )
        if self._inflight_page:
            inflight_state = {
                "url": self._inflight_page[0],
                "depth": self._inflight_page[1],
            }
            if self._inflight_refs or self._inflight_ref_index or self._inflight_refs_complete:
                inflight_state["discovered_refs"] = [
                    _serialize_reference(ref)
                    for ref in self._inflight_refs
                ]
                inflight_state["next_ref_index"] = self._inflight_ref_index
                inflight_state["refs_complete"] = self._inflight_refs_complete
            if self._inflight_html:
                inflight_state["html_snapshot"] = self._inflight_html
            if self._inflight_links or self._inflight_link_index or self._inflight_links_complete:
                inflight_state["discovered_links"] = list(self._inflight_links)
                inflight_state["next_link_index"] = self._inflight_link_index
                inflight_state["links_complete"] = self._inflight_links_complete
            headless_route_state = (
                self._latest_headless_route_state
                or self._collector.export_resume_state()
            )
            if headless_route_state:
                inflight_state["headless_route_state"] = headless_route_state
            state["inflight_page"] = inflight_state
        return state

    async def _on_headless_progress(self, state: dict[str, Any]) -> None:
        """Publish nested headless route-exploration progress through page-level checkpoints."""
        if not self._inflight_page:
            return
        self._latest_headless_route_state = state
        await self._notify_page_complete()

    async def _notify_page_complete(self, *, force: bool = False) -> None:
        """Publish page-level crawl progress when a callback is configured."""
        if not self.on_page_complete:
            return
        if not force:
            self._progress_event_count += 1
            if self._progress_event_count & (self._progress_event_count - 1):
                return
        if (
            not force
            and self._progress_published_event_count == self._progress_event_count
        ):
            return
        result = self.on_page_complete(self.export_resume_state())
        if isawaitable(result):
            await result
        self._progress_published_event_count = self._progress_event_count

    def _ref_was_collected(self, ref: JSReference) -> bool:
        if _reference_resume_identity(ref) in self._collected_ref_keys:
            return True
        return (
            self._legacy_url_only_collection
            and ref.captured_content is None
            and ref.inline_content is None
            and ref.body_ref is None
            and ref.url in self._collected_js
        )

    def _mark_ref_collected(self, ref: JSReference) -> None:
        self._collected_js.add(ref.url)
        self._collected_ref_keys.add(_reference_resume_identity(ref))

    async def _yield_inflight_ref_suffix(self) -> AsyncIterator[JSReference]:
        while self._inflight_ref_index < len(self._inflight_refs):
            ref = await self._collector._seal_reference_body(
                self._inflight_refs[self._inflight_ref_index]
            )
            self._inflight_refs[self._inflight_ref_index] = ref
            if self._ref_was_collected(ref):
                self._inflight_ref_index += 1
                continue
            yield ref
            self._mark_ref_collected(ref)
            self._inflight_ref_index += 1

    async def _crawl_page(
        self,
        url: str,
        scope: ScopePolicy,
        depth: int,
    ) -> AsyncIterator[JSReference]:
        """Recursively crawl pages."""
        if depth > self.config.max_depth:
            return

        normalized = normalize_url(url)
        if normalized in self._visited_urls:
            return

        self._visited_urls.add(normalized)

        known_ref_keys = {
            _reference_resume_identity(ref)
            for ref in self._inflight_refs
        }
        suffix_iterator = self._yield_inflight_ref_suffix()
        try:
            async for ref in suffix_iterator:
                yield ref
        finally:
            close = getattr(suffix_iterator, "aclose", None)
            if callable(close):
                result = close()
                if isawaitable(result):
                    await result

        if not self._inflight_refs_complete:
            inner_iterator = self._collector.collect(url, scope)
            try:
                async for ref in inner_iterator:
                    ref_key = _reference_resume_identity(ref)
                    if ref_key in known_ref_keys:
                        continue
                    known_ref_keys.add(ref_key)
                    self._inflight_refs.append(ref)
                    suffix_iterator = self._yield_inflight_ref_suffix()
                    try:
                        async for pending_ref in suffix_iterator:
                            yield pending_ref
                    finally:
                        close = getattr(suffix_iterator, "aclose", None)
                        if callable(close):
                            result = close()
                            if isawaitable(result):
                                await result
            finally:
                close = getattr(inner_iterator, "aclose", None)
                if callable(close):
                    result = close()
                    if isawaitable(result):
                        await result
            self._inflight_refs_complete = True
            await self._notify_page_complete()

        # Find links and crawl sub-pages
        # NOTE: Known performance issue - _find_page_links creates a separate
        # browser context and navigates to the same URL again. Refactoring to
        # share a single page load would require major architectural changes to
        # the collector/response-handler design.
        if depth < self.config.max_depth:
            links = list(self._inflight_links)
            if not self._inflight_links_complete:
                if self._inflight_html:
                    discovered_links = self._extract_links_from_html(
                        self._inflight_html,
                        url,
                        scope,
                    )
                else:
                    discovered_links = await self._find_page_links(url, scope)
                links = discovered_links[:20]
                self._record_cap_event(
                    code="headless_page_link_limit",
                    url=url,
                    discovered=len(discovered_links),
                    retained=len(links),
                    dropped=max(0, len(discovered_links) - len(links)),
                    resumable=False,
                )
                self._inflight_links = list(links)
                self._inflight_link_index = min(self._inflight_link_index, len(self._inflight_links))
                self._inflight_links_complete = True
                await self._notify_page_complete()
            for link in links[self._inflight_link_index:]:
                normalized_link = normalize_url(link)
                if not normalized_link:
                    self._inflight_link_index += 1
                    continue
                if normalized_link in self._visited_urls:
                    self._inflight_link_index += 1
                    continue
                if any(
                    normalize_url(page_url) == normalized_link
                    for page_url, _ in self._pending_pages[self._pending_page_index:]
                ):
                    self._inflight_link_index += 1
                    continue
                self._pending_pages.append((normalized_link, depth + 1))
                self._inflight_link_index += 1
            await self._notify_page_complete()

    async def _find_page_links(
        self,
        url: str,
        scope: ScopePolicy,
    ) -> list[str]:
        """Extract page links using headless browser."""
        if not self._collector._browser:
            return []

        # Use the collector's context creation to include auth settings
        context = await self._collector._create_context(url, scope)
        try:
            page = await context.new_page()
            self._collector._track_context_page(context, page)
            self._collector._terminal_navigation_block = None
            try:
                navigation_response = await page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=int(self.config.page_timeout * 1000),
                )
                status = _response_status(navigation_response)
                if status is not None and self._is_transient_http_status(status):
                    self._record_retryable_failure(
                        url,
                        f"HTTP {status} during link extraction",
                        status,
                    )
                    return []
                if status is not None and status >= 400:
                    self._record_terminal_failure(
                        url,
                        f"HTTP {status}",
                        "headless_link_navigation_http_terminal",
                        status,
                    )
                    return []
            except Exception as e:
                logger.debug(f"Failed to load page for link extraction: {url}: {e}")
                if self._collector._terminal_navigation_block is not None:
                    self._record_terminal_failure(
                        url,
                        self._collector._terminal_navigation_block,
                        "headless_link_navigation_policy_blocked",
                    )
                else:
                    self._record_retryable_failure(
                        url,
                        f"link extraction navigation failed: {type(e).__name__}",
                    )
                return []

            try:
                html = await page.content()
                if isinstance(html, str):
                    self._inflight_html = html
            except Exception as e:
                logger.debug(f"Failed to snapshot page HTML for link extraction {url}: {e}")

            try:
                payload = await page.evaluate("""
                    () => {
                        const links = [];
                        document.querySelectorAll('a[href]').forEach(a => {
                            const href = a.href;
                            if (href && !href.startsWith('javascript:') &&
                                !href.startsWith('mailto:') &&
                                !href.startsWith('#')) {
                                links.push(href);
                            }
                        });
                        const unique = [...new Set(links)];
                        return {links: unique.slice(0, 50), discovered: unique.length};
                    }
                """)
            except Exception as e:
                logger.debug(f"Failed to extract links from {url}: {e}")
                if self._inflight_html:
                    return self._extract_links_from_html(self._inflight_html, url, scope)
                return []

            links, discovered_count = _decode_link_payload(payload, 50)
            self._record_cap_event(
                code="headless_browser_link_limit",
                url=url,
                discovered=discovered_count,
                retained=len(links),
                dropped=max(0, discovered_count - len(links)),
                resumable=False,
            )
            return self._filter_page_links(links, url, scope)
        finally:
            await self._collector._close_context(context)

    def _extract_links_from_html(
        self,
        html: str,
        base_url: str,
        scope: ScopePolicy,
    ) -> list[str]:
        """Extract crawlable links from a stored HTML snapshot."""
        soup = BeautifulSoup(html, "lxml")
        links: list[str] = []
        for anchor in soup.select("a[href]"):
            href = anchor.get("href", "")
            if not isinstance(href, str) or not href:
                continue
            links.append(normalize_url(href, base_url))
        return self._filter_page_links(links, base_url, scope)

    def _filter_page_links(
        self,
        links: list[str],
        base_url: str,
        scope: ScopePolicy,
    ) -> list[str]:
        """Filter discovered links down to in-scope HTML pages."""
        base_parsed = urlparse(base_url)
        result = []
        for link in links:
            if not isinstance(link, str) or not link:
                continue
            link_parsed = urlparse(link)
            if link_parsed.netloc.lower() != base_parsed.netloc.lower():
                continue
            if not scope.is_allowed(link):
                continue
            resource_exts = (".js", ".css", ".png", ".jpg", ".gif", ".svg", ".pdf", ".woff", ".woff2", ".ttf", ".ico")
            if any(link_parsed.path.endswith(ext) for ext in resource_exts):
                continue
            result.append(link)
        # dict.fromkeys dedups while PRESERVING document order; list(set(...)) randomized it
        # (PYTHONHASHSEED-dependent), so which pages the caller's "[:20]" cap kept -- and thus
        # which JS was discovered -- differed every run. Mirrors static.py _extract_page_links.
        return list(dict.fromkeys(result))
