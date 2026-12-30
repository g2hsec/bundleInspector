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
import re
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Iterator
from copy import deepcopy
from heapq import heappush, heapreplace
from inspect import isawaitable
from time import monotonic
from typing import Any, Literal
from urllib.parse import urlunsplit

from bs4 import BeautifulSoup

from bundleInspector.collector.base import BaseCollector, resume_document_base_url
from bundleInspector.collector.scope import ScopePolicy, is_js_url, normalize_url
from bundleInspector.config import AuthConfig, CrawlerConfig
from bundleInspector.core.collection_limits import CollectionLimitPolicy
from bundleInspector.core.completeness_limits import (
    MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS,
    MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS,
)
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.performance_metrics import observed_span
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
from bundleInspector.core.safe_http import REDIRECT_CEILING, RedirectChain, normalized_origin
from bundleInspector.core.safe_socks import SOCKS_PROXY_HOST, ValidatingSocksProxy
from bundleInspector.core.security import (
    is_session_ending_label,
    is_session_ending_target,
    is_url_safe,
)
from bundleInspector.core.server_info.observer import ServerInfoObserver
from bundleInspector.core.url_utils import safe_urlparse as urlparse
from bundleInspector.parser.bundle_runtime import (
    RouteScan,
    expand_route_pattern,
    extract_route_paths,
    is_parameterized_route,
)
from bundleInspector.storage.models import (
    AssetProvenance,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
)

logger = logging.getLogger(__name__)

# One page contributes at most this many route candidates (its links first, then the client
# routes its bundles declare); `max_route_exploration` bounds the actions actually taken.
_MAX_ROUTE_CANDIDATES = 50
# The longest a page waits for the certificate and cookies of its responses.
_OBSERVATION_DRAIN_S = 2.0
_RUNTIME_SIGNALS_TIMEOUT_S = 2.0
# Route patterns, and the scripts declaring them, remembered for one collector's lifetime.
_MAX_SCRIPT_ROUTE_PATTERNS = 500
_MAX_ROUTE_SCRIPTS = 256
# Smaller bodies are scanned for routes inline; larger ones in a worker thread so that a
# multi-megabyte bundle does not stall request interception.
_ROUTE_SCAN_INLINE_BYTES = 128 * 1024
_MAX_UNSETTLED_SCRIPTS = 4096
# Depth of the captured-response-body queue. The queue is backpressure, not a container:
# `_handle_script_response` drops a body when it is full, so the bound is what keeps bodies from
# accumulating in memory. It used to be `max_js_files`, which conflated a work limit with a memory
# limit; lifting the asset cap must not lift this. 1000 is the asset cap's own default, so every
# configuration expressible before this split keeps its exact queue depth.
_CAPTURED_BODY_QUEUE_DEPTH = 1000


def _captured_body_queue_depth(config: CrawlerConfig) -> int:
    """Bound the body queue whether or not the asset cap is lifted."""
    if config.max_js_files is None:
        return _CAPTURED_BODY_QUEUE_DEPTH
    return max(1, min(config.max_js_files, _CAPTURED_BODY_QUEUE_DEPTH))
_ROUTE_REACTION_DELAY = 0.5
_ROUTE_SETTLE_TIMEOUT = 5.0
_ROUTE_SETTLE_POLL = 0.1
# What an interactive element would navigate to or announce (see `_interactive_click_ends_session`;
# the session-ending policy itself is `core.security.is_session_ending_target` / `_label`).
_INTERACTIVE_TARGET_SCRIPT = """
    (element) => {
        const link = element.closest ? element.closest('a[href], area[href]') : null;
        const href = link ? String(link.href || '') : '';
        const action = element.form ? String(element.formAction || element.form.action || '') : '';
        const label = [
            element.getAttribute && element.getAttribute('aria-label'),
            element.getAttribute && element.getAttribute('title'),
            element.id, element.getAttribute && element.getAttribute('name'),
            typeof element.value === 'string' ? element.value : '',
            element.textContent,
        ].filter(Boolean).join(' ').slice(0, 512);
        return {href, action, label};
    }
"""
_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# Redirect chains whose hop count one page's navigation-hop guard remembers at a time.
_MAX_GUARDED_NAVIGATIONS = 256
_SCRIPT_CACHE_MAX_BYTES = 64 * 1024 * 1024
_SCRIPT_CACHE_MARKER_HEADER = "x-bundleinspector-replay"
_UNREPLAYABLE_RESPONSE_HEADERS = frozenset({
    "connection",
    "content-encoding",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "set-cookie",
    "set-cookie2",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
})
_CONDITIONAL_REQUEST_HEADERS = frozenset({
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "range",
})
_REPLAYABLE_VARY_TOKENS = frozenset({"accept-encoding", "origin"})
_PAGE_LINKS_SCRIPT = """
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
"""
_DOCUMENT_BASE_SCRIPT = """
    () => {
        const base = document.querySelector('base[href]');
        return base ? base.href : '';
    }
"""
# Cheap fingerprint of what the page shows; it changes when a router renders another view.
_DOM_SIGNATURE = (
    "[document.getElementsByTagName('*').length,"
    " document.body ? document.body.textContent.length : 0,"
    " document.title].join('|')"
)
_DOM_SIGNATURE_SCRIPT = "() => " + _DOM_SIGNATURE
# In-app navigation without a link element. A framework router is used where the application
# exposes one; otherwise a History API entry plus `popstate` is what client routers listen to.
# Returns the page fingerprint taken before navigating, or null when nothing was dispatched.
_IN_APP_NAVIGATION_SCRIPT = (
    """
    (target) => {
        const signature = """
    + _DOM_SIGNATURE
    + """;
        try {
            const router = window.next && window.next.router;
            if (router && typeof router.push === 'function') {
                Promise.resolve(router.push(target)).catch(() => {});
            } else {
                window.history.pushState(null, '', target);
                window.dispatchEvent(new PopStateEvent('popstate', {state: null}));
            }
        } catch (error) {
            return null;
        }
        return signature;
    }
"""
)

# Every request policy of a scan context (request-URL check, scope, redirect policy, state-change
# guard, session filter, credentials scoping) lives in the context route. Playwright continues
# every request it cannot attribute to a page frame, and every redirect hop, WITHOUT calling
# routes, and some browser traffic is never an HTTP request of a frame at all. Each such origin is
# closed below (document redirect hops by `HeadlessCollector._guard_navigation_hops`, WebSockets by
# the WebSocket route, hosts by the SOCKS proxy) or proven routed by the real-Chromium tests
# (tests/test_collector/test_fixr4g_real_chromium.py).
#
# Blink features removed from every realm of every renderer, because their traffic bypasses the
# route: shared-worker requests, WebSocketStream connections (not covered by the WebSocket route),
# fetchLater requests (sent after the document is gone) and the browser-process fetches of shared
# storage worklets, ad auctions (Protected Audience) and federated identity (FedCM).
_DISABLED_BLINK_FEATURES = (
    "SharedWorker",
    "WebSocketStream",
    "FetchLaterAPI",
    "SharedStorageAPI",
    "Fledge",
    "FedCm",
)
# Chromium switches of the scan browser, besides the features above:
# - WebRTC may only use proxied transports: no STUN, no TURN over UDP and no host candidates, so no
#   datagram is ever sent to a page-chosen address (TURN over TCP goes through the SOCKS proxy);
# - Chromium resolves no name itself. Every connection reaches the SOCKS proxy, which resolves the
#   destination and applies the scope's host check; this also covers the lookups Chromium makes on
#   its own behalf (WebRTC ICE server names, DNS prefetch), which no route would see. The proxy's
#   own address stays resolvable.
_SCAN_BROWSER_ARGS = (
    "--disable-blink-features=" + ",".join(_DISABLED_BLINK_FEATURES),
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    f"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {SOCKS_PROXY_HOST}",
)
# Installed in every frame of a scan context before any page script runs (Playwright init script,
# also in a frame or popup created synchronously by page script). It removes the page-level traffic
# origins that no Chromium switch disables:
# - RTCPeerConnection (also blocked at the network level by the WebRTC policy switch above);
# - AudioWorklet, whose module scripts are fetched outside the route;
# - service-worker registration, whose worker's requests bypass the route (Playwright's own block
#   only replaces an instance property, so the prototype method would still register);
# - keepalive requests (sendBeacon, fetch keepalive) a document starts while it, or a document
#   embedding it, unloads: Chromium sends them after the route can no longer see them.
# Each step is independent, and the script may run twice in one global (the initial about:blank
# window is reused by a same-origin navigation).
_SCAN_CONTEXT_POLICY_SCRIPT = """
(() => {
    const own = Object.prototype.hasOwnProperty;
    const apply = Reflect.apply;
    const define = Object.defineProperty;
    const describe = Object.getOwnPropertyDescriptor;
    const attempt = (step) => { try { step(); } catch (error) { /* keep the other steps */ } };
    const remove = (owner, name) => {
        if (owner && own.call(owner, name)) delete owner[name];
    };
    attempt(() => remove(globalThis, 'RTCPeerConnection'));
    attempt(() => remove(globalThis, 'webkitRTCPeerConnection'));
    attempt(() => {
        if (typeof BaseAudioContext === 'function') remove(BaseAudioContext.prototype, 'audioWorklet');
    });
    attempt(() => {
        if (typeof ServiceWorkerContainer !== 'function') return;
        define(ServiceWorkerContainer.prototype, 'register', {
            value: function register() {
                return Promise.reject(
                    new DOMException('Service workers are disabled in this scan', 'SecurityError'));
            },
            writable: true, enumerable: true, configurable: true,
        });
    });
    const UNLOADING = Symbol.for('bundleInspector.scanContextPolicy.unloading');
    let unloading = false;
    attempt(() => {
        const markUnloading = () => { unloading = true; };
        addEventListener('pagehide', markUnloading, true);
        addEventListener('unload', markUnloading, true);
        addEventListener('freeze', markUnloading, true);
        document.addEventListener('visibilitychange', () => {
            if (document.visibilityState === 'hidden') unloading = true;
        }, true);
        if (!own.call(globalThis, UNLOADING)) {
            define(globalThis, UNLOADING, {get: () => unloading, enumerable: false, configurable: false});
        }
    });
    const parentDescriptor = describe(globalThis, 'parent');
    const parentGetter = parentDescriptor && parentDescriptor.get;
    const parentOf = (win) => {
        try {
            return parentGetter ? apply(parentGetter, win, []) : win.parent;
        } catch (error) {
            return win.parent;
        }
    };
    const isUnloading = () => {
        if (unloading) return true;
        let current = globalThis;
        for (let depth = 0; depth < 64; depth += 1) {
            let next;
            try { next = parentOf(current); } catch (error) { return false; }
            if (!next || next === current) return false;
            current = next;
            try {
                if (current[UNLOADING] === true) return true;
            } catch (error) {
                /* a cross-origin ancestor: its script cannot reach this realm; keep walking */
            }
        }
        return true;
    };
    attempt(() => {
        if (typeof Navigator !== 'function' || typeof Navigator.prototype.sendBeacon !== 'function') return;
        const nativeSendBeacon = Navigator.prototype.sendBeacon;
        define(Navigator.prototype, 'sendBeacon', {
            value: function sendBeacon(...args) {
                return isUnloading() ? false : apply(nativeSendBeacon, this, args);
            },
            writable: true, enumerable: true, configurable: true,
        });
    });
    attempt(() => {
        if (typeof globalThis.fetch !== 'function' || typeof Request !== 'function') return;
        const nativeFetch = globalThis.fetch;
        const NativeRequest = Request;
        const keepaliveDescriptor = describe(Request.prototype, 'keepalive');
        const keepaliveOf = keepaliveDescriptor && keepaliveDescriptor.get;
        define(globalThis, 'fetch', {
            value: function fetch(...args) {
                if (!isUnloading()) return apply(nativeFetch, this, args);
                let request;
                try {
                    request = new NativeRequest(...args);
                } catch (error) {
                    return Promise.reject(error);
                }
                if (!keepaliveOf || apply(keepaliveOf, request, [])) {
                    return Promise.reject(new TypeError('Failed to fetch'));
                }
                return apply(nativeFetch, this, [request]);
            },
            writable: true, enumerable: true, configurable: true,
        });
    });
})();
"""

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
                # Response facts only: dispatch and block facts travel in `request_evidence`,
                # and every reader of this field rejects anything but a response fact.
                "evidence": sorted(
                    (request_evidence or {}).get((method, request_url), frozenset())
                    & HTTP_RESPONSE_EVIDENCE
                    or {"response_unknown"}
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
    for field in fields:
        encoded = field.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return f"v2:{digest.hexdigest()}"


def _serialize_provenance(item: AssetProvenance) -> dict[str, str]:
    payload = {
        "url": item.url,
        "initiator": item.initiator,
        "load_context": item.load_context,
        "method": item.method.value,
    }
    if item.document_base_url:
        payload["document_base_url"] = item.document_base_url
    return payload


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
    document_base_url = resume_document_base_url(payload, _MAX_RESUME_REFERENCE_FIELD_LENGTH)
    if (
        not isinstance(initiator, str)
        or not isinstance(load_context, str)
        or len(initiator) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or len(load_context) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or document_base_url is None
    ):
        return None
    return AssetProvenance(
        url=url.strip(),
        initiator=initiator,
        load_context=load_context,
        method=method,
        document_base_url=document_base_url,
    )


def _primary_provenance(ref: JSReference) -> AssetProvenance:
    return AssetProvenance(
        url=ref.url,
        initiator=ref.initiator,
        load_context=ref.load_context,
        method=ref.method,
        document_base_url=ref.document_base_url,
    )


def _merge_reference_provenance(target: JSReference, source: JSReference) -> bool:
    """Add the source's discovery paths to the target; true when the target changed.

    A path the target already has gains the document base URL only the source recorded.
    """
    primary = _primary_provenance(target).identity()
    known = {item.identity(): index for index, item in enumerate(target.provenance)}
    changed = False
    for item in [_primary_provenance(source), *source.provenance]:
        key = item.identity()
        if key == primary:
            if item.document_base_url and not target.document_base_url:
                target.document_base_url = item.document_base_url
                changed = True
            if key not in known:
                continue
        index = known.get(key)
        if index is None:
            known[key] = len(target.provenance)
            target.provenance.append(item)
            changed = True
        elif item.document_base_url and not target.provenance[index].document_base_url:
            target.provenance[index] = item
            changed = True
    target.provenance.sort(key=AssetProvenance.identity)
    return changed


class _RequestPolicyBlock(Exception):
    """Expected browser request rejection with a telemetry-safe reason."""


def _is_main_document_request(request: Any) -> bool:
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


def _is_navigation_request(request: Any) -> bool:
    """A document navigation of any frame (main frame, iframe, popup)."""
    if str(getattr(request, "resource_type", "")) != "document":
        return False
    navigation_marker = getattr(request, "is_navigation_request", None)
    try:
        return not callable(navigation_marker) or bool(navigation_marker())
    except Exception:
        return False


class _UnroutedRequest:
    """The request shape `_record_blocked_request` reads, for traffic the context route never
    sees: a page's WebSocket and a redirect hop of a document navigation."""

    def __init__(self, method: str, resource_type: str, url: str) -> None:
        self.method = method
        self.resource_type = resource_type
        self.url = url


def _log_guard_failure(task: asyncio.Task[None]) -> None:
    """Consume and log the outcome of a popup's navigation-hop guard installation."""
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        logger.debug("Navigation hop guard could not be installed on a popup", exc_info=error)


def _scan_script_routes(body: bytes) -> RouteScan:
    """Client-route patterns one script body declares (pure; safe to run in a thread)."""
    return extract_route_paths(
        body.decode("utf-8", errors="replace"),
        limit=_MAX_SCRIPT_ROUTE_PATTERNS,
    )


def _is_location_independent(link: str) -> bool:
    """True when ``link`` names the same URL from every page of an origin."""
    return link.startswith("/") or _URL_SCHEME.match(link) is not None


def _route_mount_from_links(link_paths: list[str], patterns: dict[str, str]) -> str | None:
    """Directory under which the page's own links expose the routes its bundles declare.

    A link to ``/portal/users`` next to a declared ``/users`` shows that the router is mounted
    at ``/portal/``. Every link votes once, with the longest route it ends with; the most common
    mount wins (ties: the shortest). ``None`` when no link matches a declared route.
    """
    static_routes = sorted(
        (
            pattern
            for pattern in patterns
            if pattern != "/" and not is_parameterized_route(pattern)
        ),
        key=lambda pattern: (-len(pattern), pattern),
    )
    votes: dict[str, int] = {}
    for path in link_paths:
        trimmed = path.rstrip("/")
        for pattern in static_routes:
            if trimmed.endswith(pattern):
                mount = trimmed[: len(trimmed) - len(pattern)] + "/"
                votes[mount] = votes.get(mount, 0) + 1
                break
    if not votes:
        return None
    return min(votes, key=lambda mount: (-votes[mount], len(mount), mount))


def _route_mount_from_base(page_url: str, document_base: str) -> str | None:
    """Directory named by a same-origin ``<base href>``, else ``None``."""
    base, page = urlparse(document_base), urlparse(page_url)
    if (
        base.scheme not in {"http", "https"}
        or base.scheme != page.scheme
        or base.netloc.lower() != page.netloc.lower()
    ):
        return None
    return base.path[: base.path.rfind("/") + 1] or "/"


def _route_mount_from_scripts(page_url: str, script_url: str) -> str:
    """Deployment directory shared by a page and the same-origin script declaring its routes."""
    page, script = urlparse(page_url), urlparse(script_url)
    if page.scheme != script.scheme or page.netloc.lower() != script.netloc.lower():
        return "/"
    shared: list[str] = []
    for page_segment, script_segment in zip(
        page.path.split("/")[1:],
        script.path.split("/")[1:-1],
        strict=False,
    ):
        if not page_segment or page_segment != script_segment:
            break
        shared.append(page_segment)
    return "/" + "".join(segment + "/" for segment in shared)


def _mounted_route(mount: str, path: str) -> str:
    """``path`` as served below ``mount``; a route already written with its mount is kept."""
    if mount == "/" or path.startswith(mount) or path == mount.rstrip("/"):
        return path
    return mount + path.lstrip("/")


class _CachedScript:
    """One replayable script response: status, headers as received, decoded and sealed body."""

    __slots__ = ("status", "headers", "body", "body_ref")

    def __init__(
        self,
        status: int,
        headers: dict[str, str],
        body: bytes,
        body_ref: JSReferenceBodyRef | None,
    ) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        self.body_ref = body_ref


class _ScriptResponseCache:
    """Script responses this collector already received, replayed instead of requested again.

    Playwright turns the browser's HTTP cache off while request interception is active, and the
    security route has to stay installed for the whole collection. Every further document that
    references the same bundle - the next crawled page, a route opened as a document - would
    therefore download it from the target again. This cache stands in for the browser's: a
    plain script GET whose response the server allowed to be stored is answered locally. It is
    bounded in size and lives as long as its collector. Request policy (scope, request-URL check,
    redirect limits, the state-change guard) is evaluated before a lookup, exactly as for a request
    that goes out to the network.
    """

    def __init__(self, max_bytes: int) -> None:
        self._entries: dict[tuple[str, str], _CachedScript] = {}
        self._max_bytes = max(0, max_bytes)
        self._size = 0
        # Identifies replayed responses so their bodies are not captured and stored again.
        self._marker = uuid.uuid4().hex

    @staticmethod
    def _key(request: Any) -> tuple[str, str] | None:
        """Cache identity of a plain script GET; ``None`` for any other request."""
        try:
            if (
                str(request.resource_type) != "script"
                or str(request.method).upper() != "GET"
            ):
                return None
            headers = {
                str(name).lower(): str(value)
                for name, value in dict(getattr(request, "headers", None) or {}).items()
            }
            url = str(request.url).split("#", 1)[0]
        except Exception:
            return None
        if not url.startswith(("http://", "https://")):
            return None
        if _CONDITIONAL_REQUEST_HEADERS.intersection(headers):
            return None
        # A CORS-mode request carries Origin (a classic script request does not): a response is
        # replayed only to the origin it was served to, which is what `Vary: Origin` requires.
        return url, headers.get("origin", "")

    @staticmethod
    def _storable(headers: dict[str, str]) -> bool:
        """May a private cache keep this response and reuse it within one scan?

        Required: nothing forbids storing or reuse (``no-store``, ``no-cache``, a zero
        ``max-age``, cookies, a ``Vary`` on anything the cache key does not cover) and the
        server described the representation as reusable, either with a freshness lifetime or
        with a validator. A validator-only response would be revalidated by a browser; within
        the minutes of one scan the first copy is used instead of asking again.
        """
        if "set-cookie" in headers or "set-cookie2" in headers:
            return False
        if "no-cache" in headers.get("pragma", "").lower():
            return False
        varies_on = {
            token.strip().lower()
            for token in headers.get("vary", "").split(",")
            if token.strip()
        }
        if not varies_on <= _REPLAYABLE_VARY_TOKENS:
            return False
        fresh = False
        for directive in headers.get("cache-control", "").lower().split(","):
            name, _, value = directive.strip().partition("=")
            if name in {"no-store", "no-cache"}:
                return False
            if name == "max-age":
                try:
                    if int(value.strip().strip('"')) <= 0:
                        return False
                except ValueError:
                    return False
                fresh = True
            elif name == "immutable":
                fresh = True
        return fresh or "etag" in headers or "last-modified" in headers

    def lookup(self, request: Any) -> _CachedScript | None:
        key = self._key(request)
        return self._entries.get(key) if key is not None else None

    def replay_headers(self, entry: _CachedScript) -> dict[str, str]:
        """Headers for fulfilling a request from ``entry`` (the body is already decoded)."""
        headers = {
            name: value
            for name, value in entry.headers.items()
            if name not in _UNREPLAYABLE_RESPONSE_HEADERS
        }
        headers[_SCRIPT_CACHE_MARKER_HEADER] = self._marker
        return headers

    def replayed(self, response: Any) -> _CachedScript | None:
        """The entry behind a response this cache produced itself, else ``None``."""
        try:
            if response.headers.get(_SCRIPT_CACHE_MARKER_HEADER) != self._marker:
                return None
            key = self._key(response.request)
        except Exception:
            return None
        return self._entries.get(key) if key is not None else None

    def admit(
        self,
        response: Any,
        body: bytes,
        body_ref: JSReferenceBodyRef | None,
    ) -> None:
        """Keep one captured script response if a browser cache would be allowed to."""
        try:
            key = self._key(response.request)
            status = _response_status(response)
            headers = {
                str(name).lower(): str(value)
                for name, value in dict(response.headers or {}).items()
            }
        except Exception:
            return
        if (
            key is None
            or key in self._entries
            or status != 200
            or _SCRIPT_CACHE_MARKER_HEADER in headers
            or not self._storable(headers)
            or len(body) > self._max_bytes - self._size
        ):
            return
        self._entries[key] = _CachedScript(status, headers, body, body_ref)
        self._size += len(body)

    def clear(self) -> None:
        self._entries.clear()
        self._size = 0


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
        WebSocketRoute,
        async_playwright,
    )
    from playwright.async_api import (
        TimeoutError as PlaywrightTimeoutError,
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
    if ref.document_base_url:
        payload["document_base_url"] = ref.document_base_url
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
        document_base_url=resume_document_base_url(payload, _MAX_RESUME_REFERENCE_FIELD_LENGTH) or "",
        method=method,
        headers=dict(headers) if isinstance(headers, dict) else {},
        captured_content=captured_content,
        captured_status_code=captured_status_code,
        body_ref=body_ref,
        provenance=provenance,
    )


class _ContextLifecycle:
    """Keep route ownership and admission tied to one browser context."""

    def __init__(self, context: BrowserContext) -> None:
        self.context = context
        self.accepting = True
        # The scope the context was created for; the SOCKS proxy admits a host only while every
        # accepting context's scope admits it (see HeadlessCollector._socks_host_allowed).
        self.scope: ScopePolicy | None = None
        # Pages (by id) whose document redirect hops are judged by `_guard_navigation_hops`.
        self.guarded_pages: set[int] = set()
        self.route_tasks: set[asyncio.Task[Any]] = set()
        self.settling_routes: set[asyncio.Task[Any]] = set()
        self.listeners: list[tuple[Any, str, Callable[..., Any]]] = []
        self.close_task: asyncio.Task[None] | None = None
        self.closed = False


class _NavigationDocument:
    """Observe one requested main document without evaluating or navigating it."""

    def __init__(self, page: Page, url: str) -> None:
        self.page = page
        self.url = normalize_url(url)
        self.request: Request | None = None
        self.response: Response | None = None
        self.committed = False
        self.dom_ready = False
        self._root_seen = False
        self._active = True
        self._listeners = (
            ("request", self._on_request),
            ("response", self._on_response),
            ("framenavigated", self._on_frame),
            ("domcontentloaded", self._on_dom_ready),
        )
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("framenavigated", self._on_frame)
        page.on("domcontentloaded", self._on_dom_ready)

    def _on_request(self, request: Request) -> None:
        if not self._active:
            return
        try:
            if not request.is_navigation_request() or request.frame is not self.page.main_frame:
                return
            self.committed = self.dom_ready = False
            self.response = None
            parent = request.redirected_from
            if not self._root_seen:
                self._root_seen = True
                if parent is None and normalize_url(request.url) == self.url:
                    self.request = request
            elif self.request is not None and parent is self.request:
                self.request = request
            else:
                # A later, unrelated main-document navigation invalidates the proof.
                self.request = None
        except Exception:
            self.request = None
            self.committed = self.dom_ready = False

    def _on_response(self, response: Response) -> None:
        if not self._active:
            return
        try:
            if self.request is not None and response.request is self.request:
                self.response = response
        except Exception:
            self.response = None

    def _on_frame(self, frame: Any) -> None:
        if not self._active or frame is not self.page.main_frame:
            return
        self.dom_ready = False
        frame_url = normalize_url(frame.url)
        self.committed = (
            self.response is not None
            and bool(frame_url)
            and frame_url == normalize_url(self.response.url)
        )

    def _on_dom_ready(self, _page: Page | None = None) -> None:
        if self._active and self.committed:
            self.dom_ready = True

    def close(self) -> None:
        self._active = False
        remove_listener = getattr(self.page, "remove_listener", None)
        if callable(remove_listener):
            for event, callback in self._listeners:
                remove_listener(event, callback)


_PENDING_PLAYWRIGHT_CLEANUPS: set[_PlaywrightStartup] = set()
_PENDING_CONTEXT_CLOSES: set[asyncio.Task[None]] = set()


class _PlaywrightStartup:
    """Keep startup and its one eventual stop alive beyond a caller's cleanup budget."""

    def __init__(self, manager: Any) -> None:
        self.manager = manager
        self.task: asyncio.Task[Playwright] = asyncio.create_task(manager.start())
        self.cleanup_task: asyncio.Task[None] | None = None
        self.closed = False

    def begin_cleanup(self) -> asyncio.Task[None]:
        if self.cleanup_task is None:
            # asyncio only keeps weak task references. Ownership must survive a failed
            # __aenter__ even if the caller immediately drops the collector.
            _PENDING_PLAYWRIGHT_CLEANUPS.add(self)
            self.cleanup_task = asyncio.create_task(self._stop_after_start())
            self.cleanup_task.add_done_callback(self._on_cleanup_done)
        return self.cleanup_task

    async def _stop_after_start(self) -> None:
        try:
            playwright = await asyncio.shield(self.task)
        except asyncio.CancelledError:
            # An independently cancelled start does not establish that the manager
            # can exit safely. Retain the owner as incomplete instead of guessing.
            raise
        except BaseException:
            # Startup settled with an error. Best-effort context exit can still close
            # an initialized connection; a failed exit remains explicitly owned.
            await self.manager.__aexit__(None, None, None)
        else:
            # Calling manager exit before start settles can poison Playwright's exit
            # flag before its subprocess pipes exist. Never stop a pending startup.
            await playwright.stop()
        self.closed = True

    def _on_cleanup_done(self, task: asyncio.Task[None]) -> None:
        if not task.cancelled():
            task.exception()
        if self.closed:
            _PENDING_PLAYWRIGHT_CLEANUPS.discard(self)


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
    # While the state-change guard is armed (route exploration and interactive clicking) only
    # these methods pass: HTTP defines GET and HEAD as safe. Every other verb - POST, PUT, PATCH,
    # DELETE, WebDAV (PROPFIND, MKCOL, LOCK, ...), cache (PURGE), custom verbs and an explicit
    # OPTIONS request - may change server state and is held for confirmation (blocked by
    # default), so the scan never changes the target's state on its own initiative.
    # A CORS preflight needs no exception in practice: with this route installed, Chromium
    # neither sends a preflight nor hands one to the route. `_passes_state_change_guard` still
    # lets a browser-generated preflight through, should a browser ever route one.
    # Not covered, by construction: a WebSocket upgrade never reaches an HTTP route (Playwright
    # routes HTTP only). A page's WebSocket goes through the WebSocket route, which applies the
    # request-URL and scope decisions of an HTTP request and closes a refused socket, but not this
    # guard: an admitted socket is observed through the page's `websocket` event, and what the
    # application sends over it is outside the guard. `navigator.sendBeacon` and `<a ping>` arrive
    # here as POST requests of resource type "ping" and are held.
    _SAFE_HTTP_METHODS = frozenset({"GET", "HEAD"})
    # Request types through which the scanner's own UI driving navigates or calls the application;
    # while it drives the page, such a request to a session-ending target is held whatever its
    # method (`_session_ending_block`).
    _SESSION_GUARDED_RESOURCE_TYPES = frozenset({"document", "xhr", "fetch", "ping"})
    _CORS_PREFLIGHT_HEADER = "access-control-request-method"
    _LOCAL_SCHEMES = frozenset({"about", "blob", "data"})
    _MAX_BLOCKED_REQUESTS = 100
    _MAX_STATE_CHANGE_ATTEMPTS = 100
    _MAX_RUNTIME_PROGRESS_NOTIFICATIONS = 64

    def __init__(
        self,
        crawler_config: CrawlerConfig,
        auth_config: AuthConfig | None = None,
        flat_credential_origins: frozenset[tuple[str, str, int]] | None = None,
        *,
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
        # Origins the run-wide flat credentials were established for. `None` keeps the legacy
        # behaviour of applying them to whatever origin this collector visits; the orchestrator
        # passes the run's scope so the crawl lanes withhold exactly what the request path does.
        self._flat_credential_origins = flat_credential_origins
        self.rate_limiter = rate_limiter
        self._body_sink = body_sink
        # F-05: the scan's limit policy (shared bypass ledger) and the scope of the context being
        # crawled. Without a bound policy the collector judges with its own crawler configuration;
        # without a scope (a body captured outside `collect`) every URL keeps its limits.
        self._limit_policy: CollectionLimitPolicy | None = None
        self._limit_scope: ScopePolicy | None = None
        self._unbounded_body_capture_admitted = 0
        self._playwright: Playwright | None = None
        self._playwright_startup: _PlaywrightStartup | None = None
        self._browser: Browser | None = None
        self._socks_proxy: ValidatingSocksProxy | None = None
        self._proxy_lock = asyncio.Lock()
        self._request_semaphore = asyncio.Semaphore(max(1, self.config.max_concurrent))
        self._body_capture_semaphore = asyncio.Semaphore(max(1, self.config.max_concurrent))
        self._response_body_queue: asyncio.Queue[
            tuple[Response, JSReference]
        ] = asyncio.Queue(maxsize=_captured_body_queue_depth(self.config))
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
        self._resume_loaded: bool = False
        self._collection_finished: bool = False
        self._admission_closed = False
        self._navigation_fallback_reason: str | None = None
        self._response_body_draining = 0
        self._context_lifecycles: dict[int, _ContextLifecycle] = {}
        self._cleanup_tasks: set[asyncio.Task[Any]] = set()
        self._active_cleanup_deadline: float | None = None
        self._progress_tasks: set[asyncio.Task[None]] = set()
        self._response_body_tasks: set[asyncio.Task[None]] = set()
        self._response_body_expected_cancellations: set[asyncio.Task[None]] = set()
        self._response_body_failure: BaseException | None = None
        self._response_observer: ServerInfoObserver | None = None
        self._observation_tasks: set[asyncio.Task[None]] = set()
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
        # Collection state that outlives one page. Like the runtime observations above it is not
        # part of the per-page resume cursor and survives `reset_resume_state`.
        self._script_cache = _ScriptResponseCache(_SCRIPT_CACHE_MAX_BYTES)
        # script URL -> (route patterns it declares, whether its scan stopped at a bound)
        self._script_routes: dict[str, tuple[tuple[str, ...], bool]] = {}
        self._script_route_count = 0
        self._script_routes_overflow = False
        # Addresses (without a trailing slash) this collector has opened: pages it loaded and
        # routes it visited. A route is opened once per crawl, not once per crawled page.
        self._opened_route_keys: set[str] = set()
        # Per-page route-exploration bookkeeping (reset together with the resume cursor).
        self._route_document_base: str | None = None
        # Loaded document URL -> its `<base href>` when that differs from the document URL;
        # scripts captured in that document record it (`JSReference.document_base_url`).
        self._document_base_urls: dict[str, str] = {}
        self._route_exploration_started = False
        self._script_request_count = 0
        self._unsettled_scripts: dict[Any, int] = {}
        # Set by a multi-page caller that needs this page's links: they are read from the page
        # `collect` has loaded anyway instead of opening the same URL a second time.
        self.capture_page_links = False
        self._captured_page_links: tuple[Any, str | None] | None = None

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
        startup = self._playwright_startup
        if (
            self._browser is not None
            or self._playwright is not None
            or (startup is not None and not startup.closed)
            or self._has_pending_cleanup()
        ):
            raise RuntimeError("headless collector is initialized or has incomplete driver cleanup")
        self._active_cleanup_deadline = None
        startup = _PlaywrightStartup(async_playwright())
        self._playwright_startup = startup
        try:
            playwright = await asyncio.shield(startup.task)
            self._playwright = playwright
            self._browser = await playwright.chromium.launch(
                headless=True,
                args=list(_SCAN_BROWSER_ARGS),
            )
        except BaseException:
            # __aenter__ failed, so teardown will not run. Bound this caller's wait
            # without cancelling the owned startup or its one eventual driver stop.
            try:
                await self._await_playwright_cleanup(startup, self._begin_cleanup())
            except BaseException:
                logger.debug("Browser driver cleanup after setup failure incomplete", exc_info=True)
            finally:
                self._playwright = None
                if startup.closed:
                    self._playwright_startup = None
            raise

    async def teardown(self) -> None:
        """Close browser."""
        deadline = self._begin_cleanup()
        failure: BaseException | None = None
        self._admission_closed = True
        self._collection_finished = True
        self._script_cache.clear()
        for lifecycle in list(self._context_lifecycles.values()):
            self._seal_context(lifecycle.context)
        try:
            await self._cancel_response_body_workers(deadline=deadline)
        except BaseException as exc:
            failure = exc
        try:
            if await self._cancel_tasks(self._progress_tasks | self._observation_tasks, deadline):
                raise asyncio.TimeoutError("headless progress callbacks did not stop")
        except BaseException as exc:
            if failure is None:
                failure = exc
        for lifecycle in list(self._context_lifecycles.values()):
            try:
                await self._close_context(lifecycle.context, deadline=deadline)
            except BaseException as exc:
                if failure is None:
                    failure = exc
        try:
            if self._browser:
                await self._await_cleanup(self._browser.close(), deadline)
        except BaseException as exc:
            if failure is None:
                failure = exc
        finally:
            try:
                await self._await_cleanup(self._close_socks_proxy(), deadline)
            except BaseException as exc:
                if failure is None:
                    failure = exc
            finally:
                # Always stop the Playwright driver even if browser.close() raised
                # (e.g. the browser already crashed) -- otherwise the driver
                # subprocess leaks.
                try:
                    if self._playwright_startup is not None:
                        await self._await_playwright_cleanup(self._playwright_startup, deadline)
                    elif self._playwright:
                        await self._await_cleanup(self._playwright.stop(), deadline)
                except BaseException as exc:
                    if failure is None:
                        failure = exc
                finally:
                    self._browser = None
                    self._playwright = None
                    if self._playwright_startup is not None and self._playwright_startup.closed:
                        self._playwright_startup = None
        if failure is None and self._has_pending_cleanup():
            failure = asyncio.TimeoutError("headless cleanup remains incomplete")
        if failure is not None:
            raise failure
        self._active_cleanup_deadline = None

    def _navigation_timeout_ms(self, deadline: float | None) -> float:
        if deadline is None:
            return int(self.config.page_timeout * 1000)
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("headless navigation attempt deadline exceeded")
        if self.config.page_timeout > 0:
            remaining = min(remaining, self.config.page_timeout)
        # Playwright interprets zero as unlimited: do not truncate a positive
        # sub-millisecond remainder to zero.
        return remaining * 1000

    async def _navigate_page_attempt(self, page: Page, url: str) -> Response | None:
        budget = self.config.navigation_attempt_timeout
        deadline = None if budget is None else monotonic() + budget
        document = None if deadline is None else _NavigationDocument(page, url)
        try:
            try:
                timeout = self._navigation_timeout_ms(deadline)
                with observed_span("wait", component="headless_navigation_networkidle"):
                    return await page.goto(url, wait_until="networkidle", timeout=timeout)
            except Exception as exc:
                if self._terminal_navigation_block is not None:
                    raise
                logger.debug(
                    "networkidle wait failed for %s, trying domcontentloaded: %s", url, exc
                )
                if (
                    document is not None
                    and isinstance(exc, (asyncio.TimeoutError, PlaywrightTimeoutError))
                    and document.committed
                ):
                    status = _response_status(document.response)
                    if document.dom_ready or (status is not None and status >= 400):
                        with observed_span("wait", component="headless_navigation_reuse_ready"):
                            return document.response
                    timeout = self._navigation_timeout_ms(deadline)
                    with observed_span("wait", component="headless_navigation_domcontentloaded_wait"):
                        await page.wait_for_load_state("domcontentloaded", timeout=timeout)
                    if not document.committed or self._terminal_navigation_block is not None:
                        raise RuntimeError("navigation document changed during fallback wait") from exc
                    return document.response
                timed_out = isinstance(exc, (asyncio.TimeoutError, PlaywrightTimeoutError))
                reason = (
                    "legacy_timeout" if timed_out else "legacy_error"
                ) if deadline is None else (
                    "timeout_without_commit_proof" if timed_out else "navigation_error"
                )
                timeout = self._navigation_timeout_ms(deadline)
                self._navigation_fallback_reason = reason
                with observed_span("wait", component="headless_navigation_fallback_" + reason):
                    return await page.goto(url, wait_until="domcontentloaded", timeout=timeout)
        finally:
            self._navigation_fallback_reason = None
            if document is not None:
                try:
                    document.close()
                except Exception:
                    logger.debug("Failed to remove navigation observer", exc_info=True)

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
        if self._has_pending_cleanup():
            raise RuntimeError("Previous headless cleanup has not completed")
        self._active_cleanup_deadline = None
        if not self._resume_loaded:
            self.reset_resume_state()
        self._resume_loaded = False
        self._collection_finished = False
        self._admission_closed = False
        self._captured_page_links = None

        if not self._browser:
            await self.setup()

        # Create browser context with auth
        context = await self._create_context(url, scope)
        self._active_context = context

        try:
            page = await context.new_page()
            self._active_page = page
            await self._guard_navigation_hops(context, page, scope)

            # Set up response handler
            self._add_context_listener(
                context, page, "response", lambda res: self._on_response(res, url, scope)
            )
            # enh7: capture runtime WebSocket endpoints (pure observation, no state change).
            self._add_context_listener(context, page, "websocket", self._on_websocket)
            if self.config.explore_routes:
                # Route exploration waits for the script requests its own actions start.
                self._add_context_listener(context, page, "request", self._on_page_request)
                self._add_context_listener(
                    context, page, "requestfinished", self._on_page_request_settled
                )
                self._add_context_listener(
                    context, page, "requestfailed", self._on_page_request_settled
                )

            seen_urls: set[str] = set()
            async for ref in self._drain_discovered_refs(scope, seen_urls):
                yield ref

            # Retries preserve policy/backoff. The optional attempt budget is shared
            # across wait strategies; the default retains legacy per-strategy timeouts.
            navigation_succeeded = False
            resume_url = self._current_page_url or url
            self._terminal_navigation_block = None
            terminal_http_status: int | None = None
            transient_http_status: int | None = None
            attempts = max(0, self.config.max_retries) + 1
            for attempt in range(attempts):
                try:
                    navigation_response = await self._navigate_page_attempt(page, resume_url)
                    status = _response_status(navigation_response)
                    if status is not None and self._is_transient_http_status(status):
                        transient_http_status = status
                        if attempt + 1 < attempts:
                            with observed_span("wait", component="headless_retry_backoff"):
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
                except Exception as exc:
                    if self._terminal_navigation_block is not None:
                        break
                    if attempt + 1 >= attempts:
                        logger.warning("Failed to navigate to %s: %s", resume_url, exc)
                    else:
                        with observed_span("wait", component="headless_retry_backoff"):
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
            await self._note_document_base(page)

            # Wait a bit for late-loading scripts
            with observed_span("wait", component="headless_postload_wait"):
                await asyncio.sleep(self.config.headless_wait_time)

            if self.capture_page_links:
                await self._capture_page_links(page)

            # Explore routes if enabled
            if self.config.explore_routes:
                await self._explore_routes(page, url, scope)

            self._discovered_refs_complete = True
            await self._wait_for_response_bodies()
            await self._notify_progress()
            await self._read_runtime_signals(page)

            async for ref in self._drain_discovered_refs(scope, seen_urls):
                yield ref

        finally:
            active_failure = sys.exc_info()[1]
            deadline = self._begin_cleanup()
            self._admission_closed = True
            lifecycle = self._seal_context(context)
            body_failure: BaseException | None = None
            progress_failure: BaseException | None = None
            cleanup_failure: BaseException | None = None
            try:
                try:
                    await self._stop_context_routes(lifecycle, deadline)
                except BaseException as exc:
                    cleanup_failure = exc
                try:
                    await self._wait_for_response_bodies(deadline=deadline)
                except BaseException as exc:
                    body_failure = exc
                try:
                    await self._wait_for_progress_notifications(deadline=deadline)
                except BaseException as exc:
                    progress_failure = exc
                if (
                    self._runtime_progress_dirty or self._ref_progress_dirty
                ) and self.on_progress is not None:
                    self._runtime_progress_dirty = False
                    self._ref_progress_dirty = False
                    try:
                        await self._await_cleanup(self._notify_progress(), deadline)
                    except BaseException as exc:
                        if progress_failure is None:
                            progress_failure = exc
            finally:
                self._collection_finished = True
                self._active_page = None
                self._active_context = None
                try:
                    await self._close_context(context, deadline=deadline)
                except BaseException as exc:
                    if cleanup_failure is None:
                        cleanup_failure = exc
                if not self._has_pending_cleanup():
                    self.reset_resume_state()
            if active_failure is None:
                if body_failure is not None:
                    raise body_failure
                if progress_failure is not None:
                    raise progress_failure
                if cleanup_failure is not None:
                    raise cleanup_failure
                # A settled page may be followed by further pages or a later teardown.
                # Interrupted cleanup retains its deadline so teardown cannot renew it.
                self._active_cleanup_deadline = None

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
        if self._collection_finished or self._admission_closed:
            return
        context = self._active_context
        lifecycle = self._context_lifecycle(context) if context is not None else None
        try:
            websocket_url = _valid_runtime_url(getattr(ws, "url", None), websocket=True)
            if websocket_url is None:
                return
            was_truncated = self._runtime_observation_truncated
            changed = self._record_websocket_fact(websocket_url, "request_sent")

            def _record_frame(fact: str) -> None:
                if (
                    self._collection_finished
                    or self._admission_closed
                    or (lifecycle is not None and not lifecycle.accepting)
                ):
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
                if (
                    not self._collection_finished
                    and not self._admission_closed
                    and (lifecycle is None or lifecycle.accepting)
                ) and self._record_websocket_fact(
                    websocket_url, "socket_error"
                ):
                    self._schedule_runtime_observation_progress()

            if context is None:
                ws.on("framesent", _record_sent)
                ws.on("framereceived", _record_received)
                ws.on("socketerror", _record_error)
            else:
                for event, callback in (
                    ("framesent", _record_sent),
                    ("framereceived", _record_received),
                    ("socketerror", _record_error),
                ):
                    self._add_context_listener(context, ws, event, callback)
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
        self._route_document_base = None
        self._document_base_urls = {}
        self._route_exploration_started = False
        self._unsettled_scripts = {}
        self._progress_failure = None
        self._logged_progress_task_ids.clear()
        self._ref_progress_event_count = 0
        self._ref_progress_dirty = False
        self._ref_progress_scheduled = False
        self._response_body_queue = asyncio.Queue(
            maxsize=_captured_body_queue_depth(self.config)
        )
        self._response_body_capture_discovered = 0
        self._response_body_capture_admitted = 0
        self._unbounded_body_capture_admitted = 0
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

    def _cleanup_deadline(self) -> float:
        timeout = self.config.cleanup_timeout_s
        if timeout is None:
            timeout = self._response_body_drain_timeout()
        return monotonic() + timeout

    def _begin_cleanup(self) -> float:
        if self.config.cleanup_timeout_s is None:
            return self._cleanup_deadline()
        if self._active_cleanup_deadline is None:
            self._active_cleanup_deadline = self._cleanup_deadline()
        return self._active_cleanup_deadline

    def _cleanup_remaining(self, deadline: float, *, cancelling: bool = False) -> float:
        # One shared, short cancellation allowance, never a fresh timeout per task.
        if cancelling and self.config.cleanup_timeout_s is None:
            deadline += min(0.1, self._response_body_drain_timeout())
        return max(0.0, deadline - monotonic())

    def _has_pending_cleanup(self) -> bool:
        startup = self._playwright_startup
        return (
            startup is not None and startup.cleanup_task is not None and not startup.closed
        ) or any(
            not task.done()
            for tasks in (
                self._cleanup_tasks,
                self._response_body_tasks,
                self._progress_tasks,
                self._observation_tasks,
                *(state.route_tasks for state in self._context_lifecycles.values()),
            )
            for task in tasks
        ) or any(not state.accepting for state in self._context_lifecycles.values())

    def _on_cleanup_task_done(self, task: asyncio.Task[Any]) -> None:
        self._cleanup_tasks.discard(task)
        if not task.cancelled():
            task.exception()

    async def _await_playwright_cleanup(
        self, startup: _PlaywrightStartup, deadline: float,
    ) -> None:
        # Playwright marks its manager exited before shutdown finishes. Unlike
        # ordinary cleanup operations, cancelling this stop cannot safely be retried.
        task = startup.begin_cleanup()
        _, pending = await asyncio.wait({task}, timeout=self._cleanup_remaining(deadline))
        if pending:
            raise asyncio.TimeoutError("headless driver cleanup deadline exceeded")
        task.result()

    async def _await_cleanup(self, operation: Awaitable[Any], deadline: float) -> Any:
        """Bound an await without waiting indefinitely for cancellation acknowledgement."""
        async def _run() -> Any:
            return await operation

        task = asyncio.create_task(_run())
        self._cleanup_tasks.add(task)
        task.add_done_callback(self._on_cleanup_task_done)
        try:
            _, pending = await asyncio.wait(
                {task}, timeout=self._cleanup_remaining(deadline)
            )
            if pending:
                raise asyncio.TimeoutError("headless cleanup deadline exceeded")
            return task.result()
        finally:
            if not task.done():
                task.cancel()
                await asyncio.wait(
                    {task}, timeout=self._cleanup_remaining(deadline, cancelling=True)
                )

    async def _cancel_tasks(
        self, tasks: set[asyncio.Task[Any]], deadline: float,
        *, wait_only: Collection[asyncio.Task[Any]] = (),
    ) -> set[asyncio.Task[Any]]:
        pending = {task for task in tasks if not task.done()}
        for task in pending:
            if task not in wait_only:
                task.cancel()
        if pending:
            _, pending = await asyncio.wait(
                pending, timeout=self._cleanup_remaining(deadline, cancelling=True)
            )
        return pending

    async def _stop_context_routes(self, lifecycle: _ContextLifecycle, deadline: float) -> None:
        # Cancel policy waits, but let Playwright acknowledge terminal route commands.
        # Cancelling one after Chromium accepts it can leave the dispatcher waiting forever.
        if await self._cancel_tasks(
            lifecycle.route_tasks, deadline, wait_only=lifecycle.settling_routes,
        ):
            raise asyncio.TimeoutError("headless route callbacks did not stop")

    def _context_lifecycle(self, context: BrowserContext) -> _ContextLifecycle:
        key = id(context)
        lifecycle = self._context_lifecycles.get(key)
        if lifecycle is None:
            lifecycle = _ContextLifecycle(context)
            self._context_lifecycles[key] = lifecycle
        return lifecycle

    def _add_context_listener(
        self,
        context: BrowserContext,
        emitter: Any,
        event: str,
        callback: Callable[..., Any],
    ) -> None:
        lifecycle = self._context_lifecycle(context)

        def _while_open(*args: Any, **kwargs: Any) -> Any:
            if lifecycle.accepting:
                return callback(*args, **kwargs)
            return None

        emitter.on(event, _while_open)
        lifecycle.listeners.append((emitter, event, _while_open))

    def _seal_context(self, context: BrowserContext) -> _ContextLifecycle:
        lifecycle = self._context_lifecycle(context)
        lifecycle.accepting = False
        for emitter, event, callback in lifecycle.listeners:
            remove_listener = getattr(emitter, "remove_listener", None)
            if callable(remove_listener):
                try:
                    remove_listener(event, callback)
                except Exception:
                    logger.debug("Failed to remove headless listener", exc_info=True)
        lifecycle.listeners.clear()
        return lifecycle

    def _release_closed_context(self, lifecycle: _ContextLifecycle) -> None:
        if lifecycle.closed and not any(not task.done() for task in lifecycle.route_tasks):
            self._context_lifecycles.pop(id(lifecycle.context), None)

    def _on_context_close_done(
        self, lifecycle: _ContextLifecycle, task: asyncio.Task[None],
    ) -> None:
        _PENDING_CONTEXT_CLOSES.discard(task)
        if not task.cancelled() and task.exception() is None:
            lifecycle.closed = True
        self._release_closed_context(lifecycle)

    async def _close_context(
        self, context: BrowserContext, *, deadline: float | None = None
    ) -> None:
        deadline = self._cleanup_deadline() if deadline is None else deadline
        lifecycle = self._seal_context(context)
        failure: BaseException | None = None
        try:
            await self._stop_context_routes(lifecycle, deadline)
        except BaseException as exc:
            failure = exc
        try:
            # Keep the sealed security route installed until close finishes. Removing
            # it first would allow requests to bypass policy while the page is live.
            if lifecycle.close_task is None:
                # Playwright marks a context closing before its first await; retrying
                # a cancelled close can return without ever closing the context.
                # Keep one owned close alive while bounding only the caller's wait.
                task = asyncio.create_task(context.close())
                lifecycle.close_task = task
                _PENDING_CONTEXT_CLOSES.add(task)
                task.add_done_callback(
                    lambda done: self._on_context_close_done(lifecycle, done)
                )
            await self._await_cleanup(asyncio.shield(lifecycle.close_task), deadline)
            # A late request can enter the sealed handler while context.close() is in flight.
            await self._stop_context_routes(lifecycle, deadline)
        except BaseException as exc:
            if failure is None:
                failure = exc
        else:
            self._release_closed_context(lifecycle)
        if failure is not None:
            raise failure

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
        queue = self._response_body_queue
        while not queue.empty():
            response, ref = await queue.get()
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
                queue.task_done()

    async def _cancel_response_body_workers(self, *, deadline: float | None = None) -> None:
        """Cancel timed-out workers and account for every body not yet captured."""
        deadline = self._cleanup_deadline() if deadline is None else deadline
        pending = [task for task in self._response_body_tasks if not task.done()]
        self._response_body_expected_cancellations.update(pending)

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
        if await self._cancel_tasks(set(pending), deadline):
            raise asyncio.TimeoutError("headless response body workers did not stop")
        self._response_body_tasks.difference_update(pending)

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

    async def _wait_for_response_bodies(self, *, deadline: float | None = None) -> None:
        # Count only captures actually accepted during this drain interval.
        # This is not a count of every late browser request or unique JS URL.
        self._response_body_draining += 1
        try:
            with observed_span("wait", component="headless_response_body_drain"):
                await self._drain_response_bodies(deadline=deadline)
                await self._finish_observations(deadline)
        finally:
            self._response_body_draining -= 1

    def _observe_response(self, response: Response) -> None:
        """Report a response the target really sent; reading its details must not hold up the page."""
        if self._response_observer is None:
            return
        details = self._response_observer.observe_browser_response(
            response, replayed=self._script_cache.replayed(response) is not None)
        if details is not None:
            task = asyncio.create_task(details)
            self._observation_tasks.add(task)
            task.add_done_callback(self._observation_tasks.discard)

    async def _read_runtime_signals(self, page: Page) -> None:
        """Read the page's own global names. It is the last thing a page is asked for: a page can
        keep the answer from coming, and then nothing else is lost."""
        if self._response_observer is None:
            return
        from bundleInspector.core.server_info.runtime_signals import (
            RUNTIME_SIGNALS_SCRIPT,
            decode_runtime_signals,
        )

        try:
            payload = await asyncio.wait_for(page.evaluate(RUNTIME_SIGNALS_SCRIPT), _RUNTIME_SIGNALS_TIMEOUT_S)
            self._response_observer.observe_runtime(page.url, decode_runtime_signals(payload))
        except Exception:
            logger.debug("page signals were not available", exc_info=True)

    async def _finish_observations(self, deadline: float | None) -> None:
        """Give the details of observed responses a short time; what is late is given up."""
        if not self._observation_tasks:
            return
        limit = monotonic() + _OBSERVATION_DRAIN_S
        deadline = limit if deadline is None else min(limit, deadline)
        await asyncio.wait(self._observation_tasks, timeout=max(0.0, deadline - monotonic()))
        await self._cancel_tasks(self._observation_tasks, deadline)

    async def _drain_response_bodies(self, *, deadline: float | None = None) -> None:
        """Drain bounded browser-body workers before publishing reference cursors."""
        # Normal collection retains its existing body-drain budget. Finalization
        # supplies the shared cleanup deadline explicitly.
        if deadline is None:
            deadline = monotonic() + self._response_body_drain_timeout()
        failure = self._response_body_failure
        self._response_body_failure = None
        if not self._response_body_queue.empty():
            self._start_response_body_workers()
        try:
            await self._await_cleanup(self._response_body_queue.join(), deadline)
        except asyncio.TimeoutError:
            logger.warning("timed out draining browser response bodies")
            await self._cancel_response_body_workers(deadline=deadline)
        while self._response_body_tasks:
            pending = list(self._response_body_tasks)
            await self._await_cleanup(
                asyncio.gather(*pending, return_exceptions=True), deadline
            )
            self._response_body_tasks.difference_update(pending)
            for task in pending:
                result = None if task.cancelled() else task.exception()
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
        self._route_explored_count = self.config.clamp_route_count(explored_count)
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
            state["browser_storage_state"] = deepcopy(self._browser_storage_state)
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

        for field, attribute in (
            ("state_change_attempt_count", "_state_change_attempt_count"),
            ("state_change_attempts_dropped", "_state_change_attempts_dropped"),
            ("blocked_state_change_count", "_blocked_state_change_count"),
        ):
            raw_count = payload.get(field, 0)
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
        # Route exploration leaves the address bar on whatever route it opened last, possibly a
        # client-only one the server cannot serve; a resumed collection restarts from the page
        # as it was loaded.
        if self._active_page is not None and not self._route_exploration_started:
            page_url = str(getattr(self._active_page, "url", "") or "").strip()
            if page_url:
                self._current_page_url = page_url
        context = self._active_context
        if context is not None and hasattr(context, "storage_state"):
            try:
                storage_state = await context.storage_state()
            except Exception as e:
                logger.debug(f"Failed to snapshot browser storage state: {e}")
            else:
                if (
                    not self._collection_finished
                    and self._active_context is context
                    and isinstance(storage_state, dict)
                ):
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
        """Return bounded telemetry with the original URLs of blocked browser requests."""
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
        """Map WebSocket schemes to their HTTP equivalents for shared request-URL/origin policy."""
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        mapped_scheme = {"http": "http", "https": "https", "ws": "http", "wss": "https"}.get(
            scheme
        )
        if mapped_scheme is None or not parsed.netloc:
            return None
        return urlunsplit((mapped_scheme, parsed.netloc, parsed.path, parsed.query, ""))

    def bind_limit_policy(self, policy: CollectionLimitPolicy) -> None:
        """Use the scan's limit policy for every request decision of this collector."""
        self._limit_policy = policy

    def bind_response_observer(self, observer: ServerInfoObserver) -> None:
        """Report every response the browser receives for the server information of the scan."""
        self._response_observer = observer if observer.active else None

    def _limits_for(self, scope: ScopePolicy | None) -> CollectionLimitPolicy:
        if self._limit_policy is not None:
            return self._limit_policy.bind_scope(scope)
        return CollectionLimitPolicy(self.config, scope)

    def _counted_redirect_hops(self, request: Request, limits: CollectionLimitPolicy) -> int:
        """The hops of ``request``'s redirect chain that count toward ``max_redirects``.

        A hop between two unbounded (first-party) URLs does not count (F-05 §6.2); the walk has
        the same cycle and traversal bounds as ``_redirect_hops``.
        """
        current: Any = request
        seen: set[int] = set()
        counted = 0
        traversed = 0
        while True:
            source = getattr(current, "redirected_from", None)
            if source is None:
                return counted
            marker = id(source)
            if marker in seen:
                raise ValueError("cyclic redirect chain")
            seen.add(marker)
            traversed += 1
            if traversed > REDIRECT_CEILING + 1:
                return counted
            source_url = str(getattr(source, "url", "") or "")
            target_url = str(getattr(current, "url", "") or "")
            if limits.hop_counts(
                self._mapped_network_url(source_url) or source_url,
                self._mapped_network_url(target_url) or target_url,
            ):
                counted += 1
            current = source

    @staticmethod
    def _redirect_hops(request: Request, limit: int) -> int:
        """Count a Playwright redirect chain with cycle and traversal bounds."""
        current = getattr(request, "redirected_from", None)
        seen: set[int] = set()
        hops = 0
        traversal_limit = min(REDIRECT_CEILING, max(0, limit)) + 1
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
        """Keep the original telemetry URL, subject to a scalar size bound."""
        return url[:2048]

    def _record_blocked_request(
        self, request: Request | _UnroutedRequest, reason: str,
    ) -> None:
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
                connect_timeout=max(0.1, self.config.request_timeout),
                max_clients=self.config.max_concurrent,
                is_host_allowed=self._socks_host_allowed,
                on_connected=None if self._response_observer is None else self._response_observer.observe_peer,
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

    def _socks_host_allowed(self, host: str) -> bool:
        """Transport backstop for browser traffic the context route never sees.

        A connection is admitted only while some context accepts requests and every accepting
        context's scope admits its host (`ScopePolicy.is_host_allowed`, a necessary condition of
        the route's own scope check, so no routed in-scope request is refused here). A sealed or
        closing context admits nothing, so a request a page starts during teardown cannot leave.
        """
        scopes = [
            lifecycle.scope
            for lifecycle in self._context_lifecycles.values()
            if lifecycle.accepting
        ]
        return bool(scopes) and all(
            scope is not None and scope.is_host_allowed(host) for scope in scopes
        )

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
                await self._await_cleanup(
                    self._close_socks_proxy(), self._begin_cleanup()
                )
            except BaseException:
                logger.debug("Failed to close SOCKS proxy after context failure", exc_info=True)
            raise

        lifecycle = self._context_lifecycle(context)
        lifecycle.scope = scope
        self._limit_scope = scope
        limits = self._limits_for(scope)

        # Per-origin resolution, not the flat fields: a run configured with `auth.per_origin`
        # has empty flat credentials, so reading those crawled every site unauthenticated.
        target_credentials = self.auth.collector_credentials_for(
            target_origin, flat_origins=self._flat_credential_origins
        )
        configured_auth_headers = (
            {} if target_credentials is None else target_credentials.get_auth_headers()
        )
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

        async def _settle_route(command: Awaitable[None]) -> None:
            task = asyncio.current_task()
            if task is not None:
                lifecycle.settling_routes.add(task)
            await command

        async def _abort_route(route: Route) -> None:
            try:
                await _settle_route(route.abort())
            except Exception as exc:
                # A normal callback return leaves Playwright waiting for a successful
                # command. A stale interception can no longer acknowledge even an abort.
                logger.debug("Could not abort intercepted request", exc_info=True)
                raise asyncio.CancelledError("Playwright route could not be aborted") from exc

        async def _dispatch_route(route: Route, request: Request) -> None:
            if not lifecycle.accepting:
                await _abort_route(route)
                return
            # Capture the navigation strategy when this route enters, before a
            # policy wait. Count only confirmed continue_ completions below;
            # a goto call or an aborted request is not a dispatched request.
            fallback_reason = (
                self._navigation_fallback_reason if _is_main_document_request(request) else None
            )
            request_url = str(getattr(request, "url", "") or "")
            request_headers = {
                name: value
                for name, value in dict(getattr(request, "headers", {}) or {}).items()
                if name.lower() not in configured_header_names
            }
            scheme = (urlparse(request_url).scheme or "").lower()
            if scheme in self._LOCAL_SCHEMES:
                await _settle_route(route.continue_(headers=request_headers))
                return
            mapped_url = self._mapped_network_url(request_url)
            if mapped_url is None:
                self._record_blocked_request(request, "unsupported network scheme")
                await _abort_route(route)
                return
            try:
                # Only a document navigation's hops between unbounded URLs go uncounted (F-05
                # §6.2); Chromium never routes a script or XHR redirect hop, which keeps its
                # former treatment here.
                navigation_hops = limits.enabled and _is_navigation_request(request)
                redirect_hops = self._redirect_hops(
                    request,
                    REDIRECT_CEILING if navigation_hops else self.config.max_redirects,
                )
                if redirect_hops and not self.config.follow_redirects:
                    raise _RequestPolicyBlock("redirects are disabled")
                if redirect_hops > REDIRECT_CEILING:
                    raise _RequestPolicyBlock("redirect_ceiling")
                counted_hops = (
                    self._counted_redirect_hops(request, limits)
                    if navigation_hops and redirect_hops
                    else redirect_hops
                )
                if counted_hops > self.config.max_redirects:
                    raise _RequestPolicyBlock("redirect limit exceeded")
                is_safe, _ = is_url_safe(mapped_url)
                if not is_safe:
                    raise _RequestPolicyBlock("invalid request URL")
                if not scope.is_allowed(mapped_url):
                    raise _RequestPolicyBlock("URL is outside configured scope")
                session_block = self._session_ending_block(request, redirect_hops, mapped_url)
                if session_block is not None:
                    raise _RequestPolicyBlock(session_block)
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
                and not self._passes_state_change_guard(request)
                and not await self._confirm_state_change(request)
            ):
                await _abort_route(route)
                return

            cached_script = self._script_cache.lookup(request)
            if cached_script is not None:
                # The target already served this script to this collector under the same
                # policy: answer locally instead of downloading it again.
                try:
                    await _settle_route(
                        route.fulfill(
                            status=cached_script.status,
                            headers=self._script_cache.replay_headers(cached_script),
                            body=cached_script.body,
                        )
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._record_blocked_request(
                        request,
                        f"request dispatch failed: {type(exc).__name__}",
                    )
                    await _abort_route(route)
                return

            if normalized_origin(mapped_url) == target_origin:
                for _, (name, value) in auth_by_lower.items():
                    request_headers[name] = value
            continued = False
            try:
                # The request spacing is awaited before a request slot is taken, so a request
                # that waits for its host never holds a slot another host's request could use;
                # an unbounded (first-party) request does not wait at all (F-05 §9.2).
                if not lifecycle.accepting:
                    await _abort_route(route)
                    return
                if self.rate_limiter is not None:
                    if limits.paced(mapped_url):
                        with observed_span("wait", component="headless_rate_limit_wait"):
                            await self.rate_limiter.acquire(mapped_url)
                    else:
                        limits.record_bypass("unpaced", mapped_url, 1)
                async with self._request_semaphore:
                    if not lifecycle.accepting:
                        await _abort_route(route)
                        return
                    await _settle_route(route.continue_(headers=request_headers))
                    continued = True
                if fallback_reason is not None:
                    with observed_span(
                        "download", component="headless_fallback_dispatch_" + fallback_reason,
                    ):
                        pass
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
                if not continued:
                    await _abort_route(route)

        async def _route_handler(route: Route, request: Request) -> None:
            task = asyncio.current_task()
            if task is not None:
                lifecycle.route_tasks.add(task)
            try:
                await _dispatch_route(route, request)
            except asyncio.CancelledError:
                if lifecycle.accepting or task in lifecycle.settling_routes:
                    raise
                # Cancellation of an owned callback during shutdown is expected.
                # Do not turn it into an unhandled Playwright callback exception.
                await _abort_route(route)
            finally:
                if task is not None:
                    lifecycle.settling_routes.discard(task)
                    lifecycle.route_tasks.discard(task)
                self._release_closed_context(lifecycle)

        async def _dispatch_websocket(websocket: WebSocketRoute) -> None:
            url = str(getattr(websocket, "url", "") or "")
            reason = (
                self._request_policy_block(url, scope)
                if lifecycle.accepting
                else "browser context is closing"
            )
            if reason is None:
                # The page's socket connects through Playwright's in-page WebSocket and the
                # validating SOCKS proxy; messages pass through unchanged.
                try:
                    websocket.connect_to_server()
                except Exception:
                    # The page or context closed after the decision; the socket stays unconnected.
                    logger.debug("Admitted WebSocket could not be connected", exc_info=True)
                return
            self._record_blocked_request(_UnroutedRequest("GET", "websocket", url), reason)
            try:
                await websocket.close(code=1008, reason="blocked by the scan's request policy")
            except asyncio.CancelledError:
                raise
            except Exception:
                # The page or context closed after the decision; no socket is left to close.
                return

        async def _websocket_route_handler(websocket: WebSocketRoute) -> None:
            task = asyncio.current_task()
            if task is not None:
                lifecycle.route_tasks.add(task)
            try:
                await _dispatch_websocket(websocket)
            except asyncio.CancelledError:
                if lifecycle.accepting:
                    raise
            finally:
                if task is not None:
                    lifecycle.route_tasks.discard(task)
                self._release_closed_context(lifecycle)

        try:
            # Before any page exists: the policy script runs in every frame of the context.
            await context.add_init_script(script=_SCAN_CONTEXT_POLICY_SCRIPT)
            # The jar holds a configured `Cookie` header's pairs too; the route handler never
            # forwards that header itself.
            target_cookies = (
                {} if target_credentials is None else target_credentials.request_cookies()
            )
            if target_cookies:
                cookie_url = self._origin_url(target_origin)
                cookies: list[SetCookieParam] = [
                    {
                        "name": name,
                        "value": value,
                        "url": cookie_url,
                        "secure": target_origin[0] == "https",
                    }
                    for name, value in target_cookies.items()
                ]
                await context.add_cookies(cookies)
            await context.route("**/*", _route_handler)
            await context.route_web_socket("**/*", _websocket_route_handler)
        except BaseException:
            deadline = self._begin_cleanup()
            try:
                await self._close_context(context, deadline=deadline)
            except BaseException:
                logger.debug("Failed to close partially initialized context", exc_info=True)
            finally:
                try:
                    await self._await_cleanup(
                        self._close_socks_proxy(), deadline
                    )
                except BaseException:
                    logger.debug("Failed to close context proxy", exc_info=True)
            raise
        return context

    def _navigation_hop_block(
        self, url: str, hop: int, scope: ScopePolicy, counted: int | None = None,
    ) -> str | None:
        """Why a redirect hop of a document navigation must not be followed, or None.

        The route's own decision for a request that continues a redirect (`_dispatch_route`),
        which Playwright never hands to the route for a hop: the redirect policy, the request-URL
        check, the scope and the session filter. ``hop`` is the hop's position in its chain (held
        to the 20-hop ceiling); ``counted`` - by default ``hop`` - the hops so far that count
        toward ``max_redirects`` (a hop between two unbounded URLs does not, F-05 §6.2).
        """
        if not self.config.follow_redirects:
            return "redirects are disabled"
        if hop > REDIRECT_CEILING:
            return "redirect_ceiling"
        if (hop if counted is None else counted) > self.config.max_redirects:
            return "redirect limit exceeded"
        reason = self._request_policy_block(url, scope)
        if reason is not None:
            return reason
        if is_session_ending_target(url):
            return "redirect target would end the session"
        return None

    async def _guard_navigation_hops(
        self, context: BrowserContext, page: Page, scope: ScopePolicy,
    ) -> None:
        """Judge every redirect hop of ``page``'s document navigations before it is sent.

        Playwright continues a redirect hop without calling the context route, so a navigation the
        route admitted could be redirected anywhere - to a logout page, outside the scope. A second
        request interceptor on the page's own DevTools session pauses its document requests (main
        frame and in-process frames): a hop the route would refuse fails before it is sent, every
        other document request continues at once (the route judges first requests). Popups the
        page opens get the same guard.
        """
        lifecycle = self._context_lifecycle(context)
        guarded = lifecycle.guarded_pages
        if id(page) in guarded:
            return
        guarded.add(id(page))
        session = await context.new_cdp_session(page)
        target = await session.send("Target.getTargetInfo")
        # A page target's id is the id of its main frame.
        main_frame_id = str(((target or {}).get("targetInfo") or {}).get("targetId") or "")
        limits = self._limits_for(scope)
        # Per navigation: (hops, counted hops, chain, URL of the latest request).
        chains: dict[str, tuple[int, int, RedirectChain, str]] = {}

        async def _on_paused(event: dict[str, Any]) -> None:
            task = asyncio.current_task()
            if task is not None:
                lifecycle.route_tasks.add(task)
            request_id = event.get("requestId")
            settled = False
            try:
                if not isinstance(request_id, str):
                    return
                reason: str | None = None
                url = str((event.get("request") or {}).get("url") or "")
                if not lifecycle.accepting:
                    reason = "browser context is closing"
                elif url.startswith(("http://", "https://")):
                    parent = event.get("redirectedRequestId")
                    key = str(event.get("networkId") or request_id)
                    previous = chains.pop(str(event.get("networkId") or parent), None) if parent else None
                    hops, counted, chain, previous_url = previous or (
                        0, 0, limits.redirect_chain(self.config.max_redirects), "",
                    )
                    if parent:
                        hops += 1
                        if not previous_url or limits.hop_counts(previous_url, url):
                            counted += 1
                        reason = self._navigation_hop_block(url, hops, scope, counted)
                    reason = reason or chain.admit(url)
                    if reason is None:
                        if key not in chains and len(chains) >= _MAX_GUARDED_NAVIGATIONS:
                            chains.pop(next(iter(chains)))
                        chains[key] = (hops, counted, chain, url)
                elif event.get("redirectedRequestId"):
                    reason = self._navigation_hop_block(url, 1, scope)
                if reason is None:
                    settled = True
                    await session.send("Fetch.continueRequest", {"requestId": request_id})
                    return
                method = str((event.get("request") or {}).get("method") or "GET")
                self._record_blocked_request(_UnroutedRequest(method, "document", url), reason)
                if (
                    event.get("redirectedRequestId")
                    and main_frame_id
                    and event.get("frameId") == main_frame_id
                ):
                    self._terminal_navigation_block = reason
                settled = True
                await session.send(
                    "Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"}
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.debug("Navigation hop guard could not settle a paused request", exc_info=True)
                if not settled and isinstance(request_id, str):
                    # No decision was reached: fail closed rather than leave the request paused.
                    try:
                        await session.send(
                            "Fetch.failRequest", {"requestId": request_id, "errorReason": "Failed"}
                        )
                    except Exception:
                        logger.debug("Paused request could not be failed", exc_info=True)
            finally:
                if task is not None:
                    lifecycle.route_tasks.discard(task)
                self._release_closed_context(lifecycle)

        session.on("Fetch.requestPaused", _on_paused)
        await session.send(
            "Fetch.enable",
            {"patterns": [{"urlPattern": "*", "resourceType": "Document", "requestStage": "Request"}]},
        )

        def _on_popup(popup: Page) -> None:
            task = asyncio.ensure_future(self._guard_navigation_hops(context, popup, scope))
            task.add_done_callback(_log_guard_failure)

        self._add_context_listener(context, page, "popup", _on_popup)

    def _session_ending_block(
        self, request: Request, redirect_hops: int, url: str,
    ) -> str | None:
        """Why ``request`` would end the scan's session, or None.

        Navigation candidates are filtered before the scanner opens them; this judges the requests
        that actually happen. While the scanner drives the page (route exploration, interactive
        clicks), every navigation and API request it induces is judged, whatever its method, so a
        control that navigates or calls a logout endpoint from script is held. Scripts and other
        subresources are not judged: a chunk named after a logout view is code. Playwright never
        hands a redirect hop to the route (`_guard_navigation_hops` judges the hops of document
        navigations); a hop of a navigation that does reach the route is refused the same way.
        """
        hop_of_navigation = bool(redirect_hops) and _is_navigation_request(request)
        induced = (
            self._suppress_mutations
            and str(getattr(request, "resource_type", "") or "")
            in self._SESSION_GUARDED_RESOURCE_TYPES
        )
        if not (hop_of_navigation or induced) or not is_session_ending_target(url):
            return None
        if hop_of_navigation:
            return "redirect target would end the session"
        return "request induced by UI exploration would end the session"

    def _request_policy_block(self, url: str, scope: ScopePolicy) -> str | None:
        """The route's request-URL and scope decisions for a URL the route never sees.

        Used for a page's WebSocket (a ws/wss URL is judged as its HTTP equivalent) and for a
        redirect hop of a document navigation.
        """
        mapped_url = self._mapped_network_url(url)
        if mapped_url is None:
            return "unsupported network scheme"
        try:
            is_safe, _ = is_url_safe(mapped_url)
            if not is_safe:
                return "invalid request URL"
            if not scope.is_allowed(mapped_url):
                return "URL is outside configured scope"
        except Exception as exc:
            return f"request validation failed: {type(exc).__name__}"
        return None

    @classmethod
    def _passes_state_change_guard(cls, request: Request) -> bool:
        """Whether an armed state-change guard lets ``request`` through without confirmation.

        Only the safe methods pass, and an OPTIONS request only when the browser generated it as
        a CORS preflight: it then carries ``Access-Control-Request-Method``, a forbidden header
        page script cannot set, and asks for permission without acting. The request the
        preflight announces is judged on its own method when it arrives.
        """
        method = str(getattr(request, "method", "") or "").strip().upper()
        if method in cls._SAFE_HTTP_METHODS:
            return True
        if method != "OPTIONS":
            return False
        headers = getattr(request, "headers", None) or {}
        return any(
            isinstance(name, str) and name.lower() == cls._CORS_PREFLIGHT_HEADER
            for name in headers
        )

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
        if self._collection_finished or self._admission_closed:
            return
        url = response.url
        self._observe_response(response)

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
        replayed = self._script_cache.replayed(response)
        body_method = getattr(response, "body", None)
        if replayed is not None or callable(body_method):
            self._response_body_capture_discovered += 1
            # F-05 §11: unbounded (first-party) bodies are admitted first. A third-party body is
            # admitted while the bodies of every kind stay below `max_js_files`, as before; a
            # first-party body while the first-party bodies do, so third-party bodies admitted
            # earlier never displace it.
            unbounded = self._limits_for(scope).unbounded(ref.url)
            admitted_so_far = (
                self._unbounded_body_capture_admitted
                if unbounded
                else self._response_body_capture_admitted
            )
            if (
                not self.config.admits_asset(admitted_so_far)
                or (replayed is None and self._response_body_queue.full())
            ):
                self._response_body_capture_dropped += 1
                if not self._response_body_first_dropped_url:
                    self._response_body_first_dropped_url = ref.url
                return
            self._response_body_capture_admitted += 1
            if unbounded:
                self._unbounded_body_capture_admitted += 1
            if replayed is not None:
                # These exact bytes were captured and sealed when the target served them.
                self._register_discovered_ref(
                    ref.model_copy(
                        update={
                            "headers": dict(replayed.headers),
                            "body_ref": replayed.body_ref,
                            "captured_content": (
                                None if replayed.body_ref is not None else replayed.body
                            ),
                            "captured_status_code": replayed.status,
                        }
                    )
                )
                return
            self._response_body_queue.put_nowait((response, ref))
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
            if self._collection_finished:
                return
            body = ref.captured_content or b""
            await self._note_script_routes(ref.url, body)
            if self._collection_finished:
                return
            ref = await self._seal_reference_body(ref)
            if not self._collection_finished:
                self._script_cache.admit(response, body, ref.body_ref)
                self._register_discovered_ref(ref)
                if self._response_body_draining:
                    with observed_span("receive", component="headless_body_capture_during_drain"):
                        pass

    async def _note_script_routes(self, script_url: str, body: bytes) -> None:
        """Remember the client routes one captured script declares, for route exploration."""
        if (
            not body
            or not self.config.explore_routes
            or not self.config.admits_route(0)
            or script_url in self._script_routes
        ):
            return
        try:
            if len(body) <= _ROUTE_SCAN_INLINE_BYTES:
                scan = _scan_script_routes(body)
            else:
                scan = await asyncio.to_thread(_scan_script_routes, body)
        except Exception as exc:
            logger.debug("route extraction failed for %s: %s", script_url, exc)
            return
        if (not scan.paths and not scan.truncated) or script_url in self._script_routes:
            return
        if len(self._script_routes) >= _MAX_ROUTE_SCRIPTS:
            self._script_routes_overflow = True
            return
        kept = scan.paths[: max(0, _MAX_SCRIPT_ROUTE_PATTERNS - self._script_route_count)]
        if len(kept) < len(scan.paths):
            self._script_routes_overflow = True
        self._script_routes[script_url] = (kept, scan.truncated)
        self._script_route_count += len(kept)

    async def _capture_page_links(self, page: Page) -> None:
        """Read the loaded page's links, and its markup for resume, for a multi-page caller."""
        try:
            payload = await page.evaluate(_PAGE_LINKS_SCRIPT)
        except Exception as exc:
            logger.debug("Failed to read the links of the loaded page: %s", exc)
            return
        html: str | None = None
        try:
            content = await page.content()
        except Exception as exc:
            logger.debug("Failed to snapshot the loaded page: %s", exc)
        else:
            html = content if isinstance(content, str) else None
        self._captured_page_links = (payload, html)

    def take_page_links(self) -> tuple[Any, str | None] | None:
        """Hand over, once, the link payload and markup captured by the last ``collect``."""
        captured, self._captured_page_links = self._captured_page_links, None
        return captured

    def _on_page_request(self, request: Request) -> None:
        """Track the page's script requests so a route action can wait for what it started."""
        try:
            if _is_main_document_request(request):
                # A new top-level document abandons the scripts its predecessor was still
                # loading; the browser reports neither completion nor failure for those.
                self._unsettled_scripts.clear()
                return
            if str(request.resource_type) != "script":
                return
        except Exception:
            return
        self._script_request_count += 1
        if len(self._unsettled_scripts) < _MAX_UNSETTLED_SCRIPTS:
            self._unsettled_scripts[request] = self._script_request_count

    def _on_page_request_settled(self, request: Request) -> None:
        self._unsettled_scripts.pop(request, None)

    async def _settle_scripts(self, issued_after: int, timeout: float) -> None:
        """Wait, bounded, until the scripts requested after ``issued_after`` have arrived."""
        deadline = monotonic() + timeout
        while monotonic() < deadline and any(
            sequence > issued_after for sequence in self._unsettled_scripts.values()
        ):
            await asyncio.sleep(_ROUTE_SETTLE_POLL)

    async def _capture_response_body(
        self,
        response: Response,
        ref: JSReference,
    ) -> bool:
        """Reuse the browser-authenticated JS body without persisting browser credentials.

        The body limit is the URL's (F-05 §7.1): ``crawler.max_file_size`` for a bounded URL,
        the storage ceiling for an unbounded (first-party) one.
        """
        try:
            limits = self._limits_for(self._limit_scope)
            body_limit = limits.max_body_bytes(ref.url)
            content_length = response.headers.get("content-length")
            if content_length and int(content_length) > body_limit:
                self._record_terminal_failure(
                    ref.url,
                    "browser response exceeded body limit",
                    "browser_response_too_large",
                )
                return False
            async with self._body_capture_semaphore:
                body = await response.body()
            if len(body) <= body_limit:
                limits.record_body_size(ref.url, len(body))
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
            ref = self._with_document_base(await self._seal_reference_body(
                self._discovered_refs[self._discovered_ref_index]
            ))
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
        if self._admission_closed:
            self._ref_progress_dirty = True
            return
        self._ref_progress_event_count += 1
        if self._ref_progress_event_count & (self._ref_progress_event_count - 1):
            return
        self._ref_progress_dirty = True
        if self._ref_progress_scheduled:
            return
        self._start_ref_progress_task()

    def _start_ref_progress_task(self) -> None:
        if self._collection_finished or self._admission_closed:
            return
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
                expected_cancel = isinstance(exc, asyncio.CancelledError) and self._admission_closed
                if self._progress_failure is None and not expected_cancel:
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
        if self._admission_closed:
            return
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

    async def _wait_for_progress_notifications(self, *, deadline: float | None = None) -> None:
        """Drain any in-flight progress callbacks before tearing state down."""
        deadline = self._cleanup_deadline() if deadline is None else deadline
        while self._progress_tasks:
            tasks = list(self._progress_tasks)
            try:
                await self._await_cleanup(
                    asyncio.gather(*tasks, return_exceptions=True), deadline
                )
            except BaseException:
                await self._cancel_tasks(self._progress_tasks, deadline)
                raise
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

        The tool's own UI driving (route-link clicks, in-app route navigation AND interactive
        button/tab clicks) can make the app fire state-changing requests. The guard is armed
        for the ENTIRE exploration phase (not per action) so every route action and interactive
        click is covered, plus a trailing settle to catch a slightly-deferred request before
        disarming. Requests the app fires OUTSIDE this phase (initial page load) are not
        touched, preserving normal rendering and detection.
        """
        # Arm the guard for the REST of this page's lifetime, not just the exploration phase: a
        # click handler can schedule a state-changing request via setTimeout that fires AFTER the
        # settle below, so disarming here would let that deferred mutation through. It is reset at
        # the start of each new page's _create_context, so the next page's initial load is unaffected.
        self._suppress_mutations = True
        self._route_exploration_started = True
        await self._explore_routes_impl(page, base_url, scope)
        await asyncio.sleep(0.5)  # settle: catch promptly-deferred click-induced requests
        # Scripts requested by the last actions, or held back by the rate limiter, are still on
        # their way; closing the page now would abandon them.
        await self._settle_scripts(0, self._response_body_capture_timeout())

    async def _note_document_base(self, page: Page) -> None:
        """Remember the loaded document's base URL when it is not the document URL (F02-8)."""
        document_url = self._current_page_url
        base = await self._document_base(page)
        if (
            base
            and base != document_url
            and len(base) <= _MAX_RESUME_REFERENCE_FIELD_LENGTH
            and urlparse(base).scheme in {"http", "https"}
        ):
            self._document_base_urls[document_url] = base

    def _with_document_base(self, ref: JSReference) -> JSReference:
        """The reference with the base URL of each loaded document it was captured in."""
        bases = self._document_base_urls
        if not bases:
            return ref
        document_base_url = ref.document_base_url or bases.get(ref.load_context, "")
        provenance = [
            item
            if item.document_base_url or item.load_context not in bases
            else item.model_copy(update={"document_base_url": bases[item.load_context]})
            for item in ref.provenance
        ]
        if document_base_url == ref.document_base_url and provenance == ref.provenance:
            return ref
        return ref.model_copy(
            update={"document_base_url": document_base_url, "provenance": provenance}
        )

    async def _document_base(self, page: Page) -> str:
        """The page's ``<base href>`` as resolved by the browser, or an empty string."""
        if self._route_document_base is None:
            try:
                value = await page.evaluate(_DOCUMENT_BASE_SCRIPT)
            except Exception as e:
                logger.debug(f"Failed to read the document base: {e}")
                value = ""
            self._route_document_base = value if isinstance(value, str) else ""
        return self._route_document_base

    async def _script_route_candidates(
        self,
        page: Page,
        base_url: str,
        scope: ScopePolicy,
        known_links: list[str],
    ) -> tuple[list[str], bool]:
        """Client routes this page's bundles declare that are neither queued nor explored yet.

        Returns the candidates, as root-relative paths in an order that does not depend on
        network timing, and whether a route scan stopped at a bound (more routes exist than are
        known here). A parameterized route is used only when ``route_param_placeholder`` is
        configured. The root route, a route that ends the session and anything outside the
        page's origin or the scope are never candidates.
        """
        # Bodies still in the capture queue belong to scripts the page has already loaded.
        await self._wait_for_response_bodies()
        try:
            return await self._declared_route_candidates(page, base_url, scope, known_links)
        except Exception as e:
            # Declared routes are an addition to link exploration; failing to derive them
            # must not cost the page its links or its scripts.
            logger.debug(f"Failed to derive client routes for {base_url}: {e}")
            return [], False

    async def _declared_route_candidates(
        self,
        page: Page,
        base_url: str,
        scope: ScopePolicy,
        known_links: list[str],
    ) -> tuple[list[str], bool]:
        declared: dict[str, str] = {}
        truncated = self._script_routes_overflow
        for script_url in sorted({ref.url for ref in self._discovered_refs}):
            patterns, scan_truncated = self._script_routes.get(script_url, ((), False))
            truncated = truncated or scan_truncated
            for pattern in patterns:
                declared.setdefault(pattern, script_url)
        if not declared:
            return [], truncated

        page_url = self._current_page_url or base_url
        base_netloc = urlparse(base_url).netloc.lower()
        known = set(self._opened_route_keys)
        link_paths: list[str] = []
        for link in known_links:
            resolved = normalize_url(link, base_url)
            if not resolved:
                continue
            known.add(resolved.rstrip("/"))
            parsed = urlparse(resolved)
            if parsed.netloc.lower() == base_netloc:
                link_paths.append(parsed.path)
        # Where the router is mounted: where the page's own links point, else the declared
        # document base, else the directory the page shares with the declaring script.
        mount = _route_mount_from_links(link_paths, declared)
        if mount is None:
            mount = _route_mount_from_base(page_url, await self._document_base(page))

        candidates: list[str] = []
        for pattern in sorted(declared, key=lambda item: (item.count("/"), item)):
            path = expand_route_pattern(pattern, self.config.route_param_placeholder)
            if path is None or path == "/" or is_session_ending_target(path):
                continue
            candidate = _mounted_route(
                mount
                if mount is not None
                else _route_mount_from_scripts(page_url, declared[pattern]),
                path,
            )
            full_url = normalize_url(candidate, base_url)
            if not full_url or full_url.rstrip("/") in known:
                continue
            if (
                urlparse(full_url).netloc.lower() != base_netloc
                or not scope.is_allowed(full_url)
                or self.config.page_host_excluded(full_url)
            ):
                continue
            known.add(full_url.rstrip("/"))
            candidates.append(candidate)
        return candidates, truncated

    async def _navigate_in_app(self, page: Page, full_url: str) -> bool:
        """Ask the application's own router for ``full_url``; report whether the page reacted.

        A reaction is a script request (the route's lazy chunk) or a changed DOM (a view
        rendered from code that was already loaded).
        """
        issued_before = self._script_request_count
        try:
            signature = await page.evaluate(_IN_APP_NAVIGATION_SCRIPT, full_url)
        except Exception as e:
            logger.debug(f"In-app navigation to {full_url} failed: {e}")
            return False
        if not isinstance(signature, str):
            return False
        await asyncio.sleep(_ROUTE_REACTION_DELAY)
        await self._settle_scripts(issued_before, _ROUTE_SETTLE_TIMEOUT)
        if self._script_request_count != issued_before:
            return True
        try:
            return bool(await page.evaluate(_DOM_SIGNATURE_SCRIPT) != signature)
        except Exception as e:
            logger.debug(f"Failed to inspect the page after in-app navigation: {e}")
            return False

    async def _open_route(self, page: Page, full_url: str, base_url: str) -> None:
        """Open a same-origin route that has no usable link on the current page.

        In-app navigation comes first: the router loads the route's lazy chunks into the
        current document, so nothing that is already loaded is requested again. Only when the
        page does not react at all - no router, one that ignores foreign history entries, or a
        document outside the application - is the route loaded as a document.
        """
        if await self._navigate_in_app(page, full_url):
            return

        issued_before = self._script_request_count
        status: int | None = None
        try:
            response = await page.goto(full_url, wait_until="domcontentloaded", timeout=5000)
        except Exception as e:
            logger.debug(f"Failed to load route {full_url}: {e}")
            loaded = False
        else:
            loaded = True
            status = _response_status(response)
            await asyncio.sleep(0.3)
            try:
                await page.wait_for_load_state("networkidle", timeout=5000)
            except Exception as e:
                logger.debug(f"Network idle timeout after loading route {full_url}: {e}")
            await self._settle_scripts(issued_before, _ROUTE_SETTLE_TIMEOUT)
        if not loaded or (status is not None and status >= 400):
            # The route is not served as a document. Reopen the application so that this and
            # the following candidates are tried inside it instead of on an error page; the
            # earlier in-app attempt may have run on a document that is not the application.
            try:
                await page.goto(base_url, wait_until="domcontentloaded", timeout=5000)
            except Exception as e:
                logger.debug(f"Failed to navigate back to {base_url}: {e}")
                return
            await asyncio.sleep(0.3)
            await self._navigate_in_app(page, full_url)

    async def _explore_routes_impl(
        self,
        page: Page,
        base_url: str,
        scope: ScopePolicy,
    ) -> None:
        # The page itself is open already: neither a link back to it nor a route with its
        # address is worth an action.
        self._opened_route_keys.update(
            url.rstrip("/")
            for url in (normalize_url(base_url), normalize_url(self._current_page_url or base_url))
            if url
        )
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
            raw_links, discovered_count = _decode_link_payload(raw_payload, _MAX_ROUTE_CANDIDATES)
            self._record_cap_event(
                code="headless_route_discovery_limit",
                url=base_url,
                discovered=discovered_count,
                retained=len(raw_links),
                dropped=max(0, discovered_count - len(raw_links)),
                resumable=False,
            )
            # The page's own links come first; client routes its bundles declare fill the
            # remaining room (what does not fit is accounted for when exploration ends). A link
            # that would end the session is never a candidate; it still tells where the router
            # is mounted.
            script_routes, _ = await self._script_route_candidates(
                page, base_url, scope, raw_links
            )
            navigable_links = [link for link in raw_links if not is_session_ending_target(link)]
            self._route_links = [*navigable_links, *script_routes][:_MAX_ROUTE_CANDIDATES]
            self._route_index = min(self._route_index, len(self._route_links))
            self._route_links_complete = True
            await self._notify_progress()

        base_parsed = urlparse(base_url)
        left_start_page = False

        while True:
            budget_exhausted = False
            while self._route_index < len(self._route_links):
                link = self._route_links[self._route_index]
                if not self.config.admits_route(self._route_explored_count):
                    budget_exhausted = True
                    break

                # Only internal links
                full_url = normalize_url(link, base_url)
                link_parsed = urlparse(full_url)

                if link_parsed.netloc.lower() != base_parsed.netloc.lower():
                    self._route_index += 1
                    await self._notify_progress()
                    continue

                if (
                    not scope.is_allowed(full_url)
                    or is_session_ending_target(full_url)
                    or self.config.page_host_excluded(full_url)
                ):
                    # A session-ending target can still be queued by a resumed state; another
                    # target's page host (multi-target run) belongs to that target's own crawl.
                    self._route_index += 1
                    await self._notify_progress()
                    continue

                if full_url.rstrip("/") in self._opened_route_keys:
                    # Opened before - from an earlier page of this crawl, or it is that page.
                    # Its scripts are collected; a second visit costs requests and budget only.
                    self._route_index += 1
                    await self._notify_progress()
                    continue

                try:
                    # Try to click the link (for SPA navigation). Once the page has moved, a
                    # relative href would resolve against the new location, so only a link
                    # that means the same URL everywhere is looked up there.
                    element = None
                    if not left_start_page or _is_location_independent(link):
                        # Escape quotes in href to prevent CSS selector injection
                        escaped_link = link.replace("\\", "\\\\").replace('"', '\\"')
                        link_selector = f'a[href="{escaped_link}"]'
                        element = await page.query_selector(link_selector)

                    self._route_explored_count += 1
                    self._route_current_url = full_url
                    self._route_return_pending = True
                    self._opened_route_keys.add(full_url.rstrip("/"))
                    left_start_page = True
                    await self._notify_progress()
                    if element:
                        issued_before = self._script_request_count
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
                        await self._settle_scripts(issued_before, _ROUTE_SETTLE_TIMEOUT)
                    else:
                        await self._open_route(page, full_url, base_url)
                    # The page deliberately stays where the action left it. The next candidate
                    # is reached from there (its link, or an in-app navigation), so no route
                    # costs a reload of the start page and all of its scripts.
                    self._route_current_url = ""
                    self._route_return_pending = False
                    await self._notify_progress()

                except Exception as e:
                    logger.debug(f"Failed to explore route {link}: {e}")
                finally:
                    self._route_index += 1
                    await self._notify_progress()

            # Chunks loaded by the routes just visited can declare further (nested) routes.
            additional, scan_truncated = await self._script_route_candidates(
                page, base_url, scope, self._route_links
            )
            unlisted = len(additional) + int(scan_truncated)
            if budget_exhausted:
                # Queued candidates that were opened earlier in this crawl, or that are never
                # opened by policy (session-ending), are not a loss.
                remaining = sum(
                    1
                    for pending in self._route_links[self._route_index:]
                    if normalize_url(pending, base_url).rstrip("/")
                    not in self._opened_route_keys
                    and not is_session_ending_target(normalize_url(pending, base_url))
                )
                self._record_cap_event(
                    code="headless_route_exploration_limit",
                    url=base_url,
                    discovered=len(self._route_links) + unlisted,
                    retained=self._route_explored_count,
                    dropped=remaining + unlisted,
                    resumable=False,
                )
                break
            room = _MAX_ROUTE_CANDIDATES - len(self._route_links)
            if not additional or room <= 0:
                # A truncated scan counts as one more route: at least that many exist.
                self._record_cap_event(
                    code="headless_route_discovery_limit",
                    url=base_url,
                    discovered=len(self._route_links) + unlisted,
                    retained=len(self._route_links),
                    dropped=unlisted,
                    resumable=False,
                    unit="script-routes",
                )
                break
            self._route_links.extend(additional[:room])
            await self._notify_progress()

        # Also try clicking common UI elements (buttons/tabs) that might trigger lazy loads.
        # OFF by default: these clicks are the highest-risk driver of app state changes. The
        # network guard is armed for the whole exploration phase by _explore_routes (below),
        # so any request other than GET/HEAD these clicks induce is blocked/confirmed, not sent.
        if self.config.interactive_clicking and not self._interactive_complete:
            if left_start_page:
                # The elements to click are those of the start page, not of the last route.
                try:
                    await page.goto(base_url, wait_until="domcontentloaded", timeout=5000)
                except Exception as e:
                    logger.debug(f"Failed to navigate back to {base_url}: {e}")
                await asyncio.sleep(0.3)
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
                        if await self._interactive_click_ends_session(element):
                            continue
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

    @staticmethod
    async def _interactive_click_ends_session(element: Any) -> bool:
        """Whether clicking ``element`` would open, or trigger, a session-ending action.

        Read once per element: the link it activates, the form target it submits and its
        accessible name / text. An element the browser cannot inspect any more is not clicked
        either; a handle without an inspection API (no browser behind it) is judged by its
        click alone.
        """
        evaluate = getattr(element, "evaluate", None)
        if not callable(evaluate):
            return False
        try:
            target = await evaluate(_INTERACTIVE_TARGET_SCRIPT)
        except Exception as e:
            logger.debug(f"Interactive element could not be inspected, not clicking it: {e}")
            return True
        if not isinstance(target, dict):
            return False
        return (
            is_session_ending_target(str(target.get("href") or ""))
            or is_session_ending_target(str(target.get("action") or ""))
            or is_session_ending_label(str(target.get("label") or ""))
        )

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
            if element_index < len(limited_elements) and not await self._interactive_click_ends_session(
                limited_elements[element_index]
            ):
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
            if is_session_ending_target(pending_url):
                # Saved by an earlier run; such a route is never opened.
                return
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
        flat_credential_origins: frozenset[tuple[str, str, int]] | None = None,
        *,
        rate_limiter: RateLimiter | None = None,
        body_sink: ReferenceBodySink | None = None,
    ) -> None:
        self.config = crawler_config
        self.auth = auth_config or AuthConfig()
        # Origins the run-wide flat credentials were established for. `None` keeps the legacy
        # behaviour of applying them to whatever origin this collector visits; the orchestrator
        # passes the run's scope so the crawl lanes withhold exactly what the request path does.
        self._flat_credential_origins = flat_credential_origins
        self._collector = HeadlessCollector(
            crawler_config,
            auth_config,
            flat_credential_origins=flat_credential_origins,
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

    def bind_limit_policy(self, policy: CollectionLimitPolicy) -> None:
        """Use the scan's limit policy for every page of the crawl."""
        self._collector.bind_limit_policy(policy)

    def bind_response_observer(self, observer: ServerInfoObserver) -> None:
        """Report the responses of every page of the crawl."""
        self._collector.bind_response_observer(observer)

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
                if not self.config.admits_page(len(self._visited_urls)):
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
                if depth > 0 and is_session_ending_target(page_url):
                    # Only a state saved by an earlier run can still queue such a linked page;
                    # it is never opened (the seed itself is the user's explicit choice).
                    continue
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
            # The page about to be rendered is also the source of its outgoing links.
            self._collector.capture_page_links = (
                depth < self.config.max_depth
                and not self._inflight_links_complete
                and not self._inflight_html
            )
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
                self._collector.capture_page_links = False
            self._inflight_refs_complete = True
            await self._notify_page_complete()

        # Find links and crawl sub-pages. The links normally come from the page the collector
        # has just rendered; loading the URL a second time (_find_page_links) is only the
        # fallback for a page whose links could not be read then, e.g. a resumed page whose
        # scripts were already collected.
        captured_links = self._collector.take_page_links()
        if depth < self.config.max_depth:
            links = list(self._inflight_links)
            if not self._inflight_links_complete:
                if self._inflight_html:
                    discovered_links = self._extract_links_from_html(
                        self._inflight_html,
                        url,
                        scope,
                    )
                elif captured_links is not None:
                    payload, html = captured_links
                    if html:
                        self._inflight_html = html
                    browser_links, discovered_count = _decode_link_payload(payload, 50)
                    self._record_cap_event(
                        code="headless_browser_link_limit",
                        url=url,
                        discovered=discovered_count,
                        retained=len(browser_links),
                        dropped=max(0, discovered_count - len(browser_links)),
                        resumable=False,
                    )
                    discovered_links = self._filter_page_links(browser_links, url, scope)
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
            await self._collector._guard_navigation_hops(context, page, scope)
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
                payload = await page.evaluate(_PAGE_LINKS_SCRIPT)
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
            active_failure = sys.exc_info()[1]
            try:
                await self._collector._close_context(context)
            except BaseException:
                if active_failure is None:
                    raise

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
        """Filter discovered links down to in-scope HTML pages the crawl may open.

        A page whose load would end the scan's session (logout, revocation, account deletion)
        is never crawled, and neither is a page on another target's host of a multi-target run
        (`crawler.excluded_page_hosts`).
        """
        base_parsed = urlparse(base_url)
        result = []
        for link in links:
            if not isinstance(link, str) or not link:
                continue
            link_parsed = urlparse(link)
            if link_parsed.netloc.lower() != base_parsed.netloc.lower():
                continue
            if not scope.is_allowed(link) or is_session_ending_target(link):
                continue
            if self.config.page_host_excluded(link):
                continue
            resource_exts = (".js", ".css", ".png", ".jpg", ".gif", ".svg", ".pdf", ".woff", ".woff2", ".ttf", ".ico")
            if any(link_parsed.path.endswith(ext) for ext in resource_exts):
                continue
            result.append(link)
        # dict.fromkeys dedups while PRESERVING document order; list(set(...)) randomized it
        # (PYTHONHASHSEED-dependent), so which pages the caller's "[:20]" cap kept -- and thus
        # which JS was discovered -- differed every run. Mirrors static.py _extract_page_links.
        return list(dict.fromkeys(result))
