"""FIX-R4G: real Chromium proves every traffic origin of a scan context blocked or routed.

`context.route` is the scan's only request policy (SSRF check, scope, redirect policy, state-change
guard, session filter). Real Chromium (Playwright 1.62, HeadlessChrome 151) showed traffic that
never reaches it: SharedWorker requests (R4-02), WebRTC STUN / TURN-UDP datagrams and the ICE
agent's own name lookups (R4-03, S-4), WebSocket handshakes (R4-05), AudioWorklet module graphs,
`fetchLater`, service-worker registration past Playwright's instance-level block, and keepalive
requests a document starts while a navigation unloads it. These tests drive the real collector
(`HeadlessCollector`: launch switches, policy init script, HTTP and WebSocket routes, validating
SOCKS proxy) against a local target and assert, with UDP / TCP listeners next to the HTTP server,
that nothing of that leaves; and that the origins Playwright does route (dedicated-worker fetch and
`importScripts`, paint worklets, CSP reports) stay routed. Secure-context APIs (worklets, service
workers, fetchLater, WebTransport) are exercised over HTTPS in a context built from the same
switches, script and proxy.

The target binds only to the host-only test address (default 192.168.233.1, ports 18986-18989;
override with BUNDLEINSPECTOR_R4G_TEST_HOST / BUNDLEINSPECTOR_R4G_TEST_PORT_BASE) - never loopback -
and the scan runs with `allow_private_ips`. The module is skipped when Chromium is not installed or
the test address cannot be bound. The test process refuses every DNS lookup except the test host.
"""

from __future__ import annotations

import asyncio
import datetime
import http.server
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.collector.headless import (
    _SCAN_BROWSER_ARGS,
    _SCAN_CONTEXT_POLICY_SCRIPT,
    HeadlessCollector,
    HeadlessMultiPageCollector,
)
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import CrawlerConfig, ScopeConfig
from bundleInspector.core.safe_socks import ValidatingSocksProxy

HOST = os.environ.get("BUNDLEINSPECTOR_R4G_TEST_HOST", "192.168.233.1")
_PORT_BASE = int(os.environ.get("BUNDLEINSPECTOR_R4G_TEST_PORT_BASE", "18986"))
HTTP_PORT, UDP_PORT, TCP_PORT, HTTPS_PORT = (_PORT_BASE + offset for offset in range(4))
ORIGIN = f"http://{HOST}:{HTTP_PORT}"
SECURE_ORIGIN = f"https://{HOST}:{HTTPS_PORT}"
_SETTLE = 2.5


def _chromium_installed() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as playwright:
            return Path(playwright.chromium.executable_path).is_file()
    except Exception:
        return False


def _exclusive(sock: socket.socket) -> socket.socket:
    """Refuse to share a port: on Windows, SO_REUSEADDR would let a second listener bind it too."""
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    return sock


class _ExclusiveHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self) -> None:
        _exclusive(self.socket)
        super().server_bind()


class _Target:
    """HTTP + HTTPS server and UDP / TCP listeners on the test address, recording every arrival."""

    def __init__(self, certificate: tuple[str, str] | None) -> None:
        self.pages: dict[str, tuple[str, bytes, dict[str, str]]] = {}
        self.redirects: dict[str, str] = {}
        self.http: list[tuple[str, str]] = []
        self.udp: list[bytes] = []
        self.tcp: list[bytes] = []
        self.looked_up: list[str] = []
        self.secure = certificate is not None
        self._lock = threading.Lock()
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                return None

            def _serve(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                if length:
                    self.rfile.read(min(length, 65536))
                with target._lock:
                    target.http.append((self.command, self.path))
                path = self.path.split("?", 1)[0]
                if path in target.redirects:
                    self.send_response(302)
                    self.send_header("Location", target.redirects[path])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                content_type, body, headers = target.pages.get(path, ("text/plain", b"nf", {}))
                self.send_response(200 if path in target.pages else 404)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _serve

        self._servers: list[http.server.ThreadingHTTPServer] = []
        self._udp = _exclusive(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self._tcp = _exclusive(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        try:
            self._servers.append(_ExclusiveHTTPServer((HOST, HTTP_PORT), Handler))
            if certificate is not None:
                secure = _ExclusiveHTTPServer((HOST, HTTPS_PORT), Handler)
                self._servers.append(secure)
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(*certificate)
                secure.socket = tls.wrap_socket(secure.socket, server_side=True)
            self._udp.bind((HOST, UDP_PORT))
            self._tcp.bind((HOST, TCP_PORT))
            self._tcp.listen(16)
        except BaseException:
            for server in self._servers:
                server.server_close()
            self._udp.close()
            self._tcp.close()
            raise
        self._threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in self._servers]
        self._threads.append(threading.Thread(target=self._udp_loop, daemon=True))
        self._threads.append(threading.Thread(target=self._tcp_loop, daemon=True))
        for thread in self._threads:
            thread.start()

    def _udp_loop(self) -> None:
        while True:
            try:
                data, _address = self._udp.recvfrom(65535)
            except OSError:
                return
            with self._lock:
                self.udp.append(data)

    def _tcp_loop(self) -> None:
        while True:
            try:
                connection, _address = self._tcp.accept()
            except OSError:
                return
            connection.settimeout(2)
            try:
                data = connection.recv(1024)
            except OSError:
                data = b""
            finally:
                connection.close()
            with self._lock:
                self.tcp.append(data)

    def reset(self) -> None:
        with self._lock:
            self.pages.clear()
            self.redirects.clear()
            self.http.clear()
            self.udp.clear()
            self.tcp.clear()

    def page(self, path: str, body: str, content_type: str = "text/html", headers: dict[str, str] | None = None) -> None:
        self.pages[path] = (content_type, body.encode("utf-8"), headers or {})

    def script(self, path: str, body: str) -> None:
        self.page(path, body, "application/javascript")

    def requested(self, method: str | None = None) -> list[str]:
        with self._lock:
            return [path for verb, path in self.http if method is None or verb == method]

    def reports(self) -> dict[str, str]:
        """Values a page reported through `GET /r4g/report?<name>=<value>`."""
        values: dict[str, str] = {}
        for path in self.requested("GET"):
            if path.startswith("/r4g/report?"):
                name, _, value = path.split("?", 1)[1].partition("=")
                values[name] = value
        return values

    def close(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()
        self._udp.close()
        self._tcp.close()


def _self_signed_certificate(directory: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return str(cert_path), str(key_path)


@pytest.fixture(scope="module")
def _local_target():
    # Checked when the module's tests run, not at collection: starting the driver costs a second.
    if not _chromium_installed():
        pytest.skip("Chromium is not installed for Playwright")
    with tempfile.TemporaryDirectory() as directory:
        try:
            certificate = _self_signed_certificate(Path(directory))
        except ImportError:
            certificate = None
        try:
            target = _Target(certificate)
        except OSError as exc:
            pytest.skip(f"the test address {HOST} cannot be bound here: {exc}")
        try:
            yield target
        finally:
            target.close()


@pytest.fixture
def target(_local_target, monkeypatch) -> _Target:
    """The local target, emptied; DNS refused for every name except the test host."""
    real_getaddrinfo = socket.getaddrinfo
    looked_up: list[str] = []

    def tripwire(host: Any, *args: Any, **kwargs: Any) -> Any:
        text = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host or "")
        looked_up.append(text)
        if text not in {HOST, ""}:
            raise socket.gaierror(socket.EAI_NONAME, "refused by the FIX-R4G test tripwire")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", tripwire)
    _local_target.reset()
    _local_target.looked_up = looked_up
    return _local_target


def _report(name: str, expression: str) -> str:
    return f"fetch('/r4g/report?{name}=' + encodeURIComponent(String({expression}))).catch(function(){{}});"


async def _collect(url: str, scope: ScopeConfig | None = None, **crawler: Any) -> HeadlessCollector:
    options: dict[str, Any] = {
        "use_headless": True, "headless_wait_time": 1.5, "page_timeout": 20, "max_retries": 0,
    }
    options.update(crawler)
    collector = HeadlessCollector(CrawlerConfig(**options), allow_private_ips=True)
    try:
        _ = [ref async for ref in collector.collect(url, ScopePolicy(scope or ScopeConfig()))]
    finally:
        await collector.teardown()
    return collector


async def _wait_for(condition: Callable[[], bool], timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        await asyncio.sleep(0.1)
    return condition()


async def test_r4_02_shared_worker_is_gone_and_its_post_never_leaves_while_exploring(target) -> None:
    # R4 `/wk2/`: the explored page posts from the page (held by the guard) and from a shared worker.
    target.page("/wk2/", '<html><body><a href="/wk2/next">next</a></body></html>')
    target.page("/wk2/next", '<html><body><script src="/wk2/next.js"></script></body></html>')
    target.script("/wk2/next.js", _report("shared", "typeof SharedWorker") + """
fetch('/wk2/page-post-control', {method: 'POST', body: 'x'}).catch(function(){});
try { new SharedWorker('/wk2/shared2.js'); } catch (e) {}
""")
    target.script("/wk2/shared2.js", "fetch('/wk2/shared-worker-post', {method: 'POST', body: 'x'});")

    await _collect(f"{ORIGIN}/wk2/")
    await asyncio.sleep(_SETTLE)

    assert target.reports().get("shared") == "undefined"
    assert target.requested("POST") == []
    assert "/wk2/shared2.js" not in target.requested()


async def test_r4_02_scope_holds_for_every_worker_kind(target) -> None:
    # R4 `/wk/`: dedicated, blob and shared workers write to a denied path.
    target.page("/wk/", '<html><body><script src="/wk/app.js"></script></body></html>')
    target.script("/wk/app.js", """
try { new Worker('/wk/worker.js'); } catch (e) {}
try { new SharedWorker('/wk/shared.js'); } catch (e) {}
var base = JSON.stringify(location.origin);
try { new Worker(URL.createObjectURL(new Blob(["fetch(" + base + " + '/denied/from-blob-worker', {method: 'PUT'}).catch(function(){}); fetch(" + base + " + '/ok/from-blob-worker'); importScripts(" + base + " + '/denied/imported.js');"], {type: 'text/javascript'}))); } catch (e) {}
""" + _report("done", "1"))
    target.script("/wk/worker.js", "fetch('/denied/from-dedicated-worker').catch(function(){}); fetch('/ok/from-dedicated-worker');")
    target.script("/wk/shared.js", "fetch('/denied/from-shared-worker', {method: 'POST'});")

    await _collect(f"{ORIGIN}/wk/", ScopeConfig(denied_paths=["/denied"]))
    await _wait_for(lambda: {"/ok/from-dedicated-worker", "/ok/from-blob-worker"} <= set(target.requested()))
    await asyncio.sleep(_SETTLE)

    assert [path for path in target.requested() if path.startswith("/denied")] == []
    # Dedicated and blob workers are routed (their in-scope requests pass), not muted.
    assert {"/ok/from-dedicated-worker", "/ok/from-blob-worker"} <= set(target.requested())


async def test_r4_03_webrtc_sends_no_datagram_and_opens_no_connection(target) -> None:
    target.page("/webrtc/", '<html><body><script src="/webrtc/app.js"></script></body></html>')
    target.script("/webrtc/app.js", _report("rtc", "typeof RTCPeerConnection") + f"""
try {{
  var pc = new RTCPeerConnection({{iceServers: [{{urls: 'stun:{HOST}:{UDP_PORT}'}},
    {{urls: 'turn:{HOST}:{TCP_PORT}?transport=tcp', username: 'u', credential: 'FAKE-NOT-A-SECRET'}},
    {{urls: 'stun:ice-name.r4g.invalid:{UDP_PORT}'}}]}});
  pc.createDataChannel('x');
  pc.createOffer().then(function(o) {{ return pc.setLocalDescription(o); }});
}} catch (e) {{}}
""")

    await _collect(f"{ORIGIN}/webrtc/")
    await asyncio.sleep(_SETTLE)

    assert target.reports().get("rtc") == "undefined"
    assert target.udp == [] and target.tcp == []
    assert "ice-name.r4g.invalid" not in target.looked_up


async def test_r4_05_websocket_scope_applies_to_page_sockets(target) -> None:
    # R4 `/ws/`: fetch and image to /denied were blocked, the WebSocket upgrade was not.
    target.page("/ws/", '<html><body><script src="/ws/app.js"></script></body></html>')
    target.script("/ws/app.js", f"""
fetch('/denied/fetch-from-page').catch(function(){{}});
new Image().src = '/denied/img-from-page.png';
try {{ new WebSocket('ws://{HOST}:{TCP_PORT}/denied/socket-from-page').onerror = function(){{}}; }} catch (e) {{}}
var frame = document.createElement('iframe'); document.body.appendChild(frame);
try {{ new (frame.contentWindow.WebSocket)('ws://{HOST}:{TCP_PORT}/denied/socket-from-iframe').onerror = function(){{}}; }} catch (e) {{}}
try {{ new WebSocket('ws://{HOST}:{TCP_PORT}/ok/socket-from-page').onerror = function(){{}}; }} catch (e) {{}}
""" + _report("stream", "typeof WebSocketStream"))

    collector = await _collect(f"{ORIGIN}/ws/", ScopeConfig(denied_paths=["/denied"]))
    await _wait_for(lambda: any(b"/ok/socket-from-page" in data for data in target.tcp))
    await asyncio.sleep(_SETTLE)

    handshakes = [data.split(b"\r\n", 1)[0] for data in target.tcp]
    assert handshakes == [b"GET /ok/socket-from-page HTTP/1.1"]
    assert [path for path in target.requested() if path.startswith("/denied")] == []
    assert target.reports().get("stream") == "undefined"
    blocked = {(item["resource_type"], item["url"]) for item in collector.blocked_requests}
    assert ("websocket", f"ws://{HOST}:{TCP_PORT}/denied/socket-from-page") in blocked
    # The admitted socket is still runtime evidence (handshake observed through the page).
    assert f"ws://{HOST}:{TCP_PORT}/ok/socket-from-page" in collector.dispatched_websockets


async def test_worker_websockets_and_other_unrouted_traffic_meet_the_host_scope_in_the_proxy(target) -> None:
    # A dedicated worker's socket never reaches the WebSocket route; the SOCKS proxy refuses a host
    # outside the scope before any lookup.
    target.page("/wkws/", '<html><body><script src="/wkws/app.js"></script></body></html>')
    target.script("/wkws/app.js", """
new Worker(URL.createObjectURL(new Blob(["try { new WebSocket('ws://denied-host.r4g.invalid/x').onerror = function(){}; } catch (e) {}"], {type: 'text/javascript'})));
""" + _report("done", "1"))

    await _collect(f"{ORIGIN}/wkws/", ScopeConfig(denied_domains=["*.r4g.invalid"]))
    await asyncio.sleep(_SETTLE)

    assert target.reports().get("done") == "1"
    assert "denied-host.r4g.invalid" not in target.looked_up  # refused before the proxy's lookup
    assert target.tcp == []


async def test_r4_06_the_headless_crawl_never_follows_a_redirect_to_a_session_ending_page(target) -> None:
    # R4 `/sr/`: a direct logout link and a link that redirects to it.
    target.page("/sr/", '<html><body><a href="/sr/go">continue</a><a href="/sr/logout">sign out</a></body></html>')
    target.page("/sr/logout", "<html><body>bye</body></html>")
    target.redirects["/sr/go"] = "/sr/logout"
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(use_headless=True, max_depth=1, headless_wait_time=1.0, page_timeout=20, max_retries=0,
                      explore_routes=False),
        allow_private_ips=True,
    )
    try:
        _ = [ref async for ref in crawler.collect(f"{ORIGIN}/sr/", ScopePolicy(ScopeConfig()))]
    finally:
        await crawler.teardown()

    assert "/sr/go" in target.requested()
    assert "/sr/logout" not in target.requested()


async def test_keepalive_requests_of_a_document_the_exploration_unloads_never_leave(target) -> None:
    target.page("/bk/", '<html><body><a href="/bk/next">next</a><script src="/bk/app.js"></script></body></html>')
    target.page("/bk/next", "<html><body>next</body></html>")
    target.script("/bk/app.js", """
var frame = document.createElement('iframe'); document.body.appendChild(frame);
addEventListener('pagehide', function () {
  navigator.sendBeacon('/bk/beacon-on-hide', 'x');
  fetch('/bk/keepalive-on-hide', {method: 'POST', body: 'x', keepalive: true});
  fetch(new Request('/bk/keepalive-request-on-hide', {method: 'POST', body: 'x', keepalive: true}));
  try { frame.contentWindow.navigator.sendBeacon('/bk/iframe-beacon-on-hide', 'x'); } catch (e) {}
});
navigator.sendBeacon('/bk/alive-beacon', 'x');
""")

    await _collect(f"{ORIGIN}/bk/", block_state_changing_requests=False)
    await _wait_for(lambda: "/bk/next" in target.requested())
    await asyncio.sleep(_SETTLE)

    assert "/bk/next" in target.requested()  # the exploration did unload the page
    assert set(target.requested("POST")) == {"/bk/alive-beacon"}  # a live page's beacon is routed as before


async def test_dns_prefetch_and_preconnect_open_nothing(target) -> None:
    target.page("/hints/", f"""<html><head>
<link rel="dns-prefetch" href="//prefetch-name.r4g.invalid">
<link rel="preconnect" href="http://{HOST}:{TCP_PORT}">
<link rel="preconnect" href="http://preconnect-name.r4g.invalid:{TCP_PORT}">
</head><body>hints</body></html>""")

    await _collect(f"{ORIGIN}/hints/")
    await asyncio.sleep(_SETTLE)

    assert target.tcp == []
    assert not any(name.endswith(".r4g.invalid") for name in target.looked_up)


async def _secure_page(target: _Target, path: str, *, wait: float = _SETTLE) -> list[tuple[str, str, str]]:
    """Open `path` over HTTPS in a context built from the collector's switches, script and proxy.

    The collector itself verifies certificates; this context accepts the test certificate so
    that secure-context APIs exist. Requests to /denied are aborted by the route.
    """
    from playwright.async_api import async_playwright

    if not target.secure:
        pytest.skip("no HTTPS test server (cryptography unavailable)")
    routed: list[tuple[str, str, str]] = []
    proxy = ValidatingSocksProxy(allow_private_ips=True, connect_timeout=5)
    await proxy.start()
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True, args=list(_SCAN_BROWSER_ARGS))
            try:
                context = await browser.new_context(
                    service_workers="block", ignore_https_errors=True,
                    proxy={"server": proxy.url, "bypass": "<-loopback>"},
                )
                await context.add_init_script(script=_SCAN_CONTEXT_POLICY_SCRIPT)

                async def route(route: Any, request: Any) -> None:
                    routed.append((request.method, request.url.split(str(HTTPS_PORT), 1)[-1], request.resource_type))
                    if "/denied" in request.url:
                        await route.abort()
                    else:
                        await route.continue_()

                await context.route("**/*", route)
                page = await context.new_page()
                await page.goto(f"{SECURE_ORIGIN}{path}", wait_until="load", timeout=20000)
                await _wait_for(lambda: "done" in target.reports(), timeout=15)
                await asyncio.sleep(wait)
                await context.close()
            finally:
                await browser.close()
    finally:
        await proxy.close()
    return routed


async def test_secure_context_origins_that_bypass_the_route_are_closed(target) -> None:
    target.page("/sec/", '<html><body><script src="/sec/app.js"></script></body></html>')
    target.script("/sec/app.js", f"""
var r = {{secure: window.isSecureContext, shared: typeof SharedWorker, stream: typeof WebSocketStream,
         later: typeof fetchLater, rtc: typeof RTCPeerConnection, identity: typeof IdentityCredential,
         storage: typeof window.sharedStorage, auction: typeof navigator.runAdAuction}};
try {{ r.audio = typeof new OfflineAudioContext(1, 128, 44100).audioWorklet; }} catch (e) {{ r.audio = 'throw'; }}
var native = Object.getPrototypeOf(navigator.serviceWorker).register;
var sw = native.call(navigator.serviceWorker, '/sec/sw.js');
var transport = typeof WebTransport === 'function' ? new WebTransport('https://{HOST}:{UDP_PORT}/wt') : null;
if (transport) {{ transport.ready.catch(function(){{}}); transport.closed.catch(function(){{}}); }}
sw.then(function(){{ r.sw = 'registered'; }}, function(e){{ r.sw = e.name; }}).then(function(){{
  Object.keys(r).forEach(function(k){{ fetch('/r4g/report?' + k + '=' + r[k]); }});
  setTimeout(function(){{ fetch('/r4g/report?done=1'); }}, 1500);
}});
""")
    target.script("/sec/sw.js", "self.addEventListener('install', function(){ fetch('/sec/from-sw', {method: 'POST'}); });")

    await _secure_page(target, "/sec/")

    reports = target.reports()
    assert reports.get("secure") == "true"
    removed = ("shared", "stream", "later", "rtc", "identity", "storage", "auction", "audio")
    assert {name: reports.get(name) for name in removed} == dict.fromkeys(removed, "undefined")
    assert reports.get("sw") == "SecurityError"
    assert "/sec/sw.js" not in target.requested() and target.requested("POST") == []
    assert target.udp == []  # WebTransport (QUIC) sent nothing


async def test_secure_context_worklets_and_reports_stay_routed(target) -> None:
    target.page("/rt/", '<html><body><img src="/rt/blocked.png"><script src="/rt/app.js"></script></body></html>',
                headers={"Content-Security-Policy": "img-src 'none'; report-uri /denied/csp-report"})
    target.script("/rt/app.js", """
CSS.paintWorklet.addModule('/denied/paint-worklet.js').catch(function(){});
CSS.paintWorklet.addModule('/rt/paint-ok.js').then(function(){ fetch('/r4g/report?paint=loaded'); }, function(){});
var base = JSON.stringify(location.origin);
var code = "try { importScripts(" + base + " + '/denied/imported.js'); } catch (e) {} fetch(" + base + " + '/denied/from-worker').catch(function(){}); postMessage(1);";
var worker = new Worker(URL.createObjectURL(new Blob([code], {type: 'text/javascript'})));
worker.onmessage = function(){ setTimeout(function(){ fetch('/r4g/report?done=1'); }, 1000); };
""")
    target.script("/rt/paint-ok.js", "registerPaint('ok', class { paint() {} });")

    routed = await _secure_page(target, "/rt/")

    assert [path for path in target.requested() if path.startswith("/denied")] == []
    denied_routed = {path for _method, path, _type in routed if path.startswith("/denied")}
    assert {"/denied/paint-worklet.js", "/denied/imported.js", "/denied/from-worker", "/denied/csp-report"} <= denied_routed
    assert target.reports().get("paint") == "loaded"


async def test_r4_03_the_launch_switches_alone_keep_webrtc_off_the_network_and_names_with_the_proxy(target) -> None:
    # Defence in depth: a realm that still had RTCPeerConnection (no policy script here) sends no
    # datagram, and an ICE server name is resolved only by the validating proxy (S-4).
    from playwright.async_api import async_playwright

    target.page("/rtc-raw/", '<html><body><script src="/rtc-raw/app.js"></script></body></html>')
    target.script("/rtc-raw/app.js", _report("rtc", "typeof RTCPeerConnection") + f"""
var pc = new RTCPeerConnection({{iceServers: [{{urls: 'stun:{HOST}:{UDP_PORT}'}},
  {{urls: 'turn:{HOST}:{UDP_PORT}?transport=udp', username: 'u', credential: 'FAKE-NOT-A-SECRET'}},
  {{urls: 'turn:turn-name.r4g.invalid:{TCP_PORT}?transport=tcp', username: 'u', credential: 'FAKE-NOT-A-SECRET'}}]}});
pc.createDataChannel('x');
pc.createOffer().then(function(o) {{ return pc.setLocalDescription(o); }});
setTimeout(function () {{ fetch('/r4g/report?done=1'); }}, 3000);
""")
    asked: list[str] = []
    proxy = ValidatingSocksProxy(
        allow_private_ips=True, connect_timeout=5, is_host_allowed=lambda host: asked.append(host) or True,
    )
    await proxy.start()
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True, args=list(_SCAN_BROWSER_ARGS))
            try:
                context = await browser.new_context(proxy={"server": proxy.url, "bypass": "<-loopback>"})
                page = await context.new_page()
                await page.goto(f"{ORIGIN}/rtc-raw/", wait_until="load", timeout=20000)
                await _wait_for(lambda: "done" in target.reports(), timeout=15)
                await asyncio.sleep(_SETTLE)
                await context.close()
            finally:
                await browser.close()
    finally:
        await proxy.close()

    assert target.reports().get("rtc") == "function"
    assert target.udp == []
    assert "turn-name.r4g.invalid" in asked  # the name reached the validator, not a resolver of Chromium
    assert "turn-name.r4g.invalid" in target.looked_up  # ... which refused to resolve it (tripwire)
