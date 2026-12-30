"""Responses as real servers send them, a loopback server, and a report with every field filled."""

from __future__ import annotations

import asyncio
import socketserver
import threading
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, get_args

import httpx

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import ScopeConfig, ServerInfoConfig
from bundleInspector.core.server_info.observer import (
    ServerInfoObserver,
    observe_response_body,
    response_hooks,
)
from bundleInspector.core.server_info.report import build_server_info
from bundleInspector.core.server_info.state import ServerInfoState
from bundleInspector.storage.models import Report, ServerInfoReport, ServerNote

SITE = "https://app.example.com"
NOW = "Fri, 05 Jul 2024 10:00:00 GMT"
MODIFIED, MODIFIED_AT = "Mon, 01 Jul 2024 10:34:56 GMT", 1719830096
Answer = tuple[Any, ...]  # status, header pairs, body, optional reason phrase


def observer_for(
    state: ServerInfoState, domains: Sequence[str] = ("*.example.com",), **options: Any,
) -> ServerInfoObserver:
    scope = ScopePolicy(ScopeConfig(allowed_domains=list(domains)))
    return ServerInfoObserver(state, lambda: scope, **options)


def new_state(**config: Any) -> ServerInfoState:
    return ServerInfoState(ServerInfoConfig(**config))


def observe(
    answers: Iterable[Answer], *, lane: str = "static", version: bytes = b"HTTP/1.1", state: ServerInfoState | None = None,
    urls: Sequence[str] | None = None, **config: Any,
) -> ServerInfoState:
    """Send one request per answer through a client with the hooks of a lane."""
    answers = list(answers)
    state = state or new_state(**config)
    observer = observer_for(state)
    waiting = iter(answers)

    def reply(request: httpx.Request) -> httpx.Response:
        status, headers, body, *phrase = next(waiting)
        extensions: dict[str, Any] = {"http_version": version}
        if phrase:
            extensions["reason_phrase"] = phrase[0].encode()
        return httpx.Response(
            status, headers=[(name.encode(), value.encode("latin-1", "replace")) for name, value in headers],
            content=body.encode() if isinstance(body, str) else body, extensions=extensions)

    async def run() -> None:
        async with httpx.AsyncClient(
                transport=httpx.MockTransport(reply), **response_hooks(observer, lane)) as client:
            for number in range(len(answers)):
                url = urls[number] if urls else f"{SITE}/p{number}"
                observe_response_body(observer, lane, await client.get(url))

    asyncio.run(run())
    assert not state.incomplete, state.incomplete
    return state


def report_of(answers: Iterable[Answer], **options: Any) -> ServerInfoReport:
    report = build_server_info(observe(answers, **options))
    assert report is not None
    return report


def products(report: ServerInfoReport, origin: str = f"{SITE}:443") -> dict[str, Any]:
    """`layer/product` of one host with its verdict."""
    host = next((host for host in report.hosts if host.origin == origin), None)
    return {} if host is None else {f"{item.layer}/{item.product_id}": item for item in host.products}


def levels(answers: Iterable[Answer], **options: Any) -> dict[str, str]:
    return {name: item.level for name, item in products(report_of(answers, **options)).items()}


def page(status: int, body: str | bytes, content_type: str = "text/html", **headers: str) -> Answer:
    return status, [("Content-Type", content_type), *((k.replace("_", "-"), v) for k, v in headers.items())], body


NGINX_404 = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
    "<hr><center>nginx/1.24.0</center>\r\n</body>\r\n</html>\r\n")
TOMCAT_404 = (
    '<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title><style type="text/css">'
    "body {font-family:Tahoma,Arial,sans-serif;} h1, h2, h3, b {color:white;background-color:#525D76;} "
    "h1 {font-size:22px;} h2 {font-size:16px;} h3 {font-size:14px;} p {font-size:12px;} a {color:black;} "
    ".line {height:1px;background-color:#525D76;border:none;}</style></head><body><h1>HTTP Status 404 – Not Found"
    '</h1><hr class="line" /><p><b>Type</b> Status Report</p><hr class="line" /><h3>Apache Tomcat/9.0.80</h3>'
    "</body></html>")


# --- a server on loopback ------------------------------------------------------------------------

_BODIES: Mapping[str, tuple[str, bytes]] = {
    "/": ("text/html", (
        b'<html><head><meta name="generator" content="WordPress 6.5.2"/>'
        b'<script src="/wp-includes/js/app.js"></script></head><body></body></html>')),
    "/wp-includes/js/app.js": ("application/javascript", (
        b"/*! jQuery v3.7.1 | (c) OpenJS */window.React={version:'18.3.1'};"
        b'fetch("/api/users/"+id,{method:"POST"});fetch("/api/items");')),
}


class _Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        while True:
            line = self.rfile.readline().decode("latin-1")
            if not line.strip():
                return
            headers = []
            while (header := self.rfile.readline().decode("latin-1").strip()):
                headers.append(header)
            method, target = line.split()[:2]
            self.server.requests.append((method, target, tuple(sorted(headers))))  # type: ignore[attr-defined]
            path = target.split("?")[0]
            extra = ""
            if path in _BODIES:
                status, (kind, body) = "200 OK", _BODIES[path]
                extra = (
                    f'Last-Modified: {MODIFIED}\r\nETag: "{MODIFIED_AT:x}-{len(body):x}"\r\n'
                    "Set-Cookie: PHPSESSID=c0de0123456789abcdefc0de00; path=/\r\nX-Powered-By: PHP/8.2.1\r\n")
            else:
                status, kind, body = "404 Not Found", "text/html", NGINX_404.encode()
            self.wfile.write(
                f"HTTP/1.1 {status}\r\nServer: nginx/1.24.0\r\nDate: {NOW}\r\nContent-Type: {kind}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n{extra}\r\n".encode()
                + (b"" if method == "HEAD" else body))


class SiteServer(socketserver.ThreadingTCPServer):
    """An nginx with PHP and WordPress, as far as a client can tell."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.requests: list[tuple[str, str, tuple[str, ...]]] = []

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/"

    def __enter__(self) -> SiteServer:
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return self

    def __exit__(self, *error: object) -> None:
        self.shutdown()
        self.server_close()


# --- a report with every field filled ------------------------------------------------------------


def filled_server_info() -> ServerInfoReport:
    target = "t-0123456789ab"
    return ServerInfoReport.model_validate({
        "state": "partial", "reason_code": "evidence_limit", "catalog_version": "2026.12.0",
        "catalog_digest": "0123456789abcdef", "probes": ["icon"],
        "hosts": [{
            "origin": "https://a.example:443", "scheme": "https", "host": "a.example", "port": 443,
            "target_ids": [target], "addresses": [{"ip": "192.0.2.1", "product_id": "nginx"}],
            "http_versions": ["HTTP/1.1"],
            "tls": {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "alpn": "h2", "issuer": "CN=x",
                    "subject": "CN=y", "san_count": 2, "san_sample": ["a", "b"], "default_certificate": "nginx"},
            "responses": {"2xx": 3, "4xx": 1},
            "products": [{
                "product_id": "nginx", "name": "nginx", "vendor": "F5", "categories": ["web_server", "reverse_proxy"],
                "layer": "front", "level": "medium", "score_per_mille": 700, "families": ["banner"],
                "evidence_ids": ["e-0123456789ab"], "declared_only": True, "notes": list(get_args(ServerNote))[:6],
                "version": {"text": "1.25.3", "minimum": "1.25.3", "maximum_exclusive": "1.25.4", "basis": "declared"},
            }],
            "evidence": [{
                "id": "e-0123456789ab", "signature_id": "http.header.server-nginx", "family": "banner",
                "kind": "declared", "lanes": ["static", "manifest"], "field": "header:server", "value": "nginx/1.25.3",
                "url": "https://a.example/", "status": 200, "count": 3, "truncated": True, "source": "active", "probe": "icon",
                "supports": [{"product_id": "nginx", "layer": "front", "weight": 700}],
            }],
            "unknown_headers": ["x-foo"], "notes": ["soft_404"], "truncated": True,
            "probes": [{"group": "icon", "requests": 1, "outcome": "completed", "reason_code": "probe_budget"}],
        }],
        "domains": [{
            "domain": "a.example", "target_ids": [target],
            "cname_chains": [{"name": "a.example", "rcode": "NOERROR", "wildcard": True,
                              "hops": ["x.cloudfront.net"], "hop_products": ["cloudfront"]}],
            "nameservers": [{"name": "ns1.example"}], "mail_exchangers": [{"name": "mx.example"}],
            "spf": {"policy": "-all", "lookups": 3, "void_lookups": 1, "over_limit": True, "providers": ["google"]},
            "dmarc": {"policy": "none", "subdomain_policy": "none", "source_domain": "example", "issues": ["testing"]},
            "txt_services": ["google"],
            "takeover_candidates": [{
                "name": "old.a.example", "service": "aws-s3", "state": "listed_claimable", "evidence": "NoSuchBucket"}],
        }],
        "origin_candidates": [{
            "host": "a.example", "address": "192.0.2.1", "target_ids": [target], "source": "spf",
            "contacted": True, "outcome": "matches"}],
        "counts": {"responses": 4, "evidence": 1, "products": 1, "probe_requests": 1},
        "dropped": {"hosts": 1, "facts": 2, "evidence": 3, "domains": 4},
    })


def filled_report(**changes: Any) -> Report:
    moment = datetime(2026, 12, 1, tzinfo=timezone.utc)
    return Report(**{
        "id": "r-1", "job_id": "job-1", "created_at": moment, "completed_at": moment,
        "seed_urls": ["https://a.example/"], "server_info": filled_server_info(), **changes})


HOSTILE = '<img src=x onerror="window.pwned=1">{count}'


def panel_server_info(targets: tuple[str, str] | tuple[()] = (), **changes: Any) -> ServerInfoReport:
    """Five origins with every state the dashboard panel shows."""
    first, second = ([target] for target in targets) if targets else ([], [])

    def host(origin: str, products: list[tuple[Any, ...]], owners: list[str], **values: Any) -> dict[str, Any]:
        scheme, name, port = origin.replace("//", "").split(":")
        evidence, verdicts = [], []
        for number, (product, title, layer, level, score, categories, options) in enumerate(products):
            identifiers = []
            for index in range(options.pop("evidence", 1)):
                identifier = f"e-{len(evidence):012x}"
                identifiers.append(identifier)
                evidence.append({
                    "id": identifier, "signature_id": f"http.header.{product}-{index}", "family": "banner", "kind": "declared",
                    "lanes": ["static", "headless"], "field": "header:server", "value": f"{title}/{index}",
                    "url": f"{origin}/page?id={index}", "status": 200, "count": index + 1,
                    "supports": [{"product_id": product, "layer": layer, "weight": 900 - 10 * index}],
                    **options.get("fact", {}),
                })
            options.pop("fact", None)
            verdicts.append({
                "product_id": product, "name": title, "vendor": f"Vendor {number}", "categories": categories, "layer": layer,
                "level": level, "score_per_mille": score, "families": ["banner", "validator"][:1 if level in {"medium", "low"} else 2],
                "evidence_ids": identifiers, **options})
        return {"origin": origin, "scheme": scheme, "host": name, "port": int(port), "target_ids": owners,
                "responses": {"200": 3}, "products": verdicts, "evidence": evidence, **values}

    behaviour = {"text": "", "minimum": "1.21.1", "basis": "behaviour"}
    return ServerInfoReport.model_validate({
        "catalog_version": "2026.12.0", "catalog_digest": "0123456789abcdef", "probes": ["icon", "notfound"],
        "hosts": [
            host("https://a.example:443", [
                ("cloudflare", "Cloudflare", "edge", "confirmed", 980, ["cdn", "waf"], {}),
                ("nginx", "nginx", "origin", "high", 940, ["web_server"], {"version": behaviour, "evidence": 7}),
                ("laravel", "Laravel", "app", "high", 930, ["framework"], {}),
                ("php", "PHP", "app", "medium", 700, ["language"], {
                    "version": {"text": "8.2.1", "minimum": "8.2.1", "maximum_exclusive": "8.2.2", "basis": "declared"}}),
                ("livewire", "Livewire", "app", "medium", 650, ["framework"], {}),
                ("react", "React", "client", "high", 940, ["client_framework"], {}),
            ], first, unknown_headers=["x-own-header"], http_versions=["HTTP/1.1", "HTTP/2"],
                addresses=[{"ip": "192.0.2.1", "product_id": "cloudflare"}],
                tls={"version": "TLSv1.3", "issuer": "Example CA", "san_count": 2, "san_sample": ["a.example", "www.a.example"]},
                probes=[{"group": "icon", "requests": 2, "outcome": "completed"},
                        {"group": "notfound", "requests": 1, "outcome": "stopped", "reason_code": "blocked_by_edge"}]),
            host("https://b.example:8443", [
                ("microsoft-iis", "Microsoft IIS", "origin", "low", 200, ["web_server"], {
                    "declared_only": True, "notes": ["declared_contradicted"]}),
                ("tomcat", "Apache Tomcat", "origin", "high", 920, ["app_server"], {}),
            ], second),
            host("https://c.example:443", [
                ("nginx", "nginx", "origin", "low", 300, ["web_server"], {"fact": {"value": HOSTILE, "field": f"header:{HOSTILE}", "truncated": True}}),
                ("custom-waf", "Fastly", "edge", "low", 300, ["cdn", "waf"], {}),
            ], second, unknown_headers=["x-{count}"]),
            host("https://d.example:443", [("cloudfront", "Amazon CloudFront", "edge", "high", 930, ["cdn"], {})], [],
                 notes=["origin_hidden"]),
            host("http://e.example:80", [], first, unknown_headers=["x-only"]),
        ],
        "counts": {"responses": 15, "evidence": 16, "products": 11, "probe_requests": 3}, **changes})


def panel_domains(target: str = "") -> dict[str, Any]:
    owners = [target] if target else []
    return {
        "domains": [{
            "domain": "a.example", "target_ids": owners,
            "cname_chains": [{"name": "www.a.example", "hops": ["x.cdn.example", "old.bucket.example"],
                              "hop_products": ["cloudflare", ""], "rcode": "NXDOMAIN", "wildcard": True}],
            "nameservers": [{"name": "ns1.example", "product_id": "cloudflare"}], "mail_exchangers": [{"name": "mx.example"}],
            "spf": {"policy": "-all", "lookups": 11, "over_limit": True}, "dmarc": {"policy": "none", "issues": ["testing", "legacy_tag:pct"]},
            "txt_services": [f"Service {number}" for number in range(12)],
            "takeover_candidates": [{"name": "old.a.example", "service": "aws-s3", "state": "listed_claimable", "evidence": "NoSuchBucket"}],
        }],
        "origin_candidates": [
            {"host": "direct.a.example", "address": "192.0.2.9", "target_ids": owners, "source": "spf"},
            {"host": "in-scope.example", "address": "192.0.2.10", "source": "mx", "contacted": True, "outcome": "matches"}],
    }
