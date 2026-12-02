"""A small but functional single-page application used to exercise collection end to end.

Unlike a pile of unrelated script files, this site really runs in a browser: a webpack-5 style
runtime loads lazy chunks through ``<script>`` tags, a History-API router renders the views, one
lazy chunk contributes a nested route, and the entry chunk starts a worker and registers a
service worker. That makes it usable both for hermetic tests (``respond`` answers one request
without any socket) and for a manual scan with a real browser::

    python -m tests.fixtures.wpg_spa_site 192.168.233.1 18910

What the site hides from a collector that only reads ``<script src>``:

* ``dashboard`` / ``admin`` / ``reports`` / ``592`` chunks - named only by the runtime chunk map;
* ``/static/js/worker.7a7a.js`` and ``/sw.js`` - named only by ``new Worker`` / ``register``;
* ``main.5e2b.js.map`` - linked only by a ``SourceMap`` response header;
* ``dashboard.a1a1a1a1.chunk.js.map`` - not linked at all (conventional sibling);
* the ``/admin/audit`` view - declared by the lazily loaded admin chunk.

The admin view issues a ``POST`` when it is rendered, so a scan can prove that route exploration
never lets a state-changing request reach the server (``SiteLog.state_changes`` stays empty).
Secret-shaped values are assembled at import time from fragments; no file in the repository
contains one.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path

from tests.fixtures.fake_secrets import FAKE_GITHUB_PAT, FAKE_STRIPE_LIVE

__all__ = [
    "INTERNAL_HOST",
    "LAZY_CHUNK_PATHS",
    "ROUTES",
    "SCRIPT_PATHS",
    "SiteLog",
    "respond",
    "site_files",
    "write_site",
]

INTERNAL_HOST = "jenkins.wpg-fixture.internal"
ROUTES = ("/", "/dashboard", "/admin", "/reports/:id", "/logout")
LAZY_CHUNK_PATHS = (
    "/static/js/dashboard.a1a1a1a1.chunk.js",
    "/static/js/admin.b2b2b2b2.chunk.js",
    "/static/js/reports.c3c3c3c3.chunk.js",
    "/static/js/592.d4d4d4d4.chunk.js",
)
SCRIPT_PATHS = (
    "/assets/vendor.mjs",
    "/static/js/runtime.8c1d.js",
    "/static/js/main.5e2b.js",
    *LAZY_CHUNK_PATHS,
    "/static/js/settings.e5e5.js",
    "/static/js/worker.7a7a.js",
    "/sw.js",
)

_INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>WPG fixture</title>
<link rel="modulepreload" href="/assets/vendor.mjs">
<script>window.__CONFIG__={apiBase:"/api/v1"};</script>
</head><body>
<nav><a href="/dashboard">Dashboard</a> <a href="/settings/">Settings</a></nav>
<div id="root"></div>
<script src="/static/js/runtime.8c1d.js"></script>
<script src="/static/js/main.5e2b.js"></script>
</body></html>
"""

_SETTINGS_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>WPG settings</title></head><body>
<nav><a href="/">Home</a></nav>
<div id="root"></div>
<script src="/static/js/runtime.8c1d.js"></script>
<script src="/static/js/main.5e2b.js"></script>
<script src="/static/js/settings.e5e5.js"></script>
</body></html>
"""

# A working webpack-5 shaped runtime: module cache, script-tag chunk loading and the JSONP
# callback that installs a chunk's modules.
_RUNTIME_JS = (
    '(()=>{"use strict";var e={},r={};function t(o){var n=r[o];if(void 0!==n)return n.exports;'
    "var a=r[o]={exports:{}};return e[o](a,a.exports,t),a.exports}t.m=e;"
    "var i={666:0};"
    "t.e=function(o){var n=i[o];if(0===n)return Promise.resolve();if(n)return n[2];"
    "var a=new Promise(function(e,r){n=i[o]=[e,r]});n[2]=a;"
    'var c=document.createElement("script");c.src=t.p+t.u(o);'
    'c.onerror=function(){n[1](new Error("chunk "+o+" failed"));i[o]=void 0};'
    "document.head.appendChild(c);return a};"
    't.u=e=>"static/js/"+({101:"dashboard",217:"admin",399:"reports"}[e]||e)+"."'
    '+{101:"a1a1a1a1",217:"b2b2b2b2",399:"c3c3c3c3",592:"d4d4d4d4"}[e]+".chunk.js";'
    't.p="/";'
    "var u=function(o){var n=o[0],a=o[1];"
    "for(var c in a)Object.prototype.hasOwnProperty.call(a,c)&&(e[c]=a[c]);"
    "for(var s=0;s<n.length;s++){var f=n[s];i[f]&&i[f][0]();i[f]=0}o[2]&&o[2](t)};"
    "var l=self.webpackChunkwpgfixture=self.webpackChunkwpgfixture||[];l.forEach(u);l.push=u"
    "})();"
)

# Entry chunk: a History-API router over a route table, plus worker and service worker.
_MAIN_JS = (
    "(self.webpackChunkwpgfixture=self.webpackChunkwpgfixture||[]).push([[179],{100:function(e,t,n){"
    'var root=document.getElementById("root");'
    "function read(r){return r.text()}"
    'var routes=[{path:"/",component:function(){return Promise.resolve({title:"home"})}},'
    '{path:"/dashboard",component:function(){return n.e(101).then(n.bind(n,101))}},'
    '{path:"/admin",component:function(){return n.e(217).then(n.bind(n,217))}},'
    '{path:"/reports/:id",component:function(){return n.e(399).then(n.bind(n,399))}},'
    '{path:"/logout",component:function(){return fetch("/api/v1/session/end").then(read)'
    '.then(function(){return{title:"signed out"}})}}];'
    'function match(p){for(var k=0;k<routes.length;k++){var a=routes[k].path.split("/"),'
    'b=p.replace(/\\/+$/,"").split("/");if(a.length===1&&a[0]==="")a=["",""];'
    'if(b.length===1)b=["",""];if(a.length!==b.length)continue;'
    'for(var j=0,ok=true;j<a.length;j++)if(a[j].charAt(0)!==":"&&a[j]!==b[j]){ok=false;break}'
    "if(ok)return routes[k]}return null}"
    "function render(){var r=match(location.pathname);if(!r||!root)return;"
    "r.component().then(function(m){if(m.routes){for(var k=0;k<m.routes.length;k++)"
    "routes.push(m.routes[k]);m.routes=null}"
    'root.textContent=m.title;document.title="WPG "+m.title;m.mount&&m.mount()})}'
    'window.addEventListener("popstate",render);'
    'document.addEventListener("click",function(ev){'
    'var a=ev.target&&ev.target.closest?ev.target.closest("a[href]"):null;'
    "if(!a||a.origin!==location.origin||!match(a.pathname))return;"
    'ev.preventDefault();history.pushState(null,"",a.href);render()});'
    '"serviceWorker"in navigator&&navigator.serviceWorker.register("/sw.js").catch(function(){});'
    'try{new Worker("/static/js/worker.7a7a.js")}catch(err){}'
    'fetch("/api/v1/me").then(read).catch(function(){});'
    "render()}},function(n){n(100)}]);"
)


def _chunk(chunk_id: int, body: str) -> str:
    return (
        "(self.webpackChunkwpgfixture=self.webpackChunkwpgfixture||[]).push([["
        f"{chunk_id}],{{{chunk_id}:function(e,t,n){{{body}}}}}]);"
    )


def _source_map(file_name: str, source_name: str, content: str) -> str:
    return json.dumps({
        "version": 3,
        "file": file_name,
        "sources": [f"webpack://wpgfixture/./src/{source_name}"],
        "sourcesContent": [content],
        "names": [],
        "mappings": "AAAA",
    })


def site_files() -> dict[str, bytes]:
    """Every static file of the site, keyed by its absolute URL path."""
    files = {
        "/index.html": _INDEX_HTML,
        "/settings/index.html": _SETTINGS_HTML,
        "/assets/vendor.mjs": (
            'export const version="1.0.0";'
            'export const ping=()=>fetch("/api/v1/vendor/ping").then((r)=>r.text());'
        ),
        "/static/js/runtime.8c1d.js": _RUNTIME_JS,
        "/static/js/main.5e2b.js": _MAIN_JS,
        "/static/js/main.5e2b.js.map": _source_map(
            "main.5e2b.js",
            "secret/config.ts",
            f'export const DEPLOY_TOKEN = "{FAKE_GITHUB_PAT}";\n'
            f'export const CI = "https://{INTERNAL_HOST}/job/deploy";\n',
        ),
        "/static/js/dashboard.a1a1a1a1.chunk.js": _chunk(
            101,
            'e.exports={title:"dashboard",mount:function(){'
            'fetch("/api/v1/dashboard/summary").then(function(r){return r.text()})}}',
        ),
        "/static/js/dashboard.a1a1a1a1.chunk.js.map": _source_map(
            "dashboard.a1a1a1a1.chunk.js",
            "dashboard/api.ts",
            'export const EXPORT_URL = "/api/v1/dashboard/export/internal";\n',
        ),
        "/static/js/admin.b2b2b2b2.chunk.js": _chunk(
            217,
            f'var key="{FAKE_STRIPE_LIVE}";'
            'e.exports={title:"admin",routes:[{path:"/admin/audit",component:function(){'
            "return n.e(592).then(n.bind(n,592))}}],mount:function(){"
            'fetch("/api/v1/admin/users").then(function(r){return r.text()});'
            'fetch("/api/v1/admin/users/purge",{method:"POST",body:key})'
            ".then(function(r){return r.text()}).catch(function(){})}}",
        ),
        "/static/js/reports.c3c3c3c3.chunk.js": _chunk(
            399,
            'e.exports={title:"report",mount:function(){'
            'fetch("/api/v1/reports/export").then(function(r){return r.text()})}}',
        ),
        "/static/js/592.d4d4d4d4.chunk.js": _chunk(
            592,
            'e.exports={title:"audit",mount:function(){'
            'fetch("/api/v1/admin/audit/log").then(function(r){return r.text()})}}',
        ),
        "/static/js/settings.e5e5.js": (
            'fetch("/api/v1/settings/profile").then(function(r){return r.text()});'
        ),
        "/static/js/worker.7a7a.js": (
            'self.onmessage=function(e){fetch("/api/v1/worker/compute",{method:"POST",body:e.data})};'
        ),
        "/sw.js": 'self.addEventListener("fetch",function(e){});fetch("/api/v1/sw/config");',
    }
    return {path: content.encode("utf-8") for path, content in files.items()}


def write_site(directory: Path) -> None:
    """Write the site below ``directory`` (for a plain static file server)."""
    for path, content in site_files().items():
        target = directory / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


@dataclass
class SiteLog:
    """Requests the site received; ``state_changes`` must stay empty during a scan."""

    requests: list[tuple[str, str]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record(self, method: str, path: str) -> None:
        with self._lock:
            self.requests.append((method, path))

    @property
    def state_changes(self) -> list[tuple[str, str]]:
        with self._lock:
            return [item for item in self.requests if item[0] not in {"GET", "HEAD", "OPTIONS"}]

    def count(self, path: str, method: str = "GET") -> int:
        with self._lock:
            return self.requests.count((method, path))


_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript",
    ".mjs": "application/javascript",
    ".map": "application/json",
}
_FILES = site_files()


def respond(
    method: str,
    path: str,
    log: SiteLog | None = None,
    *,
    history_fallback: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    """Answer one request the way the production-like host of this site would.

    Static assets are cacheable, the entry chunk announces its source map in a response header,
    directories have no listing, ``/api/`` answers JSON, and - with ``history_fallback`` - every
    other extension-less path gets the application shell so that client routes can be opened
    as documents.
    """
    path = path.split("?", 1)[0].split("#", 1)[0]
    if log is not None:
        log.record(method, path)
    if path.startswith("/api/"):
        return 200, {"content-type": "application/json", "cache-control": "no-store"}, b'{"ok":true}'
    if method not in {"GET", "HEAD"}:
        return 405, {"content-type": "text/plain"}, b"method not allowed"
    file_path = path + "index.html" if path.endswith("/") else path
    content = _FILES.get(file_path)
    if content is None and history_fallback and "." not in path.rsplit("/", 1)[-1]:
        file_path, content = "/index.html", _FILES["/index.html"]
    if content is None:
        return 404, {"content-type": "text/plain"}, b"not found"
    suffix = file_path[file_path.rfind("."):]
    headers = {"content-type": _CONTENT_TYPES.get(suffix, "application/octet-stream")}
    if suffix == ".html":
        headers["cache-control"] = "no-cache"
    else:
        headers["cache-control"] = "public, max-age=600"
    if file_path == "/static/js/main.5e2b.js":
        headers["sourcemap"] = "main.5e2b.js.map"
    return 200, headers, content
