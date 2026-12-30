"""Record how real servers answer the server probes, and read the records again.

``record`` sends the probe groups to the servers of a laboratory and stores the answers byte by
byte, together with the products, the version and the settings that produced them. ``show`` lists what
the catalogue makes of the stored answers, without any network. ``tests/test_core/test_server_lab.py``
does the same on every run, so a change of the catalogue is measured against real servers.

The laboratory is described by a JSON file, a list of objects such as::

    {"label": "nginx-gunicorn", "products": ["nginx", "gunicorn", "python"], "version": "1.26.3",
     "settings": "server_tokens off, in front of gunicorn 26.2.2", "origin": "https://localhost:18443"}

``products`` names everything that takes part in an answer, the server that is asked first. ``file`` is
optional: the path of a static file of at least 200 bytes, for the question about two ranges.
Only loopback and private addresses are accepted: this is no tool for the servers of others.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import ipaddress
import json
import re
import socket
import ssl
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPO_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

import httpx  # noqa: E402

from bundleInspector.collector.scope import ScopePolicy  # noqa: E402
from bundleInspector.config import ScopeConfig, ServerInfoConfig  # noqa: E402
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter  # noqa: E402
from bundleInspector.core.server_info.observer import (  # noqa: E402
    ServerInfoObserver,
    observe_response_body,
    response_hooks,
)
from bundleInspector.core.server_info.probes import groups, plan, raw_http, transport  # noqa: E402
from bundleInspector.core.server_info.report import build_server_info  # noqa: E402
from bundleInspector.core.server_info.state import ServerInfoState  # noqa: E402

RECORDS = REPO_ROOT / "tests" / "fixtures" / "server_lab.json"
AGENT = "Mozilla/5.0 (compatible; server-lab)"
GROUPS = ("notfound", "range", "tls", "methods", "rawhttp", "h2", "tls_anomaly")
FIELDS = ("label", "products", "version", "settings", "origin")
# What a server says about itself. Without these lines only its behaviour is left.
NAMING_HEADERS = ("server", "x-powered-by", "via", "x-aspnet-version", "x-generator")
_RANDOM = re.compile(r"[0-9a-f]{16}")
_PLACEHOLDER = "@@random-text@@@"  # as long as the text it stands for, so that lengths stay true


# --- the tape -----------------------------------------------------------------------------------


def pack(raw: bytes) -> dict[str, str]:
    """Bytes as JSON: readable if they are text."""
    text = raw.decode("latin-1")
    if re.fullmatch(r"[ -~\r\n\t]*", text):
        return {"text": text}
    return {"base64": base64.b64encode(raw).decode("ascii")}


def unpack(stored: Mapping[str, str]) -> bytes:
    return stored["text"].encode("latin-1") if "text" in stored else base64.b64decode(stored["base64"])


class Tape:
    """The answers of one server by what was asked."""

    def __init__(self, replies: dict[str, dict[str, Any]]) -> None:
        self.replies = replies
        self.probe: plan.OriginProbe | None = None

    def key(self, request: bytes) -> str:
        """What was asked, without what differs between two runs."""
        group = self.probe.group if self.probe is not None else "scan"
        if request[:1] == b"\x16":
            return f"{group} hello with an unknown {'name' if b'.invalid' in request else 'protocol'}"
        if request.startswith(b"PRI "):
            return f"{group} preface"
        text = re.sub(r"(?s)\r\nUser-Agent:.*", "", request.decode("latin-1"))
        return f"{group} {_RANDOM.sub('<random>', re.sub(r'a{64,}', '<long>', text))}"

    def store(self, request: bytes, raw: bytes, **parts: Any) -> None:
        latest = self._latest()
        if latest:
            raw = raw.replace(latest, _PLACEHOLDER.encode())
        self.replies.setdefault(self.key(request), {**parts, **pack(raw)})

    def find(self, request: bytes) -> tuple[dict[str, Any], bytes]:
        found = self.replies[self.key(request)]
        return found, unpack(found).replace(_PLACEHOLDER.encode(), self._latest())

    def _latest(self) -> bytes:
        """The random text of the running request, which an answer may repeat."""
        tokens = [token for token in self.probe._tokens if _RANDOM.fullmatch(token)] if self.probe is not None else []
        return tokens[-1].encode() if tokens else b""


def _request_text(request: httpx.Request) -> bytes:
    """An ordinary request as a line of text: only what the probes vary."""
    varied = [f"{name}: {request.headers[name]}" for name in ("accept", "range") if name in request.headers]
    return "\r\n".join([f"{request.method} {request.url.raw_path.decode('ascii')}", *varied]).encode("ascii")


class RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, tape: Tape, inner: httpx.AsyncBaseTransport) -> None:
        self.tape, self.inner = tape, inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try:
            response = await self.inner.handle_async_request(request)
            body = b"".join([chunk async for chunk in response.aiter_raw()])
            await response.aclose()
        except httpx.TransportError as error:  # a server may break off its own answer
            self.tape.store(_request_text(request), b"", failure=type(error).__name__)
            raise
        self.tape.store(
            _request_text(request), body, status=response.status_code, phrase=response.reason_phrase,
            version=response.http_version,
            headers=[[name.decode("latin-1"), value.decode("latin-1")] for name, value in response.headers.raw])
        return httpx.Response(
            response.status_code, headers=response.headers.raw, stream=httpx.ByteStream(body),
            extensions=response.extensions)

    async def aclose(self) -> None:
        await self.inner.aclose()


class ReplayingTransport(httpx.AsyncBaseTransport):
    def __init__(self, tape: Tape, *, named: bool) -> None:
        self.tape, self.named = tape, named

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        found, body = self.tape.find(_request_text(request))
        if "failure" in found:
            raise getattr(httpx, found["failure"])("as recorded", request=request)
        rows = [(name.encode("latin-1"), value.encode("latin-1")) for name, value in found["headers"]
                if self.named or name.lower() not in NAMING_HEADERS]
        return httpx.Response(
            found["status"], headers=rows, stream=httpx.ByteStream(body),
            extensions={"http_version": found["version"].encode(), "reason_phrase": found["phrase"].encode("latin-1")})


def without_names(raw: bytes) -> bytes:
    """An HTTP/1.x answer without the lines that name the server."""
    head, blank, body = raw.partition(b"\r\n\r\n")
    if not raw.startswith(b"HTTP/1") or not blank:
        return raw
    names = tuple(name.encode() + b":" for name in NAMING_HEADERS)
    return b"\r\n".join(row for row in head.split(b"\r\n") if not row.lower().startswith(names)) + blank + body


# --- one server ---------------------------------------------------------------------------------


def _new_state() -> ServerInfoState:
    return ServerInfoState(ServerInfoConfig(probes=list(GROUPS), probe_interval_s=0.5))


async def _probe_server(
    origin: str, tape: Tape, client: Callable[[], httpx.AsyncBaseTransport], probe_class: type[plan.OriginProbe],
    handshake: Callable[[plan.OriginProbe], Any] | None, *, file: str | None, interval: float,
) -> ServerInfoState:
    """The first page of a scan, perhaps a file, then every recorded probe group."""
    state = _new_state()
    state.config.__dict__["probe_interval_s"] = interval  # a laboratory needs no polite pause
    scope = ScopePolicy(ScopeConfig(allowed_domains=[urlsplit(origin).hostname or ""]))
    observer = ServerInfoObserver(state, lambda: scope)
    async with httpx.AsyncClient(
        transport=client(), headers={"User-Agent": AGENT}, trust_env=False, **response_hooks(observer, "static"),
    ) as browser:
        for path in ("/", file) if file else ("/",):
            observe_response_body(observer, "static", await browser.get(f"{origin}{path}"))
    limiter = AdaptiveRateLimiter(base_interval=0.0, max_interval=0.0, max_concurrent=1, per_domain=True)

    async def save() -> None:
        return None

    def taped(runner: plan.ProbeRunner, *arguments: Any) -> plan.OriginProbe:
        tape.probe = probe_class(runner, *arguments)
        return tape.probe

    runner = plan.ProbeRunner(
        state, scope=lambda: scope, limiter=lambda: limiter, user_agent=AGENT, cache=plan.ServerProbeCache(), save=save)
    replaced = {"tls": handshake} if handshake is not None else {}
    with (
        mock.patch.object(plan, "OriginProbe", taped), mock.patch.dict(groups.GROUPS, replaced),
        mock.patch.object(transport, "build_probe_client", lambda agent, connections: httpx.AsyncClient(
            transport=client(), headers={"User-Agent": agent}, trust_env=False)),
    ):
        await runner.run()
    return state


def _is_private(host: str) -> bool:
    found = {row[4][0] for row in socket.getaddrinfo(host, None)}
    return all(ipaddress.ip_address(address).is_private for address in found)


class ThoroughProbe(plan.OriginProbe):
    """Asks everything, also what a scan leaves out because it knows enough."""

    def knows_front(self, *arguments: Any, **options: Any) -> bool:
        return False


def everything_asked() -> Any:
    return mock.patch.object(raw_http._Candidates, "settled", False)


async def record(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Ask one server everything."""
    origin = entry["origin"].rstrip("/")
    if not _is_private(urlsplit(origin).hostname or ""):
        raise SystemExit(f"{origin}: only loopback and private addresses are recorded")
    tape = Tape({})

    class RecordingProbe(ThoroughProbe):
        async def send_bytes(self, url: str, payload: bytes, *arguments: Any, **options: Any) -> tuple[bytes, str]:
            raw, end = await super().send_bytes(url, payload, *arguments, **options)
            tape.store(payload, raw, end=end)
            return raw, end

    def client() -> httpx.AsyncBaseTransport:
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        return RecordingTransport(tape, httpx.AsyncHTTPTransport(verify=context))

    try:
        with everything_asked():
            state = await _probe_server(origin, tape, client, RecordingProbe, None, file=entry.get("file"), interval=0.0)
    except httpx.TransportError as error:
        raise SystemExit(f"{origin}: no answer to the first request ({type(error).__name__})") from None
    facts = [fact for host in state.facts.hosts.values() for fact in host.facts.values()]
    ticket = next((fact.value for fact in facts if fact.field == "protocol:tls-ticket"), None)
    rows = state.probed.get(origin, {})
    failed = sorted(name for name, row in rows.items() if row["reason_code"] == "internal_error")
    if failed:
        raise SystemExit(f"{origin}: {', '.join(failed)} failed")
    return {**{name: entry[name] for name in FIELDS}, "file": entry.get("file"), "tls_ticket": ticket,
            "replies": dict(sorted(tape.replies.items()))}


async def replay(stored: Mapping[str, Any], *, named: bool = True, thorough: bool = False) -> ServerInfoState:
    """What a scan with the probes learns from the stored answers. ``named=False`` hides the headers
    in which a server gives its name, as a careful operator does; ``thorough`` uses every answer."""
    tape = Tape(dict(stored["replies"]))
    asking = ThoroughProbe if thorough else plan.OriginProbe

    class ReplayingProbe(asking):  # type: ignore[misc, valid-type]
        def offers_h2(self) -> bool | None:
            return "h2 preface" in tape.replies

        async def send_bytes(self, url: str, payload: bytes, *arguments: Any, **options: Any) -> tuple[bytes, str]:
            async with self.unit(url):
                found, raw = tape.find(payload)
            return (raw if named else without_names(raw)), found["end"]

    async def handshake(probe: plan.OriginProbe) -> bool:
        if probe.scheme != "https":
            raise plan.NotApplicable
        url = probe.url(probe.random_path())
        async with probe.unit(url):
            pass
        if stored["tls_ticket"]:
            probe.add(probe.bare(url), "protocol:tls-ticket", stored["tls_ticket"])
        return True

    with everything_asked() if thorough else contextlib.nullcontext():
        return await _probe_server(
            stored["origin"].rstrip("/"), tape, lambda: ReplayingTransport(tape, named=named), ReplayingProbe,
            handshake, file=stored["file"], interval=0.0)


# --- command line -------------------------------------------------------------------------------


def _print(stored: Mapping[str, Any], *, named: bool) -> None:
    state = asyncio.run(replay(stored, named=named))
    print(f"\n== {stored['label']}: {stored['products'][0]} {stored['version']} ({stored['settings']})")
    for host in build_server_info(state).hosts:
        for product in host.products:
            print(f"   {product.layer:8} {product.product_id:24} {product.score_per_mille:4} {product.level:10}"
                  f" {','.join(product.families)}")
    for host_facts in state.facts.hosts.values():
        for fact in host_facts.facts.values():
            if fact.kind == "probe" or fact.signatures:
                print(f"      {fact.kind}:{fact.field} {fact.value[:90]!r} {','.join(fact.signatures)}")


async def _record_all(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    # One after another: the recorder replaces parts of the runner.
    return [await record(entry) for entry in entries]


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    recorder = commands.add_parser("record", help="ask the servers of a laboratory and store their answers")
    recorder.add_argument("laboratory", type=Path)
    shower = commands.add_parser("show", help="read the stored answers with the current catalogue")
    shower.add_argument("labels", nargs="*")
    shower.add_argument("--hidden-names", action="store_true", help="leave out the headers that name the server")
    for command in (recorder, shower):
        command.add_argument("--records", type=Path, default=RECORDS)
    options = parser.parse_args(arguments)
    if options.command == "show":
        for stored in json.loads(options.records.read_text(encoding="utf-8"))["servers"]:
            if not options.labels or stored["label"] in options.labels:
                _print(stored, named=not options.hidden_names)
        return 0
    entries = json.loads(options.laboratory.read_text(encoding="utf-8"))
    servers = asyncio.run(_record_all(entries))
    document = {"recorded": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "servers": servers}
    options.records.write_text(json.dumps(document, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(servers)} servers, {sum(len(server['replies']) for server in servers)} answers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
