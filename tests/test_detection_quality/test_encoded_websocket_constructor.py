"""Static atob parity for the native WebSocket constructor."""

from __future__ import annotations

import base64

import pytest

from bundleInspector.config import Config
from bundleInspector.core.finding_semantics import replayable_http_request_contract
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding

_URL = "wss://example.test/ws"
_ENCODED = base64.b64encode(_URL.encode("ascii")).decode("ascii")


def _analyze(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "encoded-websocket.js", "encoded-websocket-hash")
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(
        ir,
        AnalysisContext(
            file_url="encoded-websocket.js",
            file_hash="encoded-websocket-hash",
            source_content=source,
        ),
    )


def _websockets(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.category is Category.ENDPOINT
        and finding.value_type == "websocket_url"
    ]


@pytest.mark.parametrize(
    "source",
    [
        f'new WebSocket(atob("{_ENCODED}"));',
        f'new window.WebSocket(window.atob("{_ENCODED}"));',
        f'new self.WebSocket(self.atob("{_ENCODED}"));',
        f'new globalThis.WebSocket(globalThis.atob("{_ENCODED}"));',
        f'const decode=atob;new WebSocket(decode("{_ENCODED}"));',
        (
            "const decode=atob;atob=customDecode;"
            f'new WebSocket(decode("{_ENCODED}"));'
        ),
        f'const socketUrl=atob("{_ENCODED}");new WebSocket(socketUrl);',
        f'new WebSocket((0,atob)("{_ENCODED}"));',
        f'new WebSocket(atob.call(null,"{_ENCODED}"));',
        f'new WebSocket(atob?.("{_ENCODED}"));',
        (
            "const decode=atob.bind(null);"
            f'new WebSocket(decode("{_ENCODED}"));'
        ),
        (
            f'const decode=atob.bind(null,"{_ENCODED}");'
            "new WebSocket(decode());"
        ),
    ],
)
def test_static_native_atob_websocket_is_recovered_without_http_contract(
    source: str,
) -> None:
    sockets = _websockets(_analyze(source))

    assert [finding.extracted_value for finding in sockets] == [_URL]
    assert all(replayable_http_request_contract(finding) is None for finding in sockets)
    assert all("request_contract" not in finding.metadata for finding in sockets)


def test_plaintext_websocket_control_is_unchanged() -> None:
    sockets = _websockets(_analyze(f'new WebSocket("{_URL}");'))

    assert [finding.extracted_value for finding in sockets] == [_URL]
    assert replayable_http_request_contract(sockets[0]) is None


@pytest.mark.parametrize(
    "source",
    [
        f'function run(WebSocket){{new WebSocket(atob("{_ENCODED}"));}}',
        f'function run(atob){{new WebSocket(atob("{_ENCODED}"));}}',
        f'const atob=customDecode;new WebSocket(atob("{_ENCODED}"));',
        (
            "atob=customDecode;const decode=atob;"
            f'new WebSocket(decode("{_ENCODED}"));'
        ),
        (
            "let decode=atob;decode=customDecode;"
            f'new WebSocket(decode("{_ENCODED}"));'
        ),
        f'WebSocket=LocalSocket;new WebSocket(atob("{_ENCODED}"));',
        (
            "window.WebSocket=LocalSocket;"
            f'new window.WebSocket(atob("{_ENCODED}"));'
        ),
        f'new WebSocket(customDecode("{_ENCODED}"));',
        f'class LocalSocket{{}};new LocalSocket(atob("{_ENCODED}"));',
        'new WebSocket(atob("%%%invalid%%%"));',
    ],
)
def test_unproven_websocket_decode_paths_remain_silent(source: str) -> None:
    assert _websockets(_analyze(source)) == []
