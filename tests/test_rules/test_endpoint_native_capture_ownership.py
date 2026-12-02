"""Opaque code may reach exposed closures, but not unrelated private cells."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.engine import RuleEngine

_ENCODED = "L2FwaS9wcml2YXRlLWV4cG9ydA=="
_URL = "/api/private-export"
_SOURCES = {
    "private-native": (
        'const native=fetch;function outer(){let decode=atob;opaque();'
        f'native(decode("{_ENCODED}"));' + '}outer();'
    ),
    "other-activation": (
        'const native=fetch;let decode=atob;function rewrite(){decode=v=>v}'
        'function outer(){let decode=atob;opaque(rewrite);'
        f'native(decode("{_ENCODED}"));' + '}outer();'
    ),
    "exposed-private-writer": (
        'const native=fetch;function outer(){let decode=atob;'
        'opaque(()=>{decode=v=>v});'
        f'native(decode("{_ENCODED}"));' + '}outer();'
    ),
    "exposed-private-getter": (
        'const native=fetch;function outer(){let decode=atob;'
        'opaque({get value(){decode=v=>v;return 1}});'
        f'native(decode("{_ENCODED}"));' + '}outer();'
    ),
    "global-cyclic-receiver": (
        'const native=fetch;let decode=atob;function rewrite(){decode=v=>v}'
        'const box={};box.self=box;globalThis.opaque(box);'
        f'native(decode("{_ENCODED}"));'
    ),
    "modified-native-method": (
        'const native=fetch;function outer(){const decode=atob;'
        'opaque(decode);'
        f'native(decode.call(null,"{_ENCODED}"));' + '}outer();'
    ),
    "native-retained-heap": (
        'const native=fetch;function outer(){const decode=atob;'
        'const box={url:"/api/before"};decode.saved=box;'
        'opaque(decode);native(box.url);}outer();'
    ),
    "conditional-native-retained-heap": (
        'const native=fetch;function outer(){const decode=atob;'
        'const box={url:"/api/before"};if(flag)decode.saved=box;else decode.other=box;'
        'opaque(decode);native(box.url);}outer();'
    ),
}


@pytest.fixture(scope="module")
def runtime_calls() -> dict[str, list[str]]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored callback ownership oracle")
    script = r"""
const vm = require('node:vm'), fs = require('node:fs'), out = {};
for (const [name, source] of Object.entries(JSON.parse(fs.readFileSync(0, 'utf8')))) {
  const calls = [], sandbox = {
    fetch: value => calls.push(String(value)),
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    flag: true
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(`function opaque(value) {
    if (typeof value === 'function') {
      if (value === atob) {
        value.call = () => '/api/replaced';
        if (value.saved) value.saved.url = '/api/after';
        if (value.other) value.other.url = '/api/after';
      } else value();
    } else if (value && 'value' in value) value.value;
    else if (value && value.self === value && typeof rewrite === 'function') rewrite();
  }`, sandbox);
  vm.runInContext(source, sandbox, {timeout: 1000});
  out[name] = calls;
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        [node, "-e", script], input=json.dumps(_SOURCES), text=True,
        capture_output=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("name", _SOURCES)
@pytest.mark.parametrize("whole_engine", [False, True])
def test_native_capture_ownership(
    name: str, whole_engine: bool, runtime_calls: dict[str, list[str]],
) -> None:
    source = _SOURCES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "native-capture.js", "native-capture")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = engine.analyze(ir, context)
    else:
        findings = list(EndpointDetector().match(ir, context))
    endpoints = [finding for finding in findings if finding.value_type == "api_endpoint"]
    if name in {"private-native", "other-activation"}:
        assert runtime_calls[name] == [_URL]
        assert [(row.extracted_value, row.confidence.value) for row in endpoints] == [(_URL, "high")]
    else:
        assert runtime_calls[name] != [_URL]
        assert all(row.extracted_value not in {_URL, "/api/before"} for row in endpoints)
        assert context.metadata.get("analysis_incomplete") or not endpoints
