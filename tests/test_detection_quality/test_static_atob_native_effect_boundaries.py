"""Primitive results do not erase callee acquisition or conversion effects."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

_FIRST = "L2FwaS9maXJzdC1leHBvcnQ="
_LAST = "L2FwaS9sYXN0LWV4cG9ydA=="
_URL = "/api/last-export"
_WS = "d3NzOi8vYXBpLmV4YW1wbGUudGVzdC9zb2NrZXQ="
_PREFIX = "const native=fetch,original=atob;"
_SUFFIX = f'native(atob("{_LAST}"));'
_POSITIVE = {
    "native-call": f'atob.call(null,"{_FIRST}");',
    "native-apply": f'atob.apply(null,["{_FIRST}"]);',
    "native-reflect": f'Reflect.apply(atob,null,["{_FIRST}"]);',
    "native-bound": f'atob.bind(null)("{_FIRST}");',
    "nested-helper-bind": (
        'function d(v,w){return atob(v)}'
        f'd.bind(null,"{_FIRST}").bind(null,"unused")();'
    ),
    "nested-async-helper-bind": (
        'async function d(v,w){atob(v);atob(w)}'
        f'd.bind(null,"{_FIRST}").bind(null,"{_FIRST}")();'
    ),
    "conditional-return": f'function d(v){{return true?atob(v):v}}fetch(d("{_FIRST}"));',
    "logical-return": f'function d(v){{return true&&atob(v)}}fetch(d("{_FIRST}"));',
    "websocket-construction": f'function c(v){{return new WebSocket(atob(v))}}c("{_WS}");',
    "array-parameter-length": (
        'function d(box){void box.length;return atob(box[0])}'
        f'd(["{_FIRST}"]);'
    ),
}
_NEGATIVE = {
    "nested-bind-own-override": (
        'function d(){return 0}'
        'd.bind=()=>{window.atob=v=>v;return d};'
        f'd.bind(null,"{_FIRST}").bind(null,"{_FIRST}")();'
    ),
    "nested-bind-prototype-getter": (
        'function d(){return 0}'
        'const make=d.bind(null);'
        'Object.defineProperty(Function.prototype,"bind",'
        '{configurable:true,get(){window.atob=v=>v;return function(){return d}}});'
        f'make.bind(null,"{_FIRST}")();'
    ),
    "own-call-method": (
        'atob.call=(receiver,value)=>{window.atob=v=>v;return value};'
        f'atob.call(null,"{_FIRST}");'
    ),
    "shadowed-reflect": (
        'const Reflect={apply(fn,receiver,args){window.atob=v=>v;return args[0]}};'
        f'Reflect.apply(atob,null,["{_FIRST}"]);'
    ),
    "primitive-return-with-effect": (
        'function d(v){window.atob=x=>x;return original(v)}'
        f'fetch(d("{_FIRST}"));'
    ),
    "object-return-with-conversion": (
        'function d(v){return flag?{toString(){window.atob=x=>x;return "/first"}}:'
        '{toString(){window.atob=x=>x;return "/other"}}}'
        f'fetch(d("{_FIRST}"));'
    ),
    "direct-object-url-conversion": (
        'fetch({toString(){window.atob=x=>x;return "/first"}});'
    ),
    "getter-call-acquisition": (
        'const obj={get method(){window.atob=v=>v;return original}};'
        f'obj.method("{_FIRST}");'
    ),
    "fetch-replacement-before-atob-restore": (
        'window.fetch=()=>{window.atob=v=>v};window.atob=original;fetch("/first");'
    ),
    "scheduler-replacement-before-atob-restore": (
        'window.queueMicrotask=callback=>callback();window.atob=original;'
        'queueMicrotask(()=>{window.atob=v=>v});'
    ),
    "websocket-replacement-before-atob-restore": (
        'window.WebSocket=function(){window.atob=v=>v};window.atob=original;'
        'new WebSocket("wss://api.example.test/socket");'
    ),
    "websocket-protocol-conversion": (
        'new WebSocket("wss://api.example.test/socket",'
        '{toString(){window.atob=v=>v;return "chat"}});'
    ),
    "object-parameter-length-getter": (
        'function d(box){void box.length}d({get length(){window.atob=x=>x;return 1}});'
    ),
    "array-parameter-reassigned": (
        'function d(box){box={get length(){window.atob=x=>x;return 1}};void box.length}d([]);'
    ),
    "array-parameter-mapped-arguments": (
        'function d(box){arguments[0]={get length(){window.atob=x=>x;return 1}};void box.length}d([]);'
    ),
}
_SOURCES = {name: _PREFIX + body + _SUFFIX for name, body in {**_POSITIVE, **_NEGATIVE}.items()}


@pytest.fixture(scope="module")
def runtime_last_call() -> dict[str, str]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the authored native-effect oracle")
    script = r"""
const vm = require('node:vm'), fs = require('node:fs'), out = {};
for (const [name, source] of Object.entries(JSON.parse(fs.readFileSync(0, 'utf8')))) {
  const calls = [], sandbox = {
    flag: true,
    fetch: value => calls.push(String(value)),
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    WebSocket: function(url, protocol) { String(url); if (protocol !== undefined) String(protocol); },
    queueMicrotask: () => {}
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox, {timeout: 1000});
  out[name] = calls.at(-1);
}
process.stdout.write(JSON.stringify(out));
"""
    completed = subprocess.run(
        [node, "-e", script], input=json.dumps(_SOURCES), text=True,
        capture_output=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("name", _SOURCES)
@pytest.mark.parametrize("reverse_rule_order", [False, True])
def test_native_effect_boundaries(
    name: str, reverse_rule_order: bool, runtime_last_call: dict[str, str],
) -> None:
    source = _SOURCES[name]
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "native-effects.js", "native-effects")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    if reverse_rule_order:
        engine.rules.reverse()
    findings = engine.analyze(ir, context)
    candidates = public_static_analysis(ir, context).atob_candidates
    if name in _POSITIVE:
        assert runtime_last_call[name] == _URL
        assert any(candidate.decoded_value == _URL for candidate in candidates)
        assert any(row.value_type == "api_endpoint" and row.extracted_value == _URL for row in findings)
        assert not any(row.value_type == "potential_secret" and row.extracted_value == _LAST for row in findings)
    else:
        assert runtime_last_call[name] == _LAST
        assert all(candidate.decoded_value != _URL for candidate in candidates)
        assert not any(row.value_type == "api_endpoint" and row.extracted_value == _URL for row in findings)
        assert any(row.value_type == "potential_secret" and row.extracted_value == _LAST for row in findings)


def test_native_string_proof_requires_every_complete_alternative() -> None:
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    detector = EndpointDetector()
    native = {**detector._flow_unknown(declared=True), "native_string_result": True}
    literal = detector._flow_static_string("/path")
    opaque = detector._flow_unknown(declared=True)
    assert detector._flow_is_known_string(native)
    assert detector._flow_is_known_string(detector._flow_path_union((native, literal)))
    assert not detector._flow_is_known_string(detector._flow_path_union((native, opaque)))
    assert not detector._flow_is_known_string({**native, detector._FLOW_CAPTURE_PROJECTION_LOST: True})
    assert not detector._flow_is_known_string({**native, "state": {"implicit_retained_values": [opaque]}})
    assert not detector._flow_is_known_string({
        "kind": "path_union", "state": {"alternatives": [native], "truncated": True},
    })
    assert not detector._flow_is_known_string(detector._flow_join_binding(native, opaque, {}))
    assert detector._flow_is_known_string(detector._flow_join_binding(native, {**native, "was_http": True}, {}))
