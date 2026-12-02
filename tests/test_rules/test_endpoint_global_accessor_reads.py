"""Bare browser-global reads execute their accessor before consuming its value."""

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
from tests.fixtures.wpa_lane_support import authenticated

_SOURCES = {
    "constructor-restoration": """
        const SavedURL=URL;
        Object.defineProperty(window,"URL",{get(){return SavedURL}});
        fetch(new URL("/api/accessor","https://api.example"));
        Object.defineProperty(self,"URL",{value:SavedURL});
        fetch(new URL("/api/restored","https://api.example"));
        fetch("/api/continued");
    """,
    "receiver-and-order": """
        const savedFetch=fetch;let url="/api/before";
        Object.defineProperty(window,"fetch",{get(){
            url="/api/after";
            return this.window===window?savedFetch:undefined;
        }});
        fetch(url);
        savedFetch("/api/continued");
    """,
    "getter-throws": """
        const savedFetch=fetch;
        Object.defineProperty(window,"fetch",{get(){
            savedFetch("/api/getter");throw 1;
        }});
        try {fetch(savedFetch("/api/unreachable-argument"));}
        catch {savedFetch("/api/caught");}
        savedFetch("/api/continued");
    """,
    "snapshot-restoration": """
        const savedFetch=fetch;
        Object.defineProperty(window,"fetch",{get(){return savedFetch}});
        const snapshot=fetch;
        Object.defineProperty(self,"fetch",{value:savedFetch});
        snapshot("/api/snapshot");fetch("/api/restored");
    """,
    "new-property-nonconfigurable": """
        const target={};
        Object.defineProperty(target,"native",{value:fetch});
        try {
            Object.defineProperty(target,"native",{value:undefined});
            fetch("/api/unreachable");
        } catch {fetch("/api/caught");}
        target.native("/api/preserved");
    """,
}

# Keep the original unmodeled global self-property read as a separate partial
# contract. Receiver identity and getter/argument order do not require that read.
_ORIGINAL_RECEIVER_AND_ORDER = _SOURCES["receiver-and-order"]
_SOURCES["receiver-and-order"] = _ORIGINAL_RECEIVER_AND_ORDER.replace(
    "this.window===window", "this===window",
)
_PARTIAL_SOURCES = {
    "original-window-self-property": _ORIGINAL_RECEIVER_AND_ORDER,
}
# An explicit descriptor now supplies the missing own-property authority. This
# authored Node global is configurable; browser Window.window may not be.
_SOURCES["source-owned-window-getter"] = _ORIGINAL_RECEIVER_AND_ORDER.replace(
    "fetch(url);",
    'Object.defineProperty(globalThis,"window",{configurable:true,get(){'
    'url="/api/window-getter";return globalThis}});fetch(url);',
)
for _name in ("constructor-restoration", "receiver-and-order", "getter-throws", "snapshot-restoration"):
    _SOURCES[f"qualified-{_name}"] = _SOURCES[_name].replace(
        "fetch(", "window.fetch(",
    ).replace("new URL(", "new window.URL(")
_SOURCES["computed-global-getter"] = _SOURCES["receiver-and-order"].replace(
    "fetch(url)", 'self["fetch"](url)',
)
_SOURCES["aliased-global-getter"] = _SOURCES["receiver-and-order"].replace(
    "fetch(url)", 'const host=globalThis;host.fetch(url)',
)


@pytest.fixture(scope="module")
def oracle():
    executable = shutil.which("node")
    if executable is None:
        pytest.skip("Node is required for the global accessor oracle")
    script = """
const fs=require("node:fs"),out={},nativeURL=URL;
for(const [name,source] of Object.entries(JSON.parse(fs.readFileSync(0,"utf8")))){
    const calls=[];
    Object.defineProperties(globalThis,{
        window:{value:globalThis,configurable:true,writable:true},
        self:{value:globalThis,configurable:true,writable:true},
        fetch:{value:value=>calls.push(String(value)),configurable:true,writable:true},
        URL:{value:nativeURL,configurable:true,writable:true}
    });
    Function(source)();
    out[name]=calls;
}
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run(
        [executable, "-e", script], input=json.dumps({**_SOURCES, **_PARTIAL_SOURCES}),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


def _analyze(source, whole_engine):
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    ir = build_ir(parsed.ast, "global-accessor.js", "global-accessor")
    context = AnalysisContext(ir.file_url, ir.file_hash, source)
    if whole_engine:
        engine = RuleEngine(Config().rules)
        engine.register_defaults()
        findings = authenticated(engine.analyze(ir, context), context.source_content)
    else:
        findings = list(authenticated(EndpointDetector().match(ir, context), context.source_content))
    actual = [
        (row.extracted_value, row.confidence.value)
        for row in findings if row.value_type == "api_endpoint"
    ]
    return actual, context.metadata


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _SOURCES)
def test_bare_global_accessor_matches_native_get_value(name, whole_engine, oracle):
    actual, metadata = _analyze(_SOURCES[name], whole_engine)
    assert actual == [(value, "high") for value in oracle[name]]
    if name in {"receiver-and-order", "source-owned-window-getter"}:
        assert not metadata.get("analysis_incomplete")


@pytest.mark.parametrize("whole_engine", [False, True])
@pytest.mark.parametrize("name", _PARTIAL_SOURCES)
def test_unmodeled_global_self_property_preserves_partial_authority(name, whole_engine, oracle):
    assert oracle[name] == ["/api/after", "/api/continued"]
    actual, metadata = _analyze(_PARTIAL_SOURCES[name], whole_engine)
    assert actual == [("${dynamic}", "low"), ("/api/continued", "high")]
    assert metadata.get("analysis_incomplete") == [{
        "component": "endpoint_detector", "rule_id": "endpoint-detector",
        "phase": "http_provenance", "reason": reason,
        "partial_results": True, "limit": 0,
        "coverage_preserved": True,
    } for reason in (
        "scalar_write_value_unresolved", "ambient_property_read_unresolved", "implicit_coercion_unresolved",
    )]
