"""WP-Z Z-9 / Z-10: React JSX sinks in ESM vendor-chunk output, and timer function references.

Z-9 (review R1 S-2): Vite/Rollup output imports React's JSX runtime from a hashed vendor chunk
under a mangled name (`import {j as e} from "./vendor-abc123.js"; e.jsx(...)`). An ES import from
any module other than React's own entry points is, like a webpack module-registry value,
determined only by that module, and `dangerouslySetInnerHTML` is React's own prop: a factory-named
call on such an import is a shape-tier sink (flows probable, `jsx_factory_shape_is_react`). A
typed React import keeps its provenance inside every function of the module (an exported component
is analyzed as an entry), so its flows are found there as well. Benign: constant `__html`,
sanitized values (no flow), text props, local or parameter factories, React's non-factory exports.
Z-10 (review R1 S-3): a timer's first argument is a code sink only when its form produces a
string; a member reference (`setTimeout(obj.callback, t)`), an unknown call result, a function or
a bound function is the ordinary callback use.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from bundleInspector.rules.engine import RuleEngine

_VENDOR = 'import { j as e } from "./vendor-abc123.js";\n'


def _context(source: str) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None, parsed.errors
    ir = build_ir(parsed.ast, "wpz-react.js", "wpz-react-hash")
    return ir, AnalysisContext(
        file_url="wpz-react.js", file_hash="wpz-react-hash", source_content=source
    )


def _sinks(source: str) -> list[tuple[Any, ...]]:
    ir, context = _context(source)
    return [
        (
            finding.value_type,
            finding.extracted_value,
            finding.severity.value,
            finding.confidence.value,
            finding.metadata.get("sink_evidence"),
        )
        for finding in DomSinkDetector().match(ir, context)
    ]


def _flows(source: str) -> list[tuple[Any, ...]]:
    ir, context = _context(source)
    return [
        (
            flow.extracted_value,
            flow.metadata["evidence"],
            flow.confidence.value,
            flow.metadata.get("provenance_assumptions"),
        )
        for flow in TaintFlowDetector().match(ir, context)
    ]


_SHAPE_SINK = ("dom_html_sink", "dangerouslySetInnerHTML", "high", "medium", "factory_shape")
_SHAPE_FLOW = (
    "URL/location -> dangerouslySetInnerHTML",
    "probable",
    "medium",
    ["jsx_factory_shape_is_react"],
)


# ----------------------------------------------------------------------------- Z-9


@pytest.mark.parametrize(
    "call",
    [
        'e.jsx("div", { dangerouslySetInnerHTML: { __html: location.hash } })',
        'e.jsxs("div", { dangerouslySetInnerHTML: { __html: location.hash } })',
        '(0, e.jsx)("div", { dangerouslySetInnerHTML: { __html: location.hash } })',
        'e.createElement("div", { dangerouslySetInnerHTML: { __html: location.hash } })',
    ],
)
def test_vite_vendor_chunk_jsx_runtime_is_a_shape_tier_sink_with_a_flow(call: str) -> None:
    source = _VENDOR + f"export function C() {{ return {call}; }}\n"

    assert _sinks(source) == [_SHAPE_SINK]
    assert _flows(source) == [_SHAPE_FLOW]


@pytest.mark.parametrize(
    "source",
    [
        'import { jsx } from "./custom";\nexport function C() { return jsx("div", '
        "{ dangerouslySetInnerHTML: { __html: location.hash } }); }\n",
        'import * as R from "./vendor-abc123.js";\nexport function C() { return R.jsx("div", '
        "{ dangerouslySetInnerHTML: { __html: location.hash } }); }\n",
        'import { h } from "preact";\nexport function C() { return h("div", '
        "{ dangerouslySetInnerHTML: { __html: location.hash } }); }\n",
        _VENDOR + 'e.jsx("div", { dangerouslySetInnerHTML: { __html: location.hash } });\n',
    ],
)
def test_other_imported_factories_follow_the_shape_tier(source: str) -> None:
    assert _sinks(source) == [_SHAPE_SINK]
    assert _flows(source) == [_SHAPE_FLOW]


def test_typed_react_import_keeps_its_flow_inside_an_exported_component() -> None:
    source = (
        'import { jsx as _jsx } from "react/jsx-runtime";\n'
        'export function C() { return _jsx("div", { dangerouslySetInnerHTML: '
        "{ __html: location.hash } }); }\n"
    )

    assert _sinks(source) == [("dom_html_sink", "dangerouslySetInnerHTML", "high", "medium", None)]
    assert _flows(source) == [
        ("URL/location -> dangerouslySetInnerHTML", "confirmed", "medium", None)
    ]


def test_typed_sanitizer_import_holds_inside_an_exported_function() -> None:
    # The same provenance rule removes a false flow: DOMPurify imported by the module sanitizes
    # inside its exported functions too.
    source = (
        'import DOMPurify from "dompurify";\n'
        "export function C() { document.body.innerHTML = DOMPurify.sanitize(location.hash); }\n"
    )

    assert _flows(source) == []


@pytest.mark.parametrize(
    "props",
    [
        '{ dangerouslySetInnerHTML: { __html: "<b>static</b>" } }',
        "{ dangerouslySetInnerHTML: { __html: `<b>static</b>` } }",
        "{ children: location.hash }",
        "{ title: location.hash, className: location.search }",
    ],
)
def test_vendor_chunk_benign_props_stay_silent(props: str) -> None:
    source = _VENDOR + f'export function C() {{ return e.jsx("div", {props}); }}\n'

    assert _sinks(source) == []
    assert _flows(source) == []


def test_vendor_chunk_sanitized_html_has_no_flow() -> None:
    # The sink indicator reports any dynamic HTML value (as for `innerHTML`); a sanitized value
    # is no taint flow.
    source = _VENDOR + (
        'export function C() { return e.jsx("div", { dangerouslySetInnerHTML: '
        "{ __html: DOMPurify.sanitize(location.hash) } }); }\n"
    )

    assert _sinks(source) == [_SHAPE_SINK]
    assert _flows(source) == []


@pytest.mark.parametrize(
    "source",
    [
        # React's own non-factory export, Vue's runtime, a local or parameter factory
        'import { useMemo as jsx } from "react";\njsx("div", { dangerouslySetInnerHTML: '
        "{ __html: location.hash } });\n",
        'import { h } from "vue";\nh("div", { dangerouslySetInnerHTML: { __html: location.hash } });\n',
        "function jsx() { return null; }\njsx(\"div\", { dangerouslySetInnerHTML: "
        "{ __html: location.hash } });\n",
        "export function build(jsx) { return jsx(\"div\", { dangerouslySetInnerHTML: "
        "{ __html: location.hash } }); }\n",
        # an import shadowed by a local binding
        _VENDOR + 'export function C(e) { return e.jsx("div", { dangerouslySetInnerHTML: '
        "{ __html: location.hash } }); }\n",
        # browser host objects are never factories
        'import { j as e } from "./vendor.js";\ndocument.createElement("div", '
        "{ dangerouslySetInnerHTML: { __html: location.hash } });\n",
    ],
)
def test_react_look_alikes_with_known_identity_stay_silent(source: str) -> None:
    assert _flows(source) == []
    assert [row for row in _sinks(source) if row[4] == "factory_shape"] == []


def test_vendor_chunk_shape_flow_in_the_engine() -> None:
    source = _VENDOR + (
        'export function C() { return e.jsx("div", { dangerouslySetInnerHTML: '
        "{ __html: location.hash } }); }\n"
    )
    ir, context = _context(source)
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()

    values = sorted(
        (finding.value_type, finding.extracted_value)
        for finding in engine.analyze(ir, context)
        if finding.category.value == "sink"
    )

    assert values == [
        ("dom_html_sink", "dangerouslySetInnerHTML"),
        ("taint_flow", "URL/location -> dangerouslySetInnerHTML"),
    ]


# ----------------------------------------------------------------------------- Z-10


def _timer_sinks(source: str) -> list[str]:
    return [row[1] for row in _sinks(source) if row[0] == "code_eval_sink"]


@pytest.mark.parametrize(
    "call",
    [
        "info.timeoutId = setTimeout(info.onTimeout, info.timeout);",
        "timer = setTimeout(getCallback(this), 100);",
        "setTimeout(this.tick.bind(this), 10);",
        "setTimeout(cb, 10);",
        "setTimeout(() => tick(), 10);",
        "setTimeout(function () { tick(); }, 10);",
        "setInterval(handlers[name], 1000);",
        "window.setTimeout(this.handlers.refresh, 50);",
        "setTimeout(flag ? onA : onB, 10);",
        "setTimeout(cb || noop, 10);",
        # an in-file factory that only returns functions
        "const make = () => () => tick(); setTimeout(make(), 10);",
    ],
)
def test_timer_function_references_are_not_code_sinks(call: str) -> None:
    assert _timer_sinks(call + "\n") == []


@pytest.mark.parametrize(
    ("call", "sink"),
    [
        ('setTimeout("tick()", 10);', "setTimeout(string)"),
        ('setTimeout("refresh(" + id + ")", 10);', "setTimeout(string)"),
        ("setTimeout(`run(${id})`, 10);", "setTimeout(string)"),
        ("setInterval(code.toString(), 1000);", "setInterval(string)"),
        ('setTimeout(parts.join(";"), 10);', "setTimeout(string)"),
        ("setTimeout(location.hash.slice(1), 10);", "setTimeout(string)"),
        ("setTimeout(decodeURIComponent(location.hash.slice(1)), 10);", "setTimeout(string)"),
        ('var CODE = "tick()"; setTimeout(CODE, 10);', "setTimeout(string)"),
        ('setTimeout(flag ? "a()" : "b()", 10);', "setTimeout(string)"),
        # an in-file function that can return a string
        ('const make = () => "tick()"; setTimeout(make(), 10);', "setTimeout(string)"),
        (
            'function pick(f) { if (f) return "a()"; return () => {}; } setTimeout(pick(f), 10);',
            "setTimeout(string)",
        ),
    ],
)
def test_string_producing_timer_arguments_stay_code_sinks(call: str, sink: str) -> None:
    assert _timer_sinks(call + "\n") == [sink]


def test_a_string_reaching_a_member_reference_is_still_a_taint_flow() -> None:
    source = "var o = { code: location.hash.slice(1) };\nsetTimeout(o.code, 10);\n"

    assert _timer_sinks(source) == []
    assert [flow[0] for flow in _flows(source)] == ["URL/location -> settimeout()"]
