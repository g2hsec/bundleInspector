"""WP-B: DOM sink indicators for compiled React/Vue bundles and new attribute/code sinks.

TNT-01 compiled React (`(0, r.jsx)(...)` on bundler module values, lexical fallback),
TNT-02 compiled Vue (`v-html` dynamic-props signature, render functions, Vue 2 `domProps`),
TNT-04 indicator parity (`on*` handler attributes, `$.globalEval`), and SHARED-02 large files
(semantic node cap degrades to direct syntax; a budget-capped source binding that the public
verifier keeps valid stays analyzed, a binding it refuses stays silent).
Every positive shape has a benign look-alike that must stay silent.
"""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import public_config as public_config_module
from bundleInspector.rules.detectors import sinks as sinks_module
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.sinks import DomSinkDetector


def _sinks(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "wpb-sinks.js", "wpb-hash")
    context = AnalysisContext(file_url="wpb-sinks.js", file_hash="wpb-hash", source_content=source)
    return list(DomSinkDetector().match(ir, context))


def _by_value(source: str, value: str) -> list[RuleResult]:
    return [finding for finding in _sinks(source) if finding.extracted_value == value]


# ----------------------------------------------------------------- TNT-01 compiled React


@pytest.mark.parametrize(
    "source",
    [
        # bench l_react_compiled_dangerous.js, free (unwritten) module globals
        'function Ze(e){var t=e.post;return(0,r.jsx)("div",{className:"post-body",'
        "dangerouslySetInnerHTML:{__html:t.bodyHtml}})}",
        # webpack 5 module factory: `r = n(85893)` (react/jsx-runtime by numeric id)
        '(function(e,t,n){"use strict";var r=n(85893);function Ze(p){'
        'return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:p.html}})}})',
        # webpack 4 hashed string id
        '(function(e,t,n){var r=n("q1tI");function Ze(p){'
        'return(0,r.jsxs)("div",{dangerouslySetInnerHTML:{__html:p.html}})}})',
        # webpack compat default-export getter `a = n.n(r)`, `a().createElement(...)`
        "(function(e,t,n){var r=n(67294),a=n.n(r);function Q(p){"
        'return a().createElement("div",{dangerouslySetInnerHTML:{__html:p.h}})}})',
        # Babel interop wrapper around a module-registry value
        "(function(e,t,n){var r=_interopRequireDefault(n(67294));function Q(p){"
        'return r.default.createElement("div",{dangerouslySetInnerHTML:{__html:p.h}})}})',
        # `x.createElement` on an unwritten free global
        'function A(p){return i.createElement("div",{dangerouslySetInnerHTML:{__html:p.html}})}',
    ],
)
def test_compiled_react_factory_shape_is_a_high_sink(source: str) -> None:
    findings = _by_value(source, "dangerouslySetInnerHTML")

    assert len(findings) == 1
    assert findings[0].value_type == "dom_html_sink"
    assert findings[0].severity.value == "high"
    assert findings[0].confidence.value == "medium"
    assert findings[0].metadata["sink_evidence"] == "factory_shape"


def test_typed_react_factory_keeps_its_unannotated_result() -> None:
    source = (
        'import {jsx as _jsx} from "react/jsx-runtime";'
        '_jsx("div",{dangerouslySetInnerHTML:{__html:payload}})'
    )
    findings = _by_value(source, "dangerouslySetInnerHTML")

    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert "sink_evidence" not in findings[0].metadata


@pytest.mark.parametrize(
    "source",
    [
        # props merged through a helper before reaching the (unidentified) factory
        'function A(p){return Object.assign({},p,{dangerouslySetInnerHTML:{__html:p.html}})}',
        # Rollup/Vite chunk import with a mangled export name
        'import{j as l}from"./vendor.js";'
        'function A(p){return l("div",{dangerouslySetInnerHTML:{__html:p.html}})}',
        # props object built separately, then passed on
        "function A(p){var o={dangerouslySetInnerHTML:{__html:p.html}};return l(o)}",
        # spread into a consumed props object
        "function A(p){var o={dangerouslySetInnerHTML:{__html:p.html}};return l({...o,id:1})}",
        # props factory
        "function props(p){return {dangerouslySetInnerHTML:{__html:p.html}}}",
    ],
)
def test_consumed_react_props_object_is_a_low_confidence_lexical_sink(source: str) -> None:
    findings = _by_value(source, "dangerouslySetInnerHTML")

    assert len(findings) == 1
    assert findings[0].severity.value == "medium"
    assert findings[0].confidence.value == "low"
    assert findings[0].metadata["sink_evidence"] == "lexical_shape"


@pytest.mark.parametrize(
    "source",
    [
        # literal-only markup is not injectable
        'function A(){return(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:"<b>x</b>"}})}',
        "var o={dangerouslySetInnerHTML:{__html:`<b>static</b>`}};l(o)",
        # an object literal that never reaches any consumer
        "const data={dangerouslySetInnerHTML:{__html:x}};",
        # factory-named callee with in-file evidence of another value
        'function shadow(React){React.createElement("div",{dangerouslySetInnerHTML:{__html:x}})}',
        'function f(jsx){jsx("div",{dangerouslySetInnerHTML:{__html:x}})}',
        'const React={createElement(){}};React.createElement("div",'
        "{dangerouslySetInnerHTML:{__html:x}})",
        'function jsx(){return null}jsx("div",{dangerouslySetInnerHTML:{__html:x}})',
        # (an ES import from another module is a shape-tier factory since WP-Z Z-9:
        # tests/test_rules/test_wpz_react_esm_and_timer_sinks.py)
        'import {useMemo as jsx} from "react";jsx("div",{dangerouslySetInnerHTML:{__html:x}})',
        'const runtime=require("./custom");runtime.jsx("div",{dangerouslySetInnerHTML:{__html:x}})',
        'let React=require("react");React=customFactory;'
        'React.createElement("div",{dangerouslySetInnerHTML:{__html:x}})',
        'React=customFactory;React.createElement("div",{dangerouslySetInnerHTML:{__html:x}})',
        # a module-registry binding that is later reassigned is no longer opaque
        '(function(e,t,n){var r=n(85893);r=local;'
        '(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:x}})})',
        # a named (path) module request is a known module, not an opaque registry value
        '(function(e,t,n){var r=n("./src/custom.js");'
        '(0,r.jsx)("div",{dangerouslySetInnerHTML:{__html:x}})})',
        # browser host objects are never module values
        'document.createElement("div",{dangerouslySetInnerHTML:{__html:x}})',
        'var d=document;d.createElement("div",{dangerouslySetInnerHTML:{__html:x}})',
    ],
)
def test_react_look_alikes_stay_silent(source: str) -> None:
    assert _by_value(source, "dangerouslySetInnerHTML") == []


# ----------------------------------------------------------------- TNT-02 compiled Vue


@pytest.mark.parametrize(
    ("source", "label"),
    [
        (
            'function render(_ctx,_cache){return _openBlock(),_createElementBlock("div",null,'
            '[_createElementVNode("div",{innerHTML:_ctx.html},null,8,["innerHTML"])])}',
            "vnode innerHTML",
        ),
        # hoisted dynamic-props list and a mangled factory binding
        (
            'const _hoisted_1=["innerHTML"];'
            'function render(_ctx){return l("div",{innerHTML:_ctx.html},null,8,_hoisted_1)}',
            "vnode innerHTML",
        ),
        ('function r(x){return h("div",{innerHTML:x.body})}', "vnode innerHTML"),
        ('import {h} from "vue";function r(x){return h("div",{innerHTML:x.body})}', "vnode innerHTML"),
        (
            'import * as Vue from "vue";function r(x){return Vue.h("div",{innerHTML:x.body})}',
            "vnode innerHTML",
        ),
        (
            "var render=function(){var _vm=this,_c=_vm._self._c;"
            'return _c("div",{domProps:{innerHTML:_vm._s(_vm.html)}})}',
            "domProps.innerHTML",
        ),
        # Vue 2 render function receiving `h` as a parameter
        (
            'function render(h){return h("div",{domProps:{innerHTML:this.html}})}',
            "domProps.innerHTML",
        ),
    ],
)
def test_compiled_vue_innerhtml_props_are_sinks(source: str, label: str) -> None:
    findings = _by_value(source, label)

    assert len(findings) == 1
    assert findings[0].value_type == "dom_html_sink"
    assert findings[0].severity.value == "high"


@pytest.mark.parametrize(
    "source",
    [
        'import {h} from "./custom";function r(x){return h("div",{innerHTML:x.body})}',
        'function r(h,x){return h("div",{innerHTML:x.body})}',
        'function render(_ctx){return l("div",{innerHTML:_ctx.html},null,8,["textContent"])}',
        'var render=function(){return _c("div",{domProps:{innerHTML:"<b>static</b>"}})}',
        "var o={domProps:{innerHTML:x}};",
        "Object.assign(config,{innerHTML:payload})",
        "cfg({innerHTML:payload})",
        'function r(){return h("div",{innerHTML:"<b>static</b>"})}',
    ],
)
def test_vue_look_alikes_stay_silent(source: str) -> None:
    findings = [
        finding
        for finding in _sinks(source)
        if finding.extracted_value in {"vnode innerHTML", "domProps.innerHTML", "innerHTML="}
    ]
    assert findings == []


# ----------------------------------------------------------------- TNT-04 indicator parity


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('document.getElementById("x").setAttribute("onmouseover",payload)', "setAttribute(onmouseover)"),
        ('$("#x").attr("onanimationstart",payload)', ".attr(onanimationstart)"),
        ("$.globalEval(payload)", "$.globalEval()"),
        ("jQuery.globalEval(payload)", "$.globalEval()"),
    ],
)
def test_handler_attributes_and_global_eval_are_sinks(source: str, value: str) -> None:
    assert _by_value(source, value)


@pytest.mark.parametrize(
    "source",
    [
        # `.prop()` writes the IDL property: a string event handler never compiles
        '$("#x").prop("onmouseover",payload)',
        'document.getElementById("x").setAttribute("data-on",payload)',
        'document.getElementById("x").setAttribute("onmouseover","static()")',
        '$.globalEval("static()")',
    ],
)
def test_handler_attribute_and_global_eval_look_alikes_stay_silent(source: str) -> None:
    assert [
        finding.extracted_value
        for finding in _sinks(source)
        if "onmouseover" in finding.extracted_value
        or "data-on" in finding.extracted_value
        or finding.extracted_value == "$.globalEval()"
    ] == []


# ----------------------------------------------------------------- SHARED-02 large files

# The walk visits the end of the program first, so a small semantic cap covers only the last
# statement and leaves the beginning to the direct-syntax remainder scan.
_CAPPED_SOURCE = (
    "document.write(location.hash);\n"
    'document.getElementById("a").innerHTML=location.hash;\n'
    + "".join(f"var v{index}={index};\n" for index in range(10))
    + "document.write(location.search);\n"
)


def _sinks_and_events(source: str) -> tuple[list[tuple[int, str]], list[dict]]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "wpb-sinks.js", "wpb-hash")
    context = AnalysisContext(file_url="wpb-sinks.js", file_hash="wpb-hash", source_content=source)
    rows = sorted((finding.line, finding.extracted_value) for finding in DomSinkDetector().match(ir, context))
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return rows, events


def test_node_walk_never_spends_the_budget_on_position_metadata() -> None:
    parsed = parse_js(_CAPPED_SOURCE)
    assert parsed.ast is not None

    nodes = list(DomSinkDetector._iter_nodes(parsed.ast))

    # loc/range/coordinate metadata used to be three of every four walked dicts
    assert all(isinstance(node.get("type"), str) for node in nodes)
    assert not any({"line", "column"} <= set(node) for node in nodes)


def test_semantic_node_cap_keeps_direct_sink_syntax_for_the_remainder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _sinks_and_events(_CAPPED_SOURCE) == (
        [(1, "document.write()"), (2, "innerHTML="), (13, "document.write()")],
        [],
    )
    monkeypatch.setattr(sinks_module, "_MAX_DOM_SINK_AST_NODES", 9)

    rows, events = _sinks_and_events(_CAPPED_SOURCE)

    # the semantic part keeps its typed sink, the remainder keeps every direct-syntax sink; only
    # the typed-only sink in the remainder needs the (unavailable) semantic tier
    assert rows == [(2, "innerHTML="), (13, "document.write()")]
    assert events == [
        {
            "component": "sink-detector",
            "reason": "ast_node_cap",
            "processed": 9,
            "limit": 9,
            "partial_results": True,
        },
        {
            "component": "sink-detector",
            "reason": "ast_node_cap_direct_remainder",
            "semantic_limit": 9,
            "remainder_scanned": 60,
            "remainder_limit": sinks_module._MAX_DOM_SINK_DIRECT_SCAN_NODES,
            "remainder_complete": True,
            "partial_results": True,
        },
    ]


def test_direct_remainder_scan_bound_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sinks_module, "_MAX_DOM_SINK_AST_NODES", 9)
    monkeypatch.setattr(sinks_module, "_MAX_DOM_SINK_DIRECT_SCAN_NODES", 5)

    rows, events = _sinks_and_events(_CAPPED_SOURCE)

    assert rows == [(13, "document.write()")]
    remainder = [event for event in events if event["reason"] == "ast_node_cap_direct_remainder"]
    assert remainder == [
        {
            "component": "sink-detector",
            "reason": "ast_node_cap_direct_remainder",
            "semantic_limit": 9,
            "remainder_scanned": 5,
            "remainder_limit": 5,
            "remainder_complete": False,
            "partial_results": True,
        }
    ]


def test_budget_limited_source_binding_keeps_sink_indicators(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)

    rows, events = _sinks_and_events("let value=location.hash;el.innerHTML=value;")
    silent_rows, silent_events = _sinks_and_events("let value=1;console.log(value);")

    # The public verifier keeps the parser-sealed binding valid (degraded): the sink indicator is
    # reported and the only disclosure is the verifier's own coverage-preserving cap event.
    assert rows == [(1, "innerHTML=")]
    assert [(event["component"], event["reason"]) for event in events] == [
        ("public_config_detector", "ast_node_cap")
    ]
    assert events[0]["coverage_preserved"] is True
    assert events[0]["limit"] == 5
    assert silent_rows == []
    assert [(event["component"], event["reason"]) for event in silent_events] == [
        ("public_config_detector", "ast_node_cap")
    ]


def test_disproven_source_binding_keeps_sinks_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)
    source = "let value=location.hash;el.innerHTML=value;"
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "wpb-sinks.js", "wpb-hash")
    context = AnalysisContext(
        file_url="wpb-sinks.js",
        file_hash="wpb-hash",
        source_content=source.replace("hash", "path"),
    )

    assert list(DomSinkDetector().match(ir, context)) == []
    assert [
        event["component"] for event in context.metadata.get("analysis_incomplete", [])
    ] == ["public_config_detector"]


def test_budget_limited_binding_requires_a_budget_reason_and_the_current_source_seal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The public verifier's verdict is the only binding authority of the sink detector.

    A budget reason alone never binds: the parser's source seal, coordinate metadata and
    structural seal must still name this exact source and AST. Every refused binding stays
    silent, including one that carries a budget reason (an AST edited after parsing).
    """
    monkeypatch.setattr(public_config_module, "_MAX_STATIC_AST_NODES", 5)
    source = "let value=location.hash;el.innerHTML=value;"

    def verdict(
        current: str = source,
        *,
        edit_ast: bool = False,
    ) -> tuple[bool, list[tuple[int, str]], list[tuple[str, str, object]]]:
        parsed = parse_js(source)
        assert parsed.ast is not None
        if edit_ast:
            # a statement added after parsing: the structural seal no longer matches
            parsed.ast["body"].append(dict(parsed.ast["body"][1]))
        ir = build_ir(parsed.ast, "wpb-sinks.js", "wpb-hash")
        context = AnalysisContext(
            file_url="wpb-sinks.js",
            file_hash="wpb-hash",
            source_content=current,
        )
        rows = sorted(
            (finding.line, finding.extracted_value)
            for finding in DomSinkDetector().match(ir, context)
        )
        events = [
            (event["component"], event["reason"], event.get("coverage_preserved"))
            for event in context.metadata.get("analysis_incomplete", [])
        ]
        return public_static_analysis(ir, context).source_binding_valid, rows, events

    # budget reason + current source seal + intact structure: bound (degraded) and analyzed
    assert verdict() == (
        True,
        [(1, "innerHTML=")],
        [("public_config_detector", "ast_node_cap", True)],
    )
    # the parser seal must still name exactly the current source
    assert verdict(source.replace("hash", "path")) == (
        False,
        [],
        [("public_config_detector", "coordinate_source_mismatch", None)],
    )
    # a budget reason next to a structure the parser did not seal is a refused binding
    assert verdict(edit_ast=True) == (
        False,
        [],
        [("public_config_detector", "ast_node_cap", None)],
    )
