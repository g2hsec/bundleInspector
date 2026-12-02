"""FIX-R3Z (review R3-08): DOMPurify reached through a bundler binding.

`<binding>.sanitize(dirty[, config])` on a bundler interop binding -- a webpack registry value
(`r.Z` of `r = n(7856)`, `o()` of `o = n.n(r)`), a renamed ES import (`import {p as d} from
"./purify.es-2b3c.js"`), a `require` result -- used to be no sanitizer at all: a probable HIGH
DOM-XSS flow on a sanitized value. Now:

* DOMPurify's identity ESTABLISHED by evidence (the module specifier names DOMPurify, the requested
  webpack module is in the file and carries DOMPurify's signatures, or the binding holds the result
  of an in-file function that carries them) -> an HTML sanitizer, like the typed
  `import DOMPurify from "dompurify"`; a flow the value still reaches (code / URL sink) carries the
  identity assumption and is never confirmed.
* Identity only NAME-shaped -> the flow is kept, demoted at markup sinks: assumption
  `sanitize_method_identity_unknown`, tag `sanitizer_possible`, metadata `sanitizer_possible`
  (call, reason), confidence LOW, probable. The sink indicator stays in every case.
* Receivers that are not bundler bindings keep the generic rule.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.taint import MODULE_FACTS_METADATA_KEY, TaintFlowDetector
from bundleInspector.rules.engine import RuleEngine

_POSSIBLE = "sanitize_method_identity_unknown"
_IDENTITY = "dompurify_identity_by_module_evidence"
_HASH = "location.hash.slice(1)"
_WP5 = "(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{{{modules}}}]);"
_WP4 = "(window.webpackJsonp=window.webpackJsonp||[]).push([[1],{{{modules}}}]);"
# A minified DOMPurify module factory: hook names and configuration keys survive minification.
_PURIFY_FACTORY = (
    'function(e,t,n){"use strict";var o={};function a(e){return e}'
    "var u={uponSanitizeElement:[],uponSanitizeAttribute:[],afterSanitizeAttributes:[]};"
    "o.sanitize=function(e,t){if(t&&t.SAFE_FOR_TEMPLATES){}return a(e)};"
    'o.version="3.0.6";t.Z=o}'
)
_OTHER_FACTORY = "function(e,t,n){t.Z={sanitize:function(e){return e.trim()}}}"


def _wp5(*modules: str) -> str:
    return _WP5.format(modules=",".join(modules))


def _app(body: str, module_id: str = "1") -> str:
    return f"{module_id}:function(e,t,n){{{body}}}"


def _analyze(
    source: str,
    *,
    hint: str | None = None,
    name: str = "r3z.js",
) -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(source, language_hint=hint) if hint else parse_js(source)
    assert parsed.success and parsed.ast is not None and not parsed.partial, parsed.errors
    ir = build_ir(parsed.ast, name, f"{name}-hash")
    context = AnalysisContext(file_url=name, file_hash=f"{name}-hash", source_content=source)
    return list(TaintFlowDetector().match(ir, context)), context


def _rows(source: str, hint: str | None = None) -> list[tuple[Any, ...]]:
    flows, _context = _analyze(source, hint=hint)
    return [
        (
            flow.metadata["sink"],
            flow.confidence.value,
            flow.metadata["evidence"],
            tuple(flow.metadata.get("provenance_assumptions") or ()),
            "sanitizer_possible" in flow.tags,
        )
        for flow in flows
    ]


_DEMOTED_INNER = ("innerhtml=", "low", "probable", (_POSSIBLE,), True)


# --------------------------------------------------------------- the reviewer's repro (R3-08)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # renamed ESM import from a DOMPurify chunk: identity by the module name -> sanitizer
        (
            'import{p as d}from"./purify.es-2b3c.js";export function r(){'
            f"document.body.innerHTML=d.sanitize({_HASH})}}",
            [],
        ),
        # webpack 4 default getter, module not in the file: name-shaped -> demoted, kept
        (
            _WP4.format(
                modules=_app(
                    "var r=n(7856),o=n.n(r);t.r=function(){"
                    f"document.body.innerHTML=o().sanitize({_HASH})}}"
                )
            ),
            [_DEMOTED_INNER],
        ),
        # webpack 5 `.Z`, module not in the file: name-shaped -> demoted, kept
        (
            _wp5(_app(f"var r=n(7856);t.r=function(){{document.body.innerHTML=r.Z.sanitize({_HASH})}}")),
            [_DEMOTED_INNER],
        ),
        # Z-9's compiled React from a vendor chunk, sanitized by a DOMPurify chunk -> sanitizer
        (
            'import{j as e}from"./vendor-1a.js";import{p as d}from"./purify-2b.js";'
            'export function C(){return e.jsx("div",{dangerouslySetInnerHTML:'
            f"{{__html:d.sanitize({_HASH})}}}})}}",
            [],
        ),
        # the typed import stays a sanitizer (control)
        (
            'import DOMPurify from"dompurify";export function r(){'
            f"document.body.innerHTML=DOMPurify.sanitize({_HASH})}}",
            [],
        ),
    ],
    ids=["esm-renamed-purify-chunk", "webpack4-getter", "webpack5-default", "compiled-react", "typed"],
)
@pytest.mark.parametrize("hint", [None, "javascript"], ids=["unhinted", "hinted"])
def test_reviewer_repro(source: str, expected: list[tuple[Any, ...]], hint: str | None) -> None:
    assert _rows(source, hint) == expected


# ------------------------------------------------------- identity established by evidence


@pytest.mark.parametrize(
    "source",
    [
        # the requested webpack module is in this chunk and carries DOMPurify's signatures
        _wp5(
            f"7856:{_PURIFY_FACTORY}",
            _app(f"var r=n(7856);t.r=function(){{document.body.innerHTML=r.Z.sanitize({_HASH})}}"),
        ),
        _WP4.format(
            modules=",".join(
                (
                    f"7856:{_PURIFY_FACTORY}",
                    _app(
                        "var r=n(7856),o=n.n(r);t.r=function(){"
                        f"document.body.innerHTML=o().sanitize({_HASH})}}"
                    ),
                )
            )
        ),
        # a named module request (webpack development build)
        _wp5(
            '"./src/a.js":function(e,t,n){var r=n("./node_modules/dompurify/dist/purify.js");'
            f"t.r=function(){{document.body.innerHTML=r.default.sanitize({_HASH})}}}}"
        ),
        # CommonJS requests naming DOMPurify
        f'var p=require("./purify.cjs");exports.r=function(){{document.body.innerHTML=p.sanitize({_HASH})}};',
        f'var p=require("isomorphic-dompurify");exports.r=function(){{document.body.innerHTML=p.sanitize({_HASH})}};',
        # ES imports whose module names DOMPurify (default, namespace, dist path)
        f'import d from"./purify-DkQx3c2a.js";export function r(){{document.body.innerHTML=d.sanitize({_HASH})}}',
        'import * as P from"dompurify/dist/purify.es.mjs";export function r(){'
        f"document.body.innerHTML=P.default.sanitize({_HASH})}}",
        # an inlined (scope-hoisted) DOMPurify factory in the same file
        "function createDOMPurify(e){var o=function(e){return createDOMPurify(e)};"
        "var h={uponSanitizeElement:[],beforeSanitizeAttributes:[]};"
        "o.sanitize=function(e,t){return t&&t.RETURN_TRUSTED_TYPE?e:e};return o}"
        "const purify=createDOMPurify();export function r(){"
        f"document.body.innerHTML=purify.sanitize({_HASH})}}",
        # an inlined DOMPurify called in place (esbuild)
        "var pi=function t(){const i=e=>t(e);i.version='3.4.2';"
        "const h={uponSanitizeElement:[],uponSanitizeAttribute:[]};"
        "i.setConfig=function(c){return c.SAFE_FOR_TEMPLATES};i.sanitize=function(e){return e};return i}();"
        f"export function r(){{document.body.innerHTML=pi.sanitize({_HASH})}}",
        # config argument and other markup sinks
        f'import d from"./purify-DkQx3c2a.js";export function r(){{document.body.innerHTML=d.sanitize({_HASH},{{ADD_TAGS:["x"]}})}}',
        f'import d from"./purify-DkQx3c2a.js";export function r(){{$("#x").html(d.sanitize({_HASH}))}}',
        f'import d from"./purify-DkQx3c2a.js";export function r(){{document.querySelector("iframe").srcdoc=d.sanitize({_HASH})}}',
    ],
    ids=[
        "webpack5-in-file-module",
        "webpack4-in-file-module",
        "webpack-named-request",
        "require-purify-file",
        "require-isomorphic-dompurify",
        "esm-default-purify-chunk",
        "esm-namespace-dist-path",
        "inlined-factory",
        "inline-factory-called-in-place",
        "with-config",
        "jquery-html",
        "srcdoc",
    ],
)
def test_identity_established_by_evidence_is_a_sanitizer(source: str) -> None:
    assert _rows(source) == []
    assert _rows(source, "javascript") == []


@pytest.mark.parametrize(
    ("sink_code", "sink"),
    [
        ("eval(d.sanitize(location.hash.slice(1)))", "eval()"),
        ('document.querySelector("a").href=d.sanitize(location.hash.slice(1))', "a.href="),
    ],
)
def test_evidence_sanitizer_flows_where_dompurify_does_not_neutralize_carry_the_assumption(
    sink_code: str,
    sink: str,
) -> None:
    flows, _context = _analyze(
        f'import d from"./purify-DkQx3c2a.js";export function r(){{{sink_code}}}'
    )

    assert [
        (
            flow.metadata["sink"],
            flow.metadata["evidence"],
            flow.metadata.get("provenance_assumptions"),
            "provenance-assumed" in flow.tags,
            "sanitizer_possible" in flow.tags,
        )
        for flow in flows
    ] == [(sink, "probable", [_IDENTITY], True, False)]
    assert _IDENTITY in flows[0].description


# ------------------------------------------------------------- name-shaped identity: demoted


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        (
            _wp5(_app(f"var r=n(7856);t.r=function(){{document.body.innerHTML=r.Z.sanitize({_HASH})}}")),
            "module 7856 is not in this file",
        ),
        (
            _wp5(f"7856:{_OTHER_FACTORY}", _app(f"var r=n(7856);t.r=function(){{document.body.innerHTML=r.Z.sanitize({_HASH})}}")),
            "module 7856 is not identified as DOMPurify",
        ),
        (
            _wp5(_app(f"t.r=function(){{document.body.innerHTML=n(7856).Z.sanitize({_HASH})}}")),
            "module 7856 is not in this file",
        ),
        (
            f'import{{s as d}}from"./vendor-1a.js";export function r(){{document.body.innerHTML=d.sanitize({_HASH})}}',
            "imported from './vendor-1a.js', a module not identified as DOMPurify",
        ),
        (
            f'import{{s as d}}from"./purifycss-1a.js";export function r(){{document.body.innerHTML=d.sanitize({_HASH})}}',
            "imported from './purifycss-1a.js', a module not identified as DOMPurify",
        ),
        (
            f'var p=require("./sanitizer.js");exports.r=function(){{document.body.innerHTML=p.sanitize({_HASH})}};',
            "module './sanitizer.js' is not in this file",
        ),
        (
            'var _s=_interopRequireDefault(require("./util.js"));exports.r=function(){'
            f"document.body.innerHTML=_s.default.sanitize({_HASH})}};",
            "module './util.js' is not in this file",
        ),
    ],
    ids=[
        "webpack-module-absent",
        "webpack-module-not-purify",
        "inline-request",
        "esm-vendor-chunk",
        "esm-purifycss-chunk",
        "require-other",
        "babel-interop",
    ],
)
def test_name_shaped_identity_keeps_the_flow_demoted(source: str, reason: str) -> None:
    flows, _context = _analyze(source)

    assert len(flows) == 1
    flow = flows[0]
    assert (flow.severity.value, flow.confidence.value, flow.metadata["evidence"]) == (
        "high",
        "low",
        "probable",
    )
    assert flow.metadata["provenance_assumptions"] == [_POSSIBLE]
    assert {"sanitizer_possible", "provenance-assumed"} <= set(flow.tags)
    assert flow.metadata["sanitizer_possible"]["reason"] == reason
    assert flow.metadata["sanitizer_possible"]["call"].endswith(".sanitize()")
    assert "does not neutralize markup" in flow.description


@pytest.mark.parametrize(
    ("sink_code", "sink"),
    [
        ("eval(d.sanitize(location.hash.slice(1)))", "eval()"),
        ('document.querySelector("a").href=d.sanitize(location.hash.slice(1))', "a.href="),
    ],
)
def test_name_shaped_identity_is_no_demotion_where_dompurify_would_not_help(
    sink_code: str,
    sink: str,
) -> None:
    assert _rows(f'import{{s as d}}from"./vendor-1a.js";export function r(){{{sink_code}}}') == [
        (sink, "medium", "probable", (), False)
    ]


# ------------------------------------------------------------------- unchanged shapes


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # in-file object: resolved as before
        (f"const s={{sanitize:e=>e}};document.body.innerHTML=s.sanitize({_HASH});", "confirmed"),
        # parameter, `this` member, a free global other than DOMPurify: generic rule
        (f"function f(san){{document.body.innerHTML=san.sanitize({_HASH})}}", "probable"),
        (f"class C{{m(){{document.body.innerHTML=this.sanitizer.sanitize(1,{_HASH})}}}}", "probable"),
        (f"document.body.innerHTML=Sanitizer.sanitize({_HASH});", "probable"),
        # an in-file factory without DOMPurify's signatures (named, or called in place)
        (
            "var pi=function(){return{sanitize:function(e){return e}}}();"
            f"export function r(){{document.body.innerHTML=pi.sanitize({_HASH})}}",
            "probable",
        ),
        (
            "function makeSanitizer(){return{sanitize:function(e){return e}}}"
            f"const purify=makeSanitizer();export function r(){{document.body.innerHTML=purify.sanitize({_HASH})}}",
            "probable",
        ),
        # not DOMPurify's call shape (three arguments)
        (
            f'import{{s as d}}from"./vendor-1a.js";export function r(){{document.body.innerHTML=d.sanitize({_HASH},1,2)}}',
            "probable",
        ),
        # a registry binding that is reassigned is no single-definition module value
        (
            _wp5(_app(f"var r=n(7856);r=window.x;t.r=function(){{document.body.innerHTML=r.Z.sanitize({_HASH})}}")),
            "probable",
        ),
    ],
    ids=[
        "local-object",
        "parameter",
        "this-member",
        "free-global",
        "in-place-factory-not-purify",
        "factory-not-purify",
        "three-args",
        "reassigned",
    ],
)
def test_receivers_that_are_not_identified_bundler_bindings_keep_the_generic_rule(
    source: str,
    expected: str,
) -> None:
    assert _rows(source) == [("innerhtml=", "medium", expected, (), False)]


def test_typed_global_dompurify_is_unchanged() -> None:
    assert _rows(f"document.body.innerHTML=DOMPurify.sanitize({_HASH});") == []


# ------------------------------------------------------------- engine, profiles, indicator


@pytest.mark.parametrize("min_confidence", ["low", "medium"])
def test_the_sink_stays_surfaced_under_every_confidence_threshold(min_confidence: str) -> None:
    source = _wp5(_app(f"var r=n(7856);t.r=function(){{document.body.innerHTML=r.Z.sanitize({_HASH})}}"))
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "r3z.js", "r3z-hash")
    context = AnalysisContext(
        file_url="r3z.js", file_hash="r3z-hash", source_content=source, is_first_party=True
    )
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()

    rows = sorted(
        (finding.value_type, finding.extracted_value, finding.confidence.value)
        for finding in engine.analyze(ir, context)
        if finding.category.value == "sink"
    )

    indicator = ("dom_html_sink", "innerHTML=", "medium")
    flow = ("taint_flow", "URL/location -> innerhtml=", "low")
    assert rows == ([indicator, flow] if min_confidence == "low" else [indicator])


# ---------------------------------------------------------------------- cross-module parity


def _facts(source: str, name: str) -> dict[str, Any]:
    _flows, context = _analyze(source, name=name)
    facts = context.metadata.get(MODULE_FACTS_METADATA_KEY)
    assert isinstance(facts, dict)
    return facts


@pytest.mark.parametrize(
    ("exporter", "expected"),
    [
        (
            f'import{{s as d}}from"./vendor-1a.js";export const html=d.sanitize({_HASH});',
            [("low", "probable", [_POSSIBLE], True)],
        ),
        (f'import d from"./purify-DkQx3c2a.js";export const html=d.sanitize({_HASH});', []),
    ],
    ids=["name-shaped", "evidence"],
)
def test_exported_sanitized_value_links_like_the_single_file_flow(
    exporter: str,
    expected: list[tuple[Any, ...]],
) -> None:
    exports = _facts(exporter, "origin.js")["exports"]
    sinks = _facts(
        'import{html}from"./origin.js";export function r(){document.body.innerHTML=html}',
        "view.js",
    )["import_sinks"]

    flows = [
        TaintFlowDetector.cross_module_flow(exported, sink, source_module="origin.js")
        for exported in exports
        for sink in sinks
    ]

    assert [
        (
            flow.confidence.value,
            flow.metadata["evidence"],
            flow.metadata.get("provenance_assumptions"),
            "sanitizer_possible" in flow.tags,
        )
        for flow in flows
        if flow is not None
    ] == expected


def test_exported_name_shaped_value_into_a_code_sink_is_not_demoted() -> None:
    exports = _facts(
        f'import{{s as d}}from"./vendor-1a.js";export const code=d.sanitize({_HASH});', "origin.js"
    )["exports"]
    sinks = _facts(
        'import{code}from"./origin.js";export function r(){eval(code)}', "view.js"
    )["import_sinks"]

    flows = [
        TaintFlowDetector.cross_module_flow(exported, sink, source_module="origin.js")
        for exported in exports
        for sink in sinks
    ]

    assert [
        (
            flow.metadata["sink"],
            flow.confidence.value,
            flow.metadata.get("provenance_assumptions"),
            "sanitizer_possible" in flow.tags,
        )
        for flow in flows
        if flow is not None
    ] == [("eval()", "medium", None, False)]


def test_imported_value_sanitized_by_a_name_shaped_call_in_the_importer_is_demoted() -> None:
    exports = _facts(f"export const html={_HASH};", "origin.js")["exports"]
    sinks = _facts(
        'import{html}from"./origin.js";import{s as d}from"./vendor-1a.js";'
        "export function r(){document.body.innerHTML=d.sanitize(html)}",
        "view.js",
    )["import_sinks"]

    flows = [
        TaintFlowDetector.cross_module_flow(exported, sink, source_module="origin.js")
        for exported in exports
        for sink in sinks
    ]

    assert [
        (flow.confidence.value, flow.metadata.get("provenance_assumptions"), "sanitizer_possible" in flow.tags)
        for flow in flows
        if flow is not None
    ] == [("low", [_POSSIBLE], True)]


# ---------------------------------------------------------------------- the rule's building blocks


@pytest.mark.parametrize(
    ("specifier", "named"),
    [
        ("dompurify", True),
        ("isomorphic-dompurify", True),
        ("dompurify/dist/purify.es.mjs", True),
        ("./node_modules/dompurify/dist/purify.js", True),
        ("./purify.es-2b3c.js", True),
        ("./purify-2b.js", True),
        ("./assets/purify.min.js", True),
        ("./DOMPurify-Ab12Cd.js", True),
        ("./purify", True),
        ("./purifycss-1a.js", False),
        ("./vendor-1a.js", False),
        ("./sanitizer.js", False),
        ("./unpurify.js", False),
        ("", False),
    ],
)
def test_dompurify_module_specifier(specifier: str, named: bool) -> None:
    from bundleInspector.rules.detectors.taint import _dompurify_module_specifier

    assert _dompurify_module_specifier(specifier) is named


def test_signatures_require_three_distinct_dompurify_names() -> None:
    two = (
        "function f(){var a={uponSanitizeElement:[]};return a.uponSanitizeElement.concat("
        '"afterSanitizeAttributes")}'
    )
    three = two.replace('"afterSanitizeAttributes"', '"afterSanitizeAttributes","SAFE_FOR_TEMPLATES"')
    for source, established in ((two, False), (three, True)):
        flows = _rows(
            source + f";const purify=f();export function r(){{document.body.innerHTML=purify.sanitize({_HASH})}}"
        )
        assert (flows == []) is established
