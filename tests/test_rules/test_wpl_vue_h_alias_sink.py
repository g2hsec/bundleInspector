"""WP-L L-02: Vue's render helper `h` is a virtual-node factory under any import alias.

Two evidence tiers:
* exact `vue` / `@vue/runtime-*` import: typed, whatever the local alias is (an import binding is
  immutable, so the alias cannot be rebound);
* `h` imported by name from the same declaration as Vue-only runtime helpers (a hashed runtime
  chunk of a Vite build): Vue's hyperscript by co-import evidence -> shape tier, flows probable.
A bare local `h`, an `h` imported alone, or one imported from an unrelated module stays silent.
"""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.sinks import (
    DomSinkDetector,
    _vue_runtime_hyperscript_locals,
)
from bundleInspector.rules.detectors.taint import TaintFlowDetector
from bundleInspector.storage.models import IntermediateRepresentation

_RUNTIME = "./assets/runtime-dom-3f1b2c.js"
_RENDER = 'const NoteView={{props:["body"],render(){{return {callee}("div",{{class:"note",{prop}}})}}}};'


def _context(source: str) -> tuple[IntermediateRepresentation, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "wpl-vue.js", "wpl-vue-hash")
    return ir, AnalysisContext(file_url="wpl-vue.js", file_hash="wpl-vue-hash", source_content=source)


def _sinks(source: str) -> list[RuleResult]:
    ir, context = _context(source)
    return list(DomSinkDetector().match(ir, context))


def _flows(source: str) -> list[RuleResult]:
    ir, context = _context(source)
    return list(TaintFlowDetector().match(ir, context))


def _render(imports: str, callee: str, prop: str = "innerHTML:this.body") -> str:
    return imports + _RENDER.format(callee=callee, prop=prop)


def _vnode_sinks(source: str) -> list[tuple[str, object]]:
    return [
        (finding.extracted_value, finding.metadata.get("sink_evidence"))
        for finding in _sinks(source)
    ]


# ----------------------------------------------------------------- DOM sink indicator


def test_acceptance_fixture_line_is_a_vnode_sink() -> None:
    source = _render(
        "import{createElementVNode as _createElementVNode,openBlock as _openBlock,"
        f'createElementBlock as _createElementBlock,h as _h}}from"{_RUNTIME}";',
        "_h",
    )

    assert _vnode_sinks(source) == [("vnode innerHTML", "factory_shape")]


@pytest.mark.parametrize("helper", ["openBlock", "createVNode", "resolveComponent", "withCtx"])
@pytest.mark.parametrize("alias", ["_h", "h", "render$1"])
def test_h_next_to_a_vue_runtime_helper_is_a_shape_tier_sink(helper: str, alias: str) -> None:
    imported = "h" if alias == "h" else f"h as {alias}"
    source = _render(f'import{{{helper} as _helper,{imported}}}from"{_RUNTIME}";', alias)

    assert _vnode_sinks(source) == [("vnode innerHTML", "factory_shape")]


@pytest.mark.parametrize("module", ["vue", "@vue/runtime-dom", "@vue/runtime-core"])
@pytest.mark.parametrize("alias", ["_h", "createNode"])
def test_exact_vue_import_is_typed_under_any_alias(module: str, alias: str) -> None:
    source = _render(f'import{{h as {alias}}}from"{module}";', alias)

    # typed provenance carries no evidence qualifier
    assert _vnode_sinks(source) == [("vnode innerHTML", None)]


def test_aliased_vue_factory_exports_are_typed() -> None:
    source = _render('import{createVNode as cv}from"vue";', "cv")

    assert _vnode_sinks(source) == [("vnode innerHTML", None)]


@pytest.mark.parametrize(
    "imports",
    [
        # `h` alone names nothing: Preact, hyperscript and local helpers use the same name
        f'import{{h as _h}}from"{_RUNTIME}";',
        'import{h as _h}from"preact";',
        'import{h as _h}from"./dom-helpers.js";',
        # helpers that Vue shares with other libraries prove nothing
        f'import{{Fragment as _F,mergeProps as _m,h as _h}}from"{_RUNTIME}";',
        # the Vue helper is imported by another declaration, i.e. from another module
        f'import{{openBlock as _o}}from"./other-chunk.js";import{{h as _h}}from"{_RUNTIME}";',
        # a default / namespace binding is not the named `h` export
        f'import _h,{{openBlock as _o}}from"{_RUNTIME}";',
        # type-only imports bind no runtime value
        f'import type{{openBlock as _o,h as _h}}from"{_RUNTIME}";',
    ],
)
def test_h_without_vue_runtime_evidence_stays_silent(imports: str) -> None:
    assert _vnode_sinks(_render(imports, "_h")) == []


def test_local_or_shadowed_h_stays_silent() -> None:
    local = _render("function _h(tag,props){return[tag,props]}", "_h")
    shadowed = (
        f'import{{openBlock as _o,h as _h}}from"{_RUNTIME}";'
        'function build(_h){return _h("div",{innerHTML:location.hash})}'
    )

    assert _vnode_sinks(local) == []
    assert _vnode_sinks(shadowed) == []


def test_literal_and_text_props_are_not_sinks() -> None:
    imports = f'import{{openBlock as _o,h as _h}}from"{_RUNTIME}";'

    assert _vnode_sinks(_render(imports, "_h", 'innerHTML:"<b>static</b>"')) == []
    assert _vnode_sinks(_render(imports, "_h", "textContent:this.body")) == []


def test_compiled_vnode_lines_keep_their_existing_evidence() -> None:
    source = (
        "import{createElementVNode as _createElementVNode,openBlock as _openBlock,"
        f'createElementBlock as _createElementBlock,h as _h}}from"{_RUNTIME}";\n'
        'function a(_ctx){return _openBlock(),_createElementBlock("div",{innerHTML:_ctx.html},'
        'null,8,["innerHTML"])}\n'
        'const b={render(){return _h("div",{innerHTML:this.body})}};\n'
    )

    assert sorted((finding.line, finding.extracted_value) for finding in _sinks(source)) == [
        (2, "vnode innerHTML"),
        (3, "vnode innerHTML"),
    ]


# ----------------------------------------------------------------- taint flows


def test_flow_into_typed_aliased_h_is_confirmed() -> None:
    flows = _flows('import{h as _h}from"vue";var vnode=_h("div",{innerHTML:location.hash});')

    assert [(flow.extracted_value, flow.metadata["confirmed"]) for flow in flows] == [
        ("URL/location -> vnode innerHTML", True)
    ]
    assert "provenance_assumptions" not in flows[0].metadata


def test_flow_into_co_imported_h_is_probable_with_the_vue_assumption() -> None:
    flows = _flows(
        f'import{{openBlock as _o,h as _h}}from"{_RUNTIME}";'
        'var vnode=_h("div",{innerHTML:location.hash});'
    )

    assert [(flow.extracted_value, flow.metadata["confirmed"]) for flow in flows] == [
        ("URL/location -> vnode innerHTML", False)
    ]
    assert flows[0].metadata["provenance_assumptions"] == ["vnode_factory_shape_is_vue"]
    assert "provenance-assumed" in flows[0].tags


@pytest.mark.parametrize(
    "source",
    [
        f'import{{h as _h}}from"{_RUNTIME}";var vnode=_h("div",{{innerHTML:location.hash}});',
        'import{h as _h}from"./dom-helpers.js";var vnode=_h("div",{innerHTML:location.hash});',
        f'import{{openBlock as _o,h as _h}}from"{_RUNTIME}";'
        'var vnode=_h("div",{textContent:location.hash});',
        f'import{{openBlock as _o,h as _h}}from"{_RUNTIME}";'
        'var vnode=_h("div",{innerHTML:"<b>static</b>"});',
    ],
)
def test_no_flow_without_vue_evidence_or_html_prop(source: str) -> None:
    assert _flows(source) == []


# ----------------------------------------------------------------- import evidence unit


def _declaration(source: str) -> dict:
    parsed = parse_js(source)
    assert parsed.ast is not None
    return parsed.ast["body"][0]


def test_runtime_hyperscript_locals_require_a_vue_only_helper() -> None:
    assert _vue_runtime_hyperscript_locals(
        _declaration('import{openBlock as o,h as _h,h as second}from"./r.js";')
    ) == frozenset({"_h", "second"})
    assert _vue_runtime_hyperscript_locals(
        _declaration('import{h as _h}from"./r.js";')
    ) == frozenset()
    assert _vue_runtime_hyperscript_locals(
        _declaration('import{openBlock as o}from"./r.js";')
    ) == frozenset()
    assert _vue_runtime_hyperscript_locals(
        _declaration('import{Fragment as f,h as _h}from"./r.js";')
    ) == frozenset()
    assert _vue_runtime_hyperscript_locals({"type": "VariableDeclaration"}) == frozenset()
    assert _vue_runtime_hyperscript_locals(None) == frozenset()
