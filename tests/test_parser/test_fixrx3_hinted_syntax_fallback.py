"""FIX-RX3 item 1: a hinted JS/JSX parse with a grammar-gap syntax error takes the unhinted chain.

tree-sitter-javascript 0.25.0 rejects valid JavaScript that the unhinted parser chain reads: reserved
words other than ``default`` as module export names (``export{x as new}``, ``import{new as y}``) and
reserved words as JSX attribute names (``<div class="x">``, ``<label for="y">``, written by
Preact/Solid/Vue-JSX sources and reaching remote scans through source-map ``sourcesContent``). The
hinted parse (local ``analyze`` of a ``.js``/``.jsx`` file, a source named ``.js``/``.jsx``) was
partial while remote ``scan`` of the same bytes was complete.

Contract: when a hinted ``javascript``/``jsx`` tree has a SYNTAX error (error/missing CST nodes,
within the CST scan budget), the parser runs the unhinted chain - exactly what ``scan`` runs - and
takes its result when that result is complete, recording ``parse_completeness["hinted_fallback"]``
(requested language, reason, outcome, backend) before the source-coordinate seal; the rule engine
discloses it as an analysis note. Both paths partial: the honest hinted partial is kept unchanged.
The modern shapes the JavaScript grammar reads stay on the tree-sitter path.
"""

from __future__ import annotations

import copy
import hashlib
import time
from typing import Any

import esprima
import pytest

from bundleInspector.config import Config
from bundleInspector.core.analysis_deadline import WorkDeadline, activate
from bundleInspector.core.completeness_semantics import ANALYSIS_NOTE, coverage_class
from bundleInspector.parser import js_parser, tree_sitter_backend
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

pytestmark = pytest.mark.skipif(
    not tree_sitter_backend.tree_sitter_available(),
    reason="the hinted path is the tree-sitter backend",
)

_SEAL_KEYS = frozenset(
    {
        "_bundleinspector_source_coordinates",
        "_bundleinspector_source_sha256",
        "_bundleinspector_ast_structural_sha256",
    }
)

# Valid JavaScript that the JavaScript grammar rejects (the hint, the unhinted chain's backend).
GRAMMAR_GAPS = {
    "export_as_new": ("javascript", "const x=1;export{x as new};", "esprima"),
    "export_as_delete_and_new": (
        "javascript",
        "function d(){}function p(){}export{d as delete,p as new};",
        "esprima",
    ),
    "import_new_as": ("javascript", 'import{new as y}from"./m.js";y();', "esprima"),
    "import_if_as": ("javascript", 'import{if as i}from"./k.js";i();', "esprima"),
    "reexport_reserved_names": (
        "javascript",
        'export{if as when,for as each}from"./guards.js";',
        "esprima",
    ),
    "jsx_class_attribute": ("jsx", 'const a=<div class="x">hi</div>;', "tree-sitter-tsx"),
    "jsx_for_attribute": ("jsx", 'const b=<label for="y">L</label>;', "tree-sitter-tsx"),
    "jsx_class_in_js_file": (
        "javascript",
        'export const C=()=><p class="note">ok</p>;',
        "tree-sitter-tsx",
    ),
}

# R3's parse matrix (.tmp-review-r3/tools/parsematrix.py): the five `default` specifier shapes of
# R3-01 and the 28 other modern shapes. The JavaScript grammar reads every one of them completely;
# none may leave the tree-sitter path.
R3_MODERN_SHAPES = {
    "export_as_default": "const m=1;export{m as default};",
    "export_as_default_multi": "const m=1,n=2;export{n as a,m as default};",
    "export_default_from": 'export{default}from"./x.js";',
    "export_default_as_from": 'export{default as Foo}from"./Foo.js";',
    "import_default_as": 'import{default as x}from"./x.js";console.log(x);',
    "export_star_as": 'export*as ns from"./x.js";',
    "export_string_name": 'const m=1;export{m as "my-name"};',
    "export_default_expr": "export default function(){return 1}",
    "import_meta": "console.log(import.meta.url);",
    "dynamic_import": 'import("./x.js").then(m=>m.default);',
    "class_fields_private": "class A{#x=1;static y=2;get #z(){return 1}m(){return this.#x}}",
    "optional_chain_call": "a?.b?.(c)?.[d];",
    "nullish_assign": "a??=b;a||=c;a&&=d;",
    "numeric_sep": "const x=1_000_000;",
    "regex_flags_v": "const r=/[\\p{L}--[a-z]]/v;",
    "hashbang": "#!/usr/bin/env node\nconsole.log(1)",
    "top_level_await": 'const r=await fetch("/x");',
    "import_attributes": 'import cfg from"./c.json"with{type:"json"};',
    "static_block": "class A{static{this.x=1}}",
    "label_fn": "a:{break a}",
    "html_comment": "<!-- x\nvar a=1;",
    "new_target": "function F(){return new.target}",
    "async_arrow": "const f=async x=>await x;",
    "generator": "function*g(){yield* h()}",
    "getter_setter": "const o={get a(){return 1},set a(v){}};",
    "computed_methods": 'const o={["a"+b](){},async*[c](){}};',
    "bigint": "const x=10n**20n;",
    "tagged_template": "const q=gql`query{a}`;",
    "spread_obj": "const o={...a,b};",
    "exponent": "x**=2;",
    "in_private": "class A{#x;static has(o){return #x in o}}",
    "using_decl": "using x=y();",
    "decorators": "@dec class A{}",
}


def _without_fallback_record(ast: dict[str, Any]) -> dict[str, Any]:
    stripped = copy.deepcopy(ast)
    for key in _SEAL_KEYS:
        stripped.pop(key, None)
    completeness = stripped.get("parse_completeness")
    if isinstance(completeness, dict):
        completeness.pop("hinted_fallback", None)
        if completeness == {"status": "complete"}:
            stripped.pop("parse_completeness")
    return stripped


def _engine_events(source: str, parsed: Any) -> tuple[list[Any], list[dict[str, Any]]]:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(
        file_url="fixture.js", file_hash=digest, source_content=source, is_first_party=True
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, "fixture.js", digest), context)
    return findings, list(context.metadata.get("analysis_incomplete", []))


@pytest.mark.parametrize("name", sorted(GRAMMAR_GAPS))
def test_grammar_gap_takes_the_complete_unhinted_result(name: str) -> None:
    hint, source, backend = GRAMMAR_GAPS[name]
    prepared = tree_sitter_backend.prepare_tree_sitter(source, language_hint=hint)
    assert isinstance(prepared, tree_sitter_backend.TreeSitterPreparation)
    assert prepared.syntax_error is True and prepared.truncated is False

    hinted = parse_js(source, language_hint=hint)
    unhinted = parse_js(source)

    assert unhinted.completeness == "complete"
    assert hinted.completeness == "complete" and hinted.partial is False
    assert hinted.parser_used == unhinted.parser_used == backend
    assert (hinted.errors, hinted.capability_gaps, hinted.truncation_reasons) == (
        unhinted.errors,
        unhinted.capability_gaps,
        unhinted.truncation_reasons,
    )
    assert hinted.ast is not None and unhinted.ast is not None
    assert _without_fallback_record(hinted.ast) == _without_fallback_record(unhinted.ast)
    assert hinted.ast["parse_completeness"]["hinted_fallback"] == {
        "requested_language": hint,
        "reason": "hinted_syntax_error",
        "outcome": "unhinted_complete",
        "backend": backend,
    }
    assert "hinted_fallback" not in (unhinted.ast.get("parse_completeness") or {})


@pytest.mark.parametrize("name", sorted(GRAMMAR_GAPS))
def test_fallback_ast_is_sealed_with_its_record(name: str) -> None:
    hint, source, _backend = GRAMMAR_GAPS[name]
    hinted = parse_js(source, language_hint=hint)
    assert hinted.ast is not None
    # The coordinate seal covers the record: the structural digest is the one of the final AST.
    from bundleInspector.parser.js_string_codec import (
        AST_STRUCTURAL_SHA256_METADATA_KEY,
        canonical_ast_structural_digest,
    )

    assert (
        canonical_ast_structural_digest(hinted.ast).sha256
        == hinted.ast[AST_STRUCTURAL_SHA256_METADATA_KEY]
    )


@pytest.mark.parametrize("name", sorted(R3_MODERN_SHAPES))
def test_modern_shapes_stay_on_the_tree_sitter_path(name: str) -> None:
    source = R3_MODERN_SHAPES[name]
    for hint in ("javascript", "jsx"):
        hinted = parse_js(source, language_hint=hint)
        assert hinted.parser_used == f"tree-sitter-{hint}", hinted.errors
        assert hinted.completeness == "complete", hinted.errors
        assert "hinted_fallback" not in (hinted.ast or {}).get("parse_completeness", {})


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("var a = ;\nfetch('/api/x');", id="missing_operand"),
        pytest.param("if (a) {\n  fetch('/api/x');\n", id="unclosed_block"),
        pytest.param('const a=<div class="x">hi</div>; var b = ;', id="jsx_gap_and_error"),
        pytest.param("const x=1;export{x as new}; let = ;", id="specifier_gap_and_error"),
    ],
)
def test_both_paths_partial_keeps_the_honest_hinted_partial(source: str) -> None:
    hint = "jsx" if "<div" in source else "javascript"
    unhinted = parse_js(source)
    assert unhinted.completeness != "complete"
    prepared = tree_sitter_backend.prepare_tree_sitter(source, language_hint=hint)
    assert isinstance(prepared, tree_sitter_backend.TreeSitterPreparation)
    projection = prepared.convert()

    hinted = parse_js(source, language_hint=hint)

    assert hinted.partial is True
    assert hinted.parser_used == projection.parser_used == f"tree-sitter-{hint}"
    assert hinted.ast == projection.ast
    assert (hinted.errors, hinted.capability_gaps) == (
        list(projection.errors),
        projection.capability_gaps,
    )
    assert "hinted_fallback" not in hinted.ast["parse_completeness"]


@pytest.mark.parametrize(
    ("hint", "source"),
    [
        pytest.param("typescript", "let x: = 1;", id="typescript"),
        pytest.param("tsx", "const a = <div>{</div>;", id="tsx"),
    ],
)
def test_typescript_hints_never_fall_back(hint: str, source: str) -> None:
    hinted = parse_js(source, language_hint=hint)

    assert hinted.parser_used == f"tree-sitter-{hint}"
    assert hinted.partial is True
    assert "hinted_fallback" not in hinted.ast["parse_completeness"]


def test_a_tree_beyond_the_scan_budget_does_not_fall_back(monkeypatch: pytest.MonkeyPatch) -> None:
    source = "export{x as new};" + "f();" * 50
    monkeypatch.setattr(tree_sitter_backend, "MAX_CST_SCAN_NODES", 12)
    prepared = tree_sitter_backend.prepare_tree_sitter(source, language_hint="javascript")
    assert isinstance(prepared, tree_sitter_backend.TreeSitterPreparation)
    assert prepared.truncated is True

    hinted = parse_js(source, language_hint="javascript")

    assert hinted.parser_used == "tree-sitter-javascript"
    assert hinted.partial is True
    assert "cst_scan_truncated" in hinted.capability_gaps
    assert "hinted_fallback" not in hinted.ast["parse_completeness"]


def test_unhinted_candidate_reuse_selects_and_projects_exactly_like_scan() -> None:
    sources = [GRAMMAR_GAPS[name][1] for name in GRAMMAR_GAPS] + [
        "var a = ;",
        "let x: number = 1; f<T>(y);",
        'const a=<div class="x">{b}</div>;',
    ]
    for source in sources:
        hinted = tree_sitter_backend.prepare_tree_sitter(source, language_hint="javascript")
        assert isinstance(hinted, tree_sitter_backend.TreeSitterPreparation)
        reused = tree_sitter_backend.prepare_tree_sitter(source, javascript=hinted)
        fresh = tree_sitter_backend.prepare_tree_sitter(source)
        assert isinstance(reused, tree_sitter_backend.TreeSitterPreparation)
        assert isinstance(fresh, tree_sitter_backend.TreeSitterPreparation)
        assert (reused.language, reused.candidate.scan, reused.candidate.priority) == (
            fresh.language,
            fresh.candidate.scan,
            fresh.candidate.priority,
        )
        assert reused.convert().ast == fresh.convert().ast
        if reused.language == "javascript":
            assert reused.candidate.root is hinted.candidate.root


def test_candidate_reuse_is_refused_for_another_source_or_grammar() -> None:
    first = tree_sitter_backend.prepare_tree_sitter("var a = ;", language_hint="javascript")
    typescript = tree_sitter_backend.prepare_tree_sitter("var a = ;", language_hint="typescript")
    assert isinstance(first, tree_sitter_backend.TreeSitterPreparation)
    assert isinstance(typescript, tree_sitter_backend.TreeSitterPreparation)

    other = tree_sitter_backend.prepare_tree_sitter("var b = ;", javascript=first)
    not_javascript = tree_sitter_backend.prepare_tree_sitter("var a = ;", javascript=typescript)
    hinted = tree_sitter_backend.prepare_tree_sitter(
        "var a = ;", language_hint="javascript", javascript=first
    )

    assert isinstance(other, tree_sitter_backend.TreeSitterPreparation)
    assert other.candidate.root is not first.candidate.root
    assert isinstance(not_javascript, tree_sitter_backend.TreeSitterPreparation)
    assert not_javascript.candidate.root is not typescript.candidate.root
    assert isinstance(hinted, tree_sitter_backend.TreeSitterPreparation)
    assert hinted.candidate.root is not first.candidate.root


@pytest.mark.parametrize(
    ("source", "module"),
    [
        pytest.param("var a = 1;\nfunction f(b) { return a + b; }\n" * 300, False, id="script"),
        pytest.param("import x from './x.js';\nexport const y = x + 1;\n" * 300, True, id="module"),
        pytest.param("with (o) { a = 1 }\n" * 200, False, id="sloppy_script"),
    ],
)
def test_cut_esprima_parse_without_a_cut_is_esprima(source: str, module: bool) -> None:
    options = {"tolerant": True, "loc": True, "range": True, "tokens": False, "comment": False}
    parser = JSParser()
    expected = esprima.parseModule(source, options) if module else esprima.parseScript(source, options)
    actual = js_parser._cut_esprima_parse(
        source, options, module=module, cut_ns=time.monotonic_ns() + 3_600 * 10**9
    )

    assert parser._esprima_complete_ast(actual, source) == parser._esprima_complete_ast(
        expected, source
    )


def test_cut_esprima_parse_stops_at_its_cut_instant() -> None:
    source = "var a = 1;\n" * 2000
    options = {"tolerant": True, "loc": True, "range": True, "tokens": False, "comment": False}

    with pytest.raises(js_parser._FallbackCut):
        js_parser._cut_esprima_parse(source, options, module=False, cut_ns=0)


def test_an_expired_work_deadline_skips_the_fallback_and_records_it() -> None:
    _hint, source, _backend = GRAMMAR_GAPS["export_as_new"]
    deadline = WorkDeadline.ending_at(time.monotonic_ns() - 1, 1.0)

    with activate(deadline):
        hinted = parse_js(source, language_hint="javascript")

    assert hinted.parser_used == "tree-sitter-javascript"
    assert hinted.partial is True
    assert hinted.ast["parse_completeness"]["hinted_fallback"] == {
        "requested_language": "javascript",
        "reason": "hinted_syntax_error",
        "outcome": "analysis_deadline",
        "backend": "tree-sitter-javascript",
    }
    _findings, events = _engine_events(source, hinted)
    cut = [event for event in events if event.get("component") == "parser"]
    assert cut == [
        {
            "component": "parser",
            "phase": "hinted_parse",
            "reason": "hinted_syntax_fallback_cut",
            "partial_results": True,
            "coverage_preserved": False,
            "requested_language": "javascript",
            "backend": "tree-sitter-javascript",
        }
    ]


def test_a_cut_during_the_fallback_keeps_the_hinted_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _hint, source, _backend = GRAMMAR_GAPS["export_as_new"]
    deadline = WorkDeadline.ending_at(time.monotonic_ns() + 3_600 * 10**9, 7_200.0)
    original = JSParser._parse_esprima_complete

    def expired(self: JSParser, text: str, *, cut_ns: int | None = None) -> Any:
        assert cut_ns is not None
        return original(self, text, cut_ns=0)

    monkeypatch.setattr(JSParser, "_parse_esprima_complete", expired)
    source = source + "\nvar padding = 1;" * 2000
    with activate(deadline):
        hinted = parse_js(source, language_hint="javascript")

    assert hinted.partial is True
    assert hinted.ast["parse_completeness"]["hinted_fallback"]["outcome"] == "analysis_deadline"


def test_without_a_deadline_the_fallback_is_not_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int | None] = []
    original = JSParser._parse_esprima_complete

    def recording(self: JSParser, text: str, *, cut_ns: int | None = None) -> Any:
        seen.append(cut_ns)
        return original(self, text, cut_ns=cut_ns)

    monkeypatch.setattr(JSParser, "_parse_esprima_complete", recording)
    _hint, source, _backend = GRAMMAR_GAPS["export_as_new"]

    assert parse_js(source, language_hint="javascript").parser_used == "esprima"
    assert seen == [None]


def test_the_engine_discloses_a_fallback_as_an_analysis_note() -> None:
    _hint, source, backend = GRAMMAR_GAPS["export_as_new"]
    hinted = parse_js(source, language_hint="javascript")

    _findings, events = _engine_events(source, hinted)

    notes = [event for event in events if event.get("component") == "parser"]
    assert notes == [
        {
            "component": "parser",
            "phase": "hinted_parse",
            "reason": "hinted_syntax_fallback",
            "partial_results": False,
            "coverage_preserved": True,
            "requested_language": "javascript",
            "backend": backend,
        }
    ]
    issue = {"code": "rule_analysis_incomplete", "details": notes[0]}
    assert coverage_class(issue) == ANALYSIS_NOTE
    _unhinted_findings, unhinted_events = _engine_events(source, parse_js(source))
    assert not [event for event in unhinted_events if event.get("component") == "parser"]


@pytest.mark.parametrize("name", sorted(GRAMMAR_GAPS))
def test_the_binding_authority_authenticates_a_fallback_ast(name: str) -> None:
    hint, source, _backend = GRAMMAR_GAPS[name]
    file_url = "fixture.jsx" if hint == "jsx" else "fixture.js"
    parsed = parse_js(source, language_hint=hint)
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url=file_url, file_hash=digest, source_content=source)
    ir = build_ir(parsed.ast, file_url, digest)

    analysis = public_static_analysis(ir, context)

    assert analysis.source_binding_valid is True
    assert analysis.authority_valid is True
    reasons = {
        event.get("reason")
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    }
    assert "coordinate_ast_structure_invalid" not in reasons
    assert "authenticated_reparse_failed" not in reasons
