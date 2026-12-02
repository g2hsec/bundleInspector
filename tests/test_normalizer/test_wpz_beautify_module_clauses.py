"""WP-Z Z-1: beautification must not split module declarations into a partial parse.

jsbeautifier breaks `export {a} from "m"` after the closing brace and moves an import attributes
clause (`with {...}` / `assert {...}`) to a new line. Both forms are valid ECMAScript, but the
structural parser ends the declaration at that newline (`missing ';'`), so a barrel module was
analyzed from a partial AST and lost its endpoints, flows and cross-module facts. The normalizer
rejoins exactly these breaks (whitespace only) and leaves every other text untouched.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import jsbeautifier
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config, RuleConfig
from bundleInspector.normalizer.beautify import (
    Beautifier,
    NormalizationLevel,
    _rejoin_module_clause_breaks,
    _static_literal_multiset,
)
from bundleInspector.parser import tree_sitter_backend
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine

# Optional chaining keeps esprima out of the way, so the structural (tree-sitter) parse that
# production ES bundles take decides the result.
_MODERN_TAIL = "\nconst probe = window?.app;\n"

_REEXPORT_SHAPES = [
    'export { a } from "./m.js";',
    'export{a}from"./m.js"',
    "export { a } from './m.js'",
    'export { a, b, c } from "./m.js";',
    'export { a as b, c } from "./m.js";',
    'export { "x-y" as z } from "./m.js";',
    'export {} from "./m.js";',
    'export {a,}from"m";',
    'export {\n  a,\n  b as c\n} from "./m.js";',
    'export { a }\nfrom "./m.js";',
    'export /*c*/ {a} /*d*/ from /*e*/ "m";',
    'export {a}from"m"/*c*/;',
    'export { a } from "./m.js"; export { b } from "./n.js"',
    'export * from "./a"; export {b} from "./b"; import c from "./c"; export {c};',
]

_IMPORT_ATTRIBUTE_SHAPES = [
    'import j from "./a.json" with { type: "json" };',
    'import j from "./a.json" assert { type: "json" };',
    'import "./a.css" with { type: "css" };',
    'import { a } from "./a.json" with { type: "json" };',
    'import * as ns from "./a.json" with { type: "json" };',
    'import d, { a as b } from "./a.json" with { type: "json" };',
    'import json from "./x.json" with {type:"json"}; export {json};',
]


def _structural(source: str) -> tree_sitter_backend.TreeSitterParseResult:
    result = tree_sitter_backend.parse_tree_sitter(source, language_hint=None)
    assert result is not None and result.success
    return result


@pytest.mark.parametrize("shape", _REEXPORT_SHAPES + _IMPORT_ATTRIBUTE_SHAPES)
def test_module_declarations_beautify_into_a_complete_structural_parse(shape: str) -> None:
    source = shape + _MODERN_TAIL
    raw_jsbeautifier = jsbeautifier.beautify(source, Beautifier().options)
    assert _structural(raw_jsbeautifier).partial, "the jsbeautifier defect this test pins is gone"

    result = Beautifier().beautify(source)

    assert result.level is NormalizationLevel.BEAUTIFY
    assert result.errors == []
    structural = _structural(result.content)
    assert not structural.partial, structural.errors
    parsed = parse_js(result.content)
    assert parsed.completeness == "complete"
    assert parsed.parser_used.startswith("tree-sitter")
    # Whitespace only: every non-whitespace character and every literal is kept in order.
    assert "".join(result.content.split()) == "".join(raw_jsbeautifier.split())
    assert _static_literal_multiset(result.content) == _static_literal_multiset(source)


@pytest.mark.parametrize(
    "shape",
    [
        'export { a } from "./a.json" with { type: "json" };',
        'export * from "./a.json" with { type: "json" };',
    ],
)
def test_reexport_attributes_clause_keeps_the_break_that_preserves_the_reexport(shape: str) -> None:
    # The structural grammar rejects attributes on a re-export even on one line; the newline
    # before `with` is what lets it keep the re-export declaration, so it is not rejoined.
    source = shape + _MODERN_TAIL
    content = Beautifier().beautify(source).content

    assert '"./a.json"\nwith {' in content
    body = parse_js(content).ast["body"]
    assert body[0]["type"] in {"ExportNamedDeclaration", "ExportAllDeclaration"}
    assert body[0]["source"]["value"] == "./a.json"


@pytest.mark.parametrize(
    "source",
    [
        # Inside a template literal (plain and after an interpolation).
        'const t = `export {\n  a\n}\nfrom "x"`;\n',
        'const t = `${1}export {\n  a\n}\nfrom "x"`;\n',
        'var x = `import "a"\nwith {`;\n',
        # Inside block and line comments.
        '/* export {\n  a\n}\nfrom "x" */\nvar a = 1;\n',
        '// export {a}\nfrom("x");\n',
        # Look-alike code that is not a module clause.
        'let k = {\n  a\n}\nfrom("x")\n',
        'var o = {\n  from: 1\n};\no.from;\n',
        'with (scope) {\n  run();\n}\n',
        'x.export = {\n  a\n};\nfrom(y);\n',
        'importer = "m"\nwith (o) {}\n',
        'export {\n  a\n};\nconst from = 1;\n',
        'import x from "m";\nassert(ok);\n',
        # Already on one line.
        'export {\n  a\n} from "./m.js";\n',
        'import j from "./a.json" with {\n  type: "json"\n};\n',
    ],
)
def test_rejoin_never_touches_other_text(source: str) -> None:
    assert _rejoin_module_clause_breaks(source) == source


def test_rejoin_only_the_real_clause_next_to_a_lookalike_in_a_template() -> None:
    source = 'const t = `export {\n  a\n}\nfrom "x"`;\nexport {\n  b\n}\nfrom "./m.js";\n'

    assert _rejoin_module_clause_breaks(source) == (
        'const t = `export {\n  a\n}\nfrom "x"`;\nexport {\n  b\n} from "./m.js";\n'
    )


def test_rejoin_keeps_a_break_forced_by_a_line_comment() -> None:
    source = 'export {\n  a\n} // why\nfrom "./m.js";\n'

    assert _rejoin_module_clause_breaks(source) == source


def test_rejoin_keeps_block_comments_and_collapses_only_line_breaks() -> None:
    source = 'export /*c*/ {\n  a\n} /*d*/\n\n   from /*e*/ "m";\nimport "./a.css" /*f*/\r\nwith {}\n'

    assert _rejoin_module_clause_breaks(source) == (
        'export /*c*/ {\n  a\n} /*d*/ from /*e*/ "m";\nimport "./a.css" /*f*/ with {}\n'
    )


def test_inputs_without_module_breaks_are_byte_identical_to_jsbeautifier() -> None:
    source = (
        'import { a } from "./m.js";\nimport b, { c as d } from "./n.js";\n'
        "const s = location.hash; if (s) { document.body.innerHTML = s }\n"
        'fetch("/api/v1/items", {method: "POST"}); export const x = 1; export { s };\n'
        "export default function () { return from(a) }\n"
    )
    beautifier = Beautifier()

    assert beautifier.beautify(source).content == jsbeautifier.beautify(source, beautifier.options)


def test_line_mapping_of_rejoined_clauses_points_at_the_raw_source() -> None:
    source = (
        'export{a}from"./m.js";export{b}from"./n.js";import j from"./x.json"with{type:"json"};\n'
        'const q=x?.y;fetch("/api/z");\n'
    )
    result = Beautifier().beautify(source)
    lines = result.content.split("\n")

    fetch_line = next(index for index, line in enumerate(lines, 1) if "fetch(" in line)
    assert result.line_mapper.get_original(fetch_line, 0) == (2, 13)
    assert lines[2] == '} from "./m.js";'
    assert result.line_mapper.get_original(3, 0) == (1, 8)


def _engine_view(source: str) -> tuple[list[tuple[str, str, str]], AnalysisContext]:
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "barrel.js", "barrel-hash")
    context = AnalysisContext(file_url="barrel.js", file_hash="barrel-hash", source_content=source)
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    return sorted(
        (finding.category.value, finding.value_type, finding.extracted_value)
        for finding in findings
    ), context


_BARREL = (
    'export { a } from "./m.js";\nexport * as ns from "./n.js";\n'
    "const s = location.hash;\ndocument.body.innerHTML = s;\n"
    'fetch("/api/v1/users/" + s?.length, {method: "POST"});\n'
)


def test_barrel_module_keeps_its_findings_and_cross_module_facts_after_beautify() -> None:
    raw_view, raw_context = _engine_view(_BARREL)
    beautified_view, context = _engine_view(Beautifier().beautify(_BARREL).content)

    assert beautified_view == raw_view
    assert ("endpoint", "api_endpoint", "/api/v1/users/${...}") in beautified_view
    assert ("sink", "taint_flow", "URL/location -> innerhtml=") in beautified_view
    reasons = {
        (event.get("component"), event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
    }
    assert ("public_config_detector", "partial_ast_authority") not in reasons
    assert context.metadata["cross_module_taint"] == raw_context.metadata["cross_module_taint"]
    assert context.metadata["cross_module_taint"]["indirect_exports"] == ["a", "ns"]


def test_local_analyze_pipeline_maps_barrel_findings_back_to_their_raw_lines(
    tmp_path: Path,
) -> None:
    target = tmp_path / "src"
    target.mkdir()
    (target / "barrel.js").write_text(_BARREL, encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id="wpz-barrel",
        performance={"execution": "legacy", "workers": 1},
    )
    config.ensure_dirs()
    assert config.parser.beautify is True

    report = asyncio.run(
        cli._run_local_analysis(
            [str(target)],
            recursive=True,
            include_json=False,
            verbose=False,
            quiet=True,
            config=config,
        )
    )

    endpoints = [
        finding for finding in report.findings if finding.extracted_value == "/api/v1/users/${...}"
    ]
    assert [finding.value_type for finding in endpoints] == ["api_endpoint"]
    assert endpoints[0].evidence.original_line == 5
    flows = [finding for finding in report.findings if finding.value_type == "taint_flow"]
    assert [(flow.evidence.original_line, flow.metadata["evidence"]) for flow in flows] == [
        (4, "confirmed")
    ]
