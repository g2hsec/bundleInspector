"""FIX-RX: parser and bundle-runtime helpers are total over hostile source bytes and literals.

Before FIX-RX: a raw NUL byte anywhere (string, template, regex, comment) made the default hinted
tree-sitter parse partial (an ERROR node degrades the whole file); source text holding a lone
surrogate (JSON-decoded `sourcesContent`) made both parse paths raise UnicodeEncodeError; a webpack
chunk map keyed by a decimal string with more than 4,300 digits made the chunk-id sort key raise
ValueError (chunk-analyzer `rule_execution_error`, runtime facts lost for the dependency frontier).
"""

from __future__ import annotations

import pytest

from bundleInspector.parser import bundle_runtime
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.tree_sitter_backend import parse_tree_sitter

_NUL = chr(0)
_HIGH = chr(0xD800)


@pytest.mark.parametrize(
    "source",
    [
        'var a = "x' + _NUL + 'y"; fetch("/api/b");',
        "var t = `x" + _NUL + "y`; fetch('/api/b');",
        "// x" + _NUL + "y\nfetch('/api/b');",
        "/* x" + _NUL + "y */ fetch('/api/b');",
        "var r = /x" + _NUL + "y/; fetch('/api/b');",
    ],
    ids=["string", "template", "line-comment", "block-comment", "regex"],
)
def test_raw_nul_keeps_the_structural_parse_complete(source: str) -> None:
    parsed = parse_js(source, language_hint="javascript")

    assert parsed.parser_used == "tree-sitter-javascript"
    assert parsed.success and not parsed.partial, parsed.errors
    ir = build_ir(parsed.ast, "fixrx.js", "fixrx")
    values = {literal.value for literal in ir.string_literals}
    assert "/api/b" in values


def test_raw_nul_inside_a_literal_value_is_preserved() -> None:
    parsed = parse_js('var a = "x' + _NUL + 'y";', language_hint="javascript")
    ir = build_ir(parsed.ast, "fixrx.js", "fixrx")
    assert ["x" + _NUL + "y"] == [literal.value for literal in ir.string_literals]


def test_tree_sitter_declines_text_with_lone_surrogates() -> None:
    result = parse_tree_sitter("var a = '" + _HIGH + "';", language_hint="javascript")

    assert result is not None
    assert not result.success
    assert result.capability_gaps == ("tree_sitter_unencodable_source",)


@pytest.mark.parametrize("hint", [None, "javascript"], ids=["legacy", "structural"])
@pytest.mark.parametrize(
    "source",
    [
        "var a = '" + _HIGH + "'; fetch('/api/b');",
        "// " + _HIGH + "\nfetch('/api/b');",
        "var t = `" + _HIGH + "${x}`; fetch('/api/b');",
    ],
    ids=["string", "comment", "template"],
)
def test_lone_surrogate_source_text_parses(source: str, hint: str | None) -> None:
    parsed = parse_js(source, language_hint=hint) if hint else parse_js(source)

    assert parsed.success
    ir = build_ir(parsed.ast, "fixrx.js", "fixrx")
    assert "/api/b" in {literal.value for literal in ir.string_literals}


def test_chunk_id_sort_key_is_total_and_numeric_for_every_length() -> None:
    huge = "9" * 5000
    padded = "0" * 5000 + "7"
    ids = [huge, "10", padded, "2", "a", "1" + "0" * 5000]

    ordered = sorted(ids, key=bundle_runtime._chunk_id_sort_key)

    # Convertible numeric ids in numeric order (leading zeros do not count), then other ids, then
    # the ids too long for Python's int text limit, by text.
    assert ordered == ["2", padded, "10", "a", "1" + "0" * 5000, huge]
    assert bundle_runtime._chunk_id_sort_key(padded) == (0, 7, padded)
    assert bundle_runtime._chunk_id_sort_key(huge) == (2, 0, huge)
    assert bundle_runtime._chunk_id_sort_key("12") == (0, 12, "12")
    assert bundle_runtime._chunk_id_sort_key("x1") == (1, 0, "x1")


def test_runtime_chunk_map_with_huge_decimal_keys_resolves() -> None:
    key = "9" * 5000
    source = (
        "__webpack_require__.u = function (e) { return 'static/js/' + ({'" + key + "': 'admin', 2: 'x'}[e]"
        " || e) + '.' + {'" + key + "': 'abc123', 2: 'def456'}[e] + '.chunk.js'; };\n"
    )
    parsed = parse_js(source, language_hint="javascript")

    facts = bundle_runtime.analyze_parsed_bundle(parsed.ast, source)
    urls = bundle_runtime.resolve_runtime_urls(
        facts, script_url="https://example.com/static/js/runtime.js"
    )

    resolved = {item.url for item in urls}
    assert "https://example.com/static/js/x.def456.chunk.js" in resolved
    assert "https://example.com/static/js/admin.abc123.chunk.js" in resolved
