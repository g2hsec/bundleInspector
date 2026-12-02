"""FIX-RX2 item 2: a raw U+2028/U+2029 inside a string literal (valid since ES2019) parses fully.

Before FIX-RX2 the literal codec applied the pre-ES2019 rule and marked such a literal invalid: the
structural parse became partial (`literal_decode_error`) on the hinted path, esprima rejected it on
the unhinted path, and both ended partial - so the flag, client-route and taint detectors (which
need a complete AST) were silent for the whole file. `iter_js_literal_decodes` also aborted its whole
scan with `unterminated_string`. Only CR and LF remain forbidden inside a string literal.
LS/PS still count as line breaks for coordinates (the ECMAScript/esprima line model of WP-K2).
"""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    JSStringCodecLimitError,
    decode_js_string_literal,
    iter_js_literal_decodes,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from tests.fixtures.fixrx_hostile_corpus import (
    ANCHOR_SOURCE,
    COMPLETE_PARSE_ANCHORS,
    ENDPOINT,
    SECRET,
    analyze,
)

LS = chr(0x2028)
PS = chr(0x2029)
_URL = "https://example.com/static/js/app.js"


@pytest.mark.parametrize("separator", [LS, PS], ids=["ls", "ps"])
@pytest.mark.parametrize("quote", ['"', "'"], ids=["double", "single"])
def test_raw_line_separators_are_valid_string_literal_characters(separator: str, quote: str) -> None:
    decoded = decode_js_string_literal(quote + "a" + separator + "b" + quote)

    assert decoded.valid is True
    assert decoded.complete is True
    assert decoded.value == "a" + separator + "b"


@pytest.mark.parametrize("terminator", ["\r", "\n"], ids=["cr", "lf"])
def test_raw_cr_and_lf_still_make_a_string_literal_invalid(terminator: str) -> None:
    decoded = decode_js_string_literal('"a' + terminator + 'b"')

    assert decoded.valid is False


def test_literal_scan_continues_past_a_string_holding_line_separators() -> None:
    source = 'var a = "x' + LS + 'y";\nvar b = \'p' + PS + "q';\nvar c = \"tail\";\n"

    values = [item.result.value for item in iter_js_literal_decodes(source)]

    assert values == ["x" + LS + "y", "p" + PS + "q", "tail"]


def test_literal_scan_still_rejects_a_raw_line_feed_in_a_string() -> None:
    with pytest.raises(JSStringCodecLimitError, match="unterminated_string"):
        list(iter_js_literal_decodes('var a = "x\ny";\n'))


_SHAPES = {
    "string_ls_first": 'var banner = "Hello' + LS + 'World";\n' + ANCHOR_SOURCE,
    "string_ps_after_anchors": ANCHOR_SOURCE + "var tail = 'p" + PS + "q';\n",
    "json_parse_with_ls": "var cfg = JSON.parse('{\"msg\":\"a" + LS + "b\"}');\n" + ANCHOR_SOURCE,
    "many_separators": "".join(f'var s{i} = "x{LS}y{PS}z";\n' for i in range(40)) + ANCHOR_SOURCE,
}


@pytest.mark.parametrize("hint", [None, "javascript"], ids=["unhinted", "hinted"])
@pytest.mark.parametrize("name", sorted(_SHAPES))
def test_file_with_line_separator_literals_parses_completely(name: str, hint: str | None) -> None:
    source = _SHAPES[name]

    parsed = parse_js(source, language_hint=hint) if hint else parse_js(source)

    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.completeness == "complete"
    assert "literal_decode_error" not in parsed.capability_gaps


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
@pytest.mark.parametrize("name", sorted(_SHAPES))
def test_every_detector_reports_on_a_file_with_line_separator_literals(name: str, hinted: bool) -> None:
    result = analyze(_SHAPES[name], hinted=hinted)

    assert result.error is None
    found = {(item.rule_id, item.value_type, item.extracted_value) for item in result.findings}
    assert COMPLETE_PARSE_ANCHORS <= found
    assert "partial_ast_authority" not in {event.get("reason") for event in result.events}


def test_jsx_attribute_string_with_a_line_separator_parses_completely() -> None:
    source = 'const el = <div title="a' + LS + 'b" />;\nfetch("' + ENDPOINT + '");\n'

    parsed = parse_js(source, language_hint="jsx")

    assert parsed.partial is False
    assert parsed.completeness == "complete"


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_line_separators_inside_a_literal_keep_the_ecmascript_line_model(hinted: bool) -> None:
    source = 'var a = "x' + LS + "y" + PS + 'z";\nfetch("' + ENDPOINT + '");\nvar k = "' + SECRET + '";\n'
    parsed = parse_js(source, language_hint="javascript") if hinted else parse_js(source)
    ir = build_ir(parsed.ast, _URL, "fixrx2")
    context = AnalysisContext(
        file_url=_URL, file_hash="fixrx2", source_content=source, is_first_party=True
    )

    assert public_static_analysis(ir, context).source_binding_valid is True
    result = analyze(source, hinted=hinted)
    positions = {
        (item.value_type, item.extracted_value): (item.evidence.line, item.evidence.column)
        for item in result.findings
    }
    # LS and PS each start a new line (CRLF counts once), as esprima and the WP-K2 oracle count.
    assert positions[("api_endpoint", ENDPOINT)] == (4, 0)
    assert positions[("github_pat", SECRET)] == (5, 8)
