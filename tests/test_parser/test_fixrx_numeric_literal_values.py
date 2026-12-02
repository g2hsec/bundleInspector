"""FIX-RX: numeric literals whose value Python cannot print never break or silence a parse.

Before: a hex/octal/binary literal with thousands of digits (`0x` + 5,000 `f`) made both parse paths
raise ValueError in the structural digest (`repr` of an int above `sys.get_int_max_str_digits()`),
losing the whole file; a decimal integer / BigInt literal with more than 4,300 digits made the
tree-sitter projection partial (value 0 + `literal_decode_error`); and every literal whose value is
Infinity (`1e999`) made the authenticated source binding reject the AST, silencing the endpoint,
secret, flag, route, sink and taint detectors for the file.
"""

from __future__ import annotations

import math
import sys

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    canonical_ast_structural_digest,
    int_has_decimal_text,
    js_numeric_literal_value,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine

_HEX_DIGITS = "f" * 5000
_DEC_DIGITS = "9" * 5000
_SECRET = "gh" "p_" "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_ANCHORS = f'var githubKey = "{_SECRET}";\nfetch("/api/v1/users");\n'


def _literal_values(ast: object) -> list[object]:
    values: list[object] = []
    stack = [ast]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get("type") == "Literal" and "value" in node:
                values.append(node["value"])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return values


def _findings(source: str, hint: str | None) -> tuple[set[tuple[str, str]], list[dict]]:
    parsed = parse_js(source, language_hint=hint) if hint else parse_js(source)
    ir = build_ir(parsed.ast, "fixrx.js", "fixrx")
    context = AnalysisContext(
        file_url="fixrx.js", file_hash="fixrx", source_content=source, is_first_party=True
    )
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]
    return {(finding.value_type, finding.extracted_value) for finding in findings}, events


_MAX_DOUBLE_INT = int(sys.float_info.max)


@pytest.mark.parametrize(
    "value",
    [0, 1, -1, 2**53 + 1, 10**128, 2**1023, _MAX_DOUBLE_INT, -_MAX_DOUBLE_INT],
    ids=["zero", "one", "minus-one", "2p53-plus-1", "ten-to-128", "2p1023", "max-double", "min-double"],
)
def test_number_ints_within_the_double_range_are_kept_exactly(value: int) -> None:
    assert js_numeric_literal_value(value) is value
    assert js_numeric_literal_value(value, bigint=True) is value


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (2**1024, math.inf),
        (-(2**1024), -math.inf),
        (10**400, math.inf),
        (10**4299, math.inf),
        (int(_HEX_DIGITS, 16), math.inf),
        (10**5000, math.inf),
    ],
    ids=["2p1024", "minus-2p1024", "ten-to-400", "4300-digits", "hex-5000", "ten-to-5000"],
)
def test_number_ints_beyond_the_double_range_are_infinity(value: int, expected: float) -> None:
    assert js_numeric_literal_value(value) == expected


@pytest.mark.parametrize(
    "value",
    [10**400, 10**4299, -(10**4299), 2**1024],
    ids=["ten-to-400", "4300-digits", "minus-4300-digits", "2p1024"],
)
def test_bigint_values_with_decimal_text_stay_exact(value: int) -> None:
    assert int_has_decimal_text(value)
    assert js_numeric_literal_value(value, bigint=True) is value


@pytest.mark.parametrize(
    ("value", "expected"),
    [(int(_HEX_DIGITS, 16), math.inf), (-int(_HEX_DIGITS, 16), -math.inf), (10**5000, math.inf)],
    ids=["hex-5000", "negative-hex-5000", "ten-to-5000"],
)
def test_bigint_values_without_decimal_text_get_an_infinite_stand_in(
    value: int, expected: float
) -> None:
    assert not int_has_decimal_text(value)
    assert js_numeric_literal_value(value, bigint=True) == expected


def test_decimal_text_limit_band_is_decided_exactly() -> None:
    limit = sys.get_int_max_str_digits()
    if not limit:
        pytest.skip("int max str digits limit disabled in this interpreter")
    assert int_has_decimal_text(10 ** (limit - 1))  # exactly `limit` digits
    assert not int_has_decimal_text(10**limit)  # `limit` + 1 digits


@pytest.mark.parametrize("value", [1.5, math.inf, -math.inf, 0.0, True, False])
def test_non_int_values_pass_through(value: float) -> None:
    assert js_numeric_literal_value(value) is value


@pytest.mark.parametrize("hint", [None, "javascript"], ids=["legacy", "structural"])
@pytest.mark.parametrize(
    "literal",
    [
        f"0x{_HEX_DIGITS}",
        "0b" + "1" * 20000,
        "0o" + "7" * 7000,
        "0" + "7" * 7000,
        f"0x{_HEX_DIGITS}n",
        _DEC_DIGITS,
        f"{_DEC_DIGITS}n",
        "9" * 400,
        "0x" + "f" * 1200,
        "1e999",
    ],
    ids=[
        "hex",
        "binary",
        "octal",
        "legacy-octal",
        "hex-bigint",
        "decimal",
        "decimal-bigint",
        "decimal-400",
        "hex-1200",
        "exp",
    ],
)
def test_huge_numeric_literal_parses_sealed_and_keeps_the_file_findings(
    literal: str, hint: str | None
) -> None:
    if hint is None and literal.endswith("n"):
        pytest.skip("the legacy grammar has no BigInt literal; the structural path parses it")
    source = (
        f"{_ANCHORS}var big = {literal};\nvar again = {{key: {literal}}};\n"
        f"var arith = big * 2; if (big > 1) {{ fetch('/api/compare'); }}\n"
    )

    parsed = parse_js(source, language_hint=hint) if hint else parse_js(source)

    assert parsed.success
    assert not parsed.partial, parsed.errors
    assert isinstance(parsed.ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY), str)
    values = _literal_values(parsed.ast)
    assert math.inf in values
    assert all(type(value) is not int or int_has_decimal_text(value) for value in values)
    assert all(
        type(value) is not int or abs(value).bit_length() < 1025 for value in values
    ) or literal.endswith("n")
    found, events = _findings(source, hint)
    assert ("github_pat", _SECRET) in found
    assert ("api_endpoint", "/api/v1/users") in found
    reasons = {(event.get("component"), event.get("reason")) for event in events}
    assert ("rule_engine", "rule_execution_error") not in reasons
    assert all(event.get("reason") != "coordinate_ast_structure_invalid" for event in events)


def test_bigint_within_the_printable_range_keeps_its_exact_value() -> None:
    source = f"var b = {'9' * 400}n;"
    parsed = parse_js(source, language_hint="javascript")
    literal = next(
        node
        for node in _walk(parsed.ast)
        if isinstance(node, dict) and node.get("type") == "Literal" and "bigint" in node
    )
    assert literal["value"] == 10**400 - 1
    assert literal["bigint"] == "9" * 400


def test_bigint_keeps_its_exact_digits() -> None:
    # Only the structural grammar has BigInt literals.
    source = f"var b = 0x{_HEX_DIGITS}n;"
    parsed = parse_js(source, language_hint="javascript")
    literal = next(
        node
        for node in _walk(parsed.ast)
        if isinstance(node, dict) and node.get("type") == "Literal" and "bigint" in node
    )
    assert literal["bigint"] == f"0x{_HEX_DIGITS}"
    assert literal["value"] == math.inf
    assert literal["raw"] == f"0x{_HEX_DIGITS}n"


def _walk(node: object):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        if isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


@pytest.mark.parametrize("hint", [None, "javascript"], ids=["legacy", "structural"])
def test_ordinary_numeric_literals_are_unchanged(hint: str | None) -> None:
    source = (
        "var a = 0xff, b = 0o17, c = 0b101, d = 1e21, e = 1.5, f = 4294967296, "
        "g = 0x1fffffffffffff, h = 1e308;"
    )
    parsed = parse_js(source, language_hint=hint) if hint else parse_js(source)
    values = _literal_values(parsed.ast)
    for expected in (255, 15, 5, 1.5, 4294967296, 0x1FFFFFFFFFFFFF):
        assert expected in values
    assert any(value == 1e21 for value in values)
    assert any(value == 1e308 for value in values)
    assert math.inf not in values


def test_structural_digest_is_total_for_an_int_without_decimal_text() -> None:
    huge = int(_HEX_DIGITS, 16)
    first = canonical_ast_structural_digest({"type": "Program", "value": huge})
    second = canonical_ast_structural_digest({"type": "Program", "value": huge + 1})
    printable = canonical_ast_structural_digest({"type": "Program", "value": 255})

    assert first.reason is None and first.sha256 is not None
    assert second.sha256 is not None and second.sha256 != first.sha256
    assert printable.sha256 is not None and printable.sha256 != first.sha256


@pytest.mark.parametrize("hint", [None, "javascript"], ids=["legacy", "structural"])
def test_infinite_literal_keeps_every_detector(hint: str | None) -> None:
    source = (
        f"{_ANCHORS}"
        'document.getElementById("out").innerHTML = location.hash;\n'
        "var cap = Math.min(1e999, 1.7976931348623159e308);\n"
    )
    found, events = _findings(source, hint)
    assert ("github_pat", _SECRET) in found
    assert ("api_endpoint", "/api/v1/users") in found
    assert ("dom_html_sink", "innerHTML=") in found
    assert not any(event.get("reason") == "coordinate_ast_structure_invalid" for event in events)
