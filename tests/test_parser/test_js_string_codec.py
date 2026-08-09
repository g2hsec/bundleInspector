"""Regression tests for bounded JavaScript literal decoding and source provenance."""

from __future__ import annotations

import copy
import hashlib

import pytest

from bundleInspector.parser import native_acorn
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    JSStringCodecLimitError,
    canonical_ast_structural_digest,
    decode_js_string_literal,
    decode_js_template_element,
    iter_js_literal_decodes,
)


@pytest.mark.parametrize(
    "source",
    [
        'const value = "plain";',
        'const value = "\U0001f600";',
        'const value = "\\ud800";',
    ],
    ids=["ascii", "astral", "lone-surrogate-escape"],
)
def test_parser_attaches_exact_source_sha256_outside_coordinate_metadata(
    source: str,
) -> None:
    parsed = parse_js(source)

    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    expected = hashlib.sha256(source.encode("utf-8", errors="surrogatepass")).hexdigest()
    assert parsed.ast["_bundleinspector_source_sha256"] == expected
    coordinates = parsed.ast[AST_SOURCE_COORDINATE_METADATA_KEY]
    assert "_bundleinspector_source_sha256" not in coordinates
    structural_seal = parsed.ast[AST_STRUCTURAL_SHA256_METADATA_KEY]
    assert canonical_ast_structural_digest(parsed.ast).sha256 == structural_seal
    assert AST_STRUCTURAL_SHA256_METADATA_KEY not in coordinates

    ir = build_ir(parsed.ast, "file:///fixture.js", "fixture-hash")
    assert "_bundleinspector_source_sha256" not in ir.identifiers
    assert AST_STRUCTURAL_SHA256_METADATA_KEY not in ir.identifiers
    assert all(literal.value != expected for literal in ir.string_literals)


def test_string_codec_decodes_supported_escape_forms_once_with_exact_spans() -> None:
    raw = r'"\x41\u006c\u{000000000070}\150\141\n\t\\"'

    decoded = decode_js_string_literal(raw, source_start=100)

    assert decoded.complete is True
    assert decoded.valid is True
    assert decoded.value == "Alpha\n\t\\"
    assert decoded.source_spans[0].model_dump() == {
        "value_start": 0,
        "value_end": 1,
        "source_start": 101,
        "source_end": 105,
        "kind": "escape",
        "mode": "string",
    }
    assert decoded.source_spans[-1].source_end == 100 + len(raw) - 1

    double_escaped = decode_js_string_literal(r'"\\x41"', source_start=0)
    assert double_escaped.complete is True
    assert double_escaped.valid is True
    assert double_escaped.value == r"\x41"


def test_string_codec_combines_surrogates_and_tracks_the_full_recipe() -> None:
    decoded = decode_js_string_literal(r'"\uD83D\uDE00"', source_start=7)

    assert decoded.complete is True
    assert decoded.valid is True
    assert decoded.value == "\U0001f600"
    assert [span.model_dump() for span in decoded.source_spans] == [
        {
            "value_start": 0,
            "value_end": 1,
            "source_start": 8,
            "source_end": 20,
            "kind": "escape",
            "mode": "string",
        }
    ]


def test_braced_unicode_accepts_many_leading_zeroes_without_large_integer_conversion() -> None:
    raw = r'"\u{' + ("0" * 65_536) + r'41}"'

    decoded = decode_js_string_literal(raw)

    assert decoded.complete is True
    assert decoded.valid is True
    assert decoded.value == "A"
    assert decoded.source_spans[0].source_end == len(raw) - 1


def test_codec_work_limit_is_exact_and_fail_closed() -> None:
    exact = decode_js_template_element("A" * 32, max_source_characters=32)
    over = decode_js_template_element("A" * 33, max_source_characters=32)

    assert exact.complete is True
    assert exact.value == "A" * 32
    assert over.complete is False
    assert over.source_spans == ()
    assert over.reason == "source_limit"


def test_codec_provenance_span_limit_is_exact_without_losing_decoded_value() -> None:
    raw = r"\x41\x42\x43\x44"

    exact = decode_js_template_element(raw, max_source_spans=4)
    over = decode_js_template_element(raw, max_source_spans=3)

    assert exact.value == "ABCD"
    assert exact.provenance_complete is True
    assert len(exact.source_spans) == 4
    assert over.value == "ABCD"
    assert over.complete is True
    assert over.provenance_complete is False
    assert over.source_spans == ()
    assert over.reason == "span_limit"


@pytest.mark.parametrize("raw", [r"\1", r"\07", r"\8", r"\9"])
def test_template_legacy_octal_and_decimal_escapes_are_invalid(raw: str) -> None:
    decoded = decode_js_template_element(raw)

    assert decoded.complete is True
    assert decoded.valid is False


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (r'const value = "\x41lpha\u0043redential123";', "AlphaCredential123"),
        (r"const value = '\101lphaCredential123';", "AlphaCredential123"),
        (
            r"const value = `\x41lpha\u{00000000000000000043}redential123`;",
            "AlphaCredential123",
        ),
        ('const value = "Alpha\\\nCredential123";', "AlphaCredential123"),
    ],
)
def test_esprima_and_tree_sitter_literal_values_and_provenance_match(
    source: str,
    expected: str,
) -> None:
    legacy = parse_js(source)
    structural = parse_js(source, language_hint="javascript")

    assert legacy.ast is not None
    assert structural.ast is not None
    assert legacy.partial is False
    assert structural.partial is False

    legacy_literal = next(
        literal
        for literal in build_ir(legacy.ast, "file:///literal.js", "hash").string_literals
        if literal.value == expected
    )
    structural_literal = next(
        literal
        for literal in build_ir(structural.ast, "file:///literal.js", "hash").string_literals
        if literal.value == expected
    )

    assert structural_literal.value == legacy_literal.value
    assert structural_literal.source_start == legacy_literal.source_start
    assert structural_literal.source_end == legacy_literal.source_end
    assert structural_literal.decoded_source_spans == legacy_literal.decoded_source_spans
    assert structural_literal.decoded_source_provenance_version == 1
    assert structural_literal.source_file_hash == "hash"


def test_ir_literal_provenance_uses_exact_lexical_extent_and_escape_span() -> None:
    source = r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    parsed = parse_js(source)
    assert parsed.ast is not None

    literal = next(
        item
        for item in build_ir(parsed.ast, "file:///literal.js", "asset-hash").string_literals
        if item.value == "AKIA" + "ABCDEFGHIJKLMNOP"
    )
    literal_start = source.index('"')
    escape_start = source.index(r"\x41")

    assert literal.source_start == literal_start
    assert literal.source_end == source.rindex('"') + 1
    assert literal.end_line == 1
    assert literal.end_column == len(source) - 1
    assert literal.decoded_source_spans[0].model_dump() == {
        "value_start": 0,
        "value_end": 1,
        "source_start": escape_start,
        "source_end": escape_start + 4,
        "kind": "escape",
        "mode": "string",
    }


@pytest.mark.parametrize(
    "tag",
    [
        "String.raw",
        "(String.raw)",
        "(String).raw",
        "String['raw']",
        r'String["r\x61w"]',
        "globalThis.String.raw",
        "globalThis['String']['raw']",
        "(globalThis.String).raw",
        "window.String.raw",
        "self?.String?.raw",
        "(globalThis?.String?.raw)",
    ],
)
def test_lexical_iterator_excludes_bounded_static_string_raw_tag_forms(
    tag: str,
) -> None:
    source = f"{tag}`\\x41KIAABCDEFGHIJKLMNOP`;"

    decoded = list(iter_js_literal_decodes(source))

    assert not any(item.mode == "template" for item in decoded)
    assert not any(item.result.value == "AKIAABCDEFGHIJKLMNOP" for item in decoded)


def test_lexical_iterator_recognizes_string_raw_after_statement_keyword() -> None:
    source = (
        "function rawValue() { return String /* tag */ . raw"
        r"`\x41KIAABCDEFGHIJKLMNOP`; }"
    )

    decoded = list(iter_js_literal_decodes(source))

    assert not any(item.mode == "template" for item in decoded)
    assert not any(item.result.value == "AKIAABCDEFGHIJKLMNOP" for item in decoded)


@pytest.mark.parametrize(
    "tag",
    [
        "tag",
        "other.raw",
        "MyString.raw",
        "aliases.raw",
        "getStringRaw()",
    ],
)
def test_lexical_iterator_does_not_expand_string_raw_tag_grammar(
    tag: str,
) -> None:
    source = f"{tag}`\\x41KIAABCDEFGHIJKLMNOP`;"

    decoded = list(iter_js_literal_decodes(source))

    assert any(
        item.mode == "template" and item.result.value == "AKIAABCDEFGHIJKLMNOP" for item in decoded
    )


def test_lexical_iterator_excludes_comments_regex_dynamic_raw_and_string_raw() -> None:
    source = (
        r'// "\x41"'
        "\n"
        r"const pattern = /\x42/; "
        r'const ordinary = "\x43"; '
        r"const staticTemplate = `\x44`; "
        r"String /* tag */ . raw /* gap */ `\x45`; "
        r"const dynamic = `\x46${"
        r'"\x47"'
        r"}\x48`; "
        r"tag`\x49`;"
    )

    decoded = list(iter_js_literal_decodes(source, source_start=500))

    assert [item.result.value for item in decoded] == ["C", "D", "G", "I"]
    assert [item.mode for item in decoded] == [
        "string",
        "template",
        "string",
        "template",
    ]
    for item in decoded:
        local_start = item.source_start - 500
        local_end = item.source_end - 500
        assert source[local_start:local_end] == item.raw
        assert item.result.valid is True
        assert item.result.complete is True


def test_lexical_iterator_scans_nested_static_template_inside_dynamic_expression() -> None:
    source = r"const outer = `ignored${`\x41`}`;"

    decoded = list(iter_js_literal_decodes(source))

    assert [(item.mode, item.result.value) for item in decoded] == [("template", "A")]


def test_lexical_iterator_uses_regex_goal_without_swallowing_division_followers() -> None:
    source = r'const ratio = 10 / 2; const value = "\x41"; if (ok) /\x42/.test(value);'

    decoded = list(iter_js_literal_decodes(source))

    assert [item.result.value for item in decoded] == ["A"]


def test_lexical_iterator_source_and_literal_limits_fail_closed() -> None:
    source = r'const a = "\x41"; const b = "\x42";'

    assert len(list(iter_js_literal_decodes(source, max_source_characters=len(source)))) == 2
    with pytest.raises(JSStringCodecLimitError, match="source_limit"):
        list(
            iter_js_literal_decodes(
                source,
                max_source_characters=len(source) - 1,
            )
        )
    with pytest.raises(JSStringCodecLimitError, match="literal_limit"):
        list(iter_js_literal_decodes(source, max_literals=1))


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ('const complete = "ok"; const cut = "', "unterminated_string"),
        ("const complete = 'ok'; const cut = 'line\n", "unterminated_string"),
        ("const complete = 'ok'; const cut = `raw", "unterminated_template"),
        ("const complete = 'ok'; const cut = `raw${value", "unterminated_template"),
        ("const complete = 'ok'; /* cut", "unterminated_block_comment"),
        ("const complete = 'ok'; const cut = /abc", "unterminated_regex"),
    ],
)
def test_lexical_iterator_rejects_incomplete_lexical_tail(
    source: str,
    reason: str,
) -> None:
    with pytest.raises(JSStringCodecLimitError, match=reason):
        list(iter_js_literal_decodes(source))


def test_lexical_iterator_accepts_line_comment_at_eof() -> None:
    decoded = list(iter_js_literal_decodes('const value = "ok"; // eof'))

    assert [item.result.value for item in decoded] == ["ok"]


@pytest.mark.parametrize(
    ("keyword", "value"),
    [
        ("source_start", True),
        ("max_source_characters", True),
        ("max_literals", True),
        ("source_start", 1.5),
        ("max_source_characters", 1.5),
        ("max_literals", 1.5),
    ],
)
def test_lexical_iterator_rejects_bool_and_non_integer_limits(
    keyword: str,
    value: object,
) -> None:
    with pytest.raises(ValueError):
        list(iter_js_literal_decodes('"x"', **{keyword: value}))


def test_parser_coordinate_metadata_distinguishes_esprima_tree_and_acorn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = (
        'const icon = "\U0001f600"; '
        r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    )
    esprima_result = parse_js(source)
    tree_result = parse_js(source, language_hint="javascript")
    assert esprima_result.ast is not None
    assert tree_result.ast is not None
    assert esprima_result.ast[AST_SOURCE_COORDINATE_METADATA_KEY]["coordinate_space"] == (
        "unicode_code_point"
    )
    assert tree_result.ast[AST_SOURCE_COORDINATE_METADATA_KEY]["coordinate_space"] == (
        "unicode_code_point"
    )

    acorn_ast = copy.deepcopy(esprima_result.ast)
    acorn_ast.pop(AST_SOURCE_COORDINATE_METADATA_KEY, None)

    def to_utf16(offset: int) -> int:
        return len(source[:offset].encode("utf-16-le")) // 2

    def convert_ranges(value: object) -> None:
        if isinstance(value, dict):
            source_range = value.get("range")
            if isinstance(source_range, list) and len(source_range) == 2:
                source_range[:] = [to_utf16(source_range[0]), to_utf16(source_range[1])]
            for key, child in value.items():
                if key != "loc":
                    convert_ranges(child)
        elif isinstance(value, list):
            for child in value:
                convert_ranges(child)

    convert_ranges(acorn_ast)
    monkeypatch.setattr(native_acorn, "parse_source", lambda *_args, **_kwargs: acorn_ast)
    acorn_result = JSParser().parse(source)
    assert acorn_result.parser_used == "acorn"
    assert acorn_result.ast is not None
    assert acorn_result.ast[AST_SOURCE_COORDINATE_METADATA_KEY]["coordinate_space"] == (
        "utf16_code_unit"
    )

    esprima_ir = build_ir(esprima_result.ast, "file:///literal.js", "hash")
    tree_ir = build_ir(tree_result.ast, "file:///literal.js", "hash")
    acorn_ir = build_ir(acorn_result.ast, "file:///literal.js", "hash")
    expected = "AKIA" + "ABCDEFGHIJKLMNOP"
    esprima_literal = next(item for item in esprima_ir.string_literals if item.value == expected)
    tree_literal = next(item for item in tree_ir.string_literals if item.value == expected)
    acorn_literal = next(item for item in acorn_ir.string_literals if item.value == expected)

    assert esprima_literal.source_coordinate_space == "unicode_code_point"
    assert tree_literal.source_coordinate_space == "unicode_code_point"
    assert acorn_literal.source_coordinate_space == "utf16_code_unit"
    assert esprima_literal.source_start == tree_literal.source_start
    assert acorn_literal.source_start == esprima_literal.source_start + 1


def test_parser_coordinate_metadata_allows_program_range_to_exclude_comments() -> None:
    source = (
        "/* leading */ "
        r'const key = "\x41KIAABCDEFGHIJKLMNOP"; '
        "/* trailing */"
    )
    parsed = parse_js(source)
    assert parsed.ast is not None

    literal = next(
        item
        for item in build_ir(parsed.ast, "file:///literal.js", "hash").string_literals
        if item.value == "AKIA" + "ABCDEFGHIJKLMNOP"
    )

    assert parsed.ast["range"] != [0, len(source)]
    assert literal.source_coordinate_space == "unicode_code_point"
    assert literal.decoded_source_provenance_version == 1


def test_tampered_coordinate_tag_is_non_authoritative_for_astral_source() -> None:
    source = (
        'const icon = "\U0001f600"; '
        r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    )
    parsed = parse_js(source)
    assert parsed.ast is not None
    metadata = parsed.ast[AST_SOURCE_COORDINATE_METADATA_KEY]
    metadata["coordinate_space"] = "utf16_code_unit"

    literal = next(
        item
        for item in build_ir(parsed.ast, "file:///literal.js", "hash").string_literals
        if item.value == "AKIA" + "ABCDEFGHIJKLMNOP"
    )

    assert literal.source_coordinate_space == "estree_range"
    assert literal.decoded_source_provenance_version is None
    assert literal.decoded_source_spans == ()


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        {},
        {
            "version": 1,
            "coordinate_space": "unicode_code_point",
            "unicode_code_point_length": 1,
            "utf16_code_unit_length": 2,
        },
        {
            "version": 1,
            "coordinate_space": "invalid",
            "unicode_code_point_length": 100,
            "utf16_code_unit_length": 100,
        },
    ],
)
def test_ir_decode_provenance_is_non_authoritative_without_valid_parser_metadata(
    metadata: dict[str, object] | None,
) -> None:
    source = r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    parsed = parse_js(source)
    assert parsed.ast is not None
    parsed.ast.pop(AST_SOURCE_COORDINATE_METADATA_KEY, None)
    if metadata is not None:
        parsed.ast[AST_SOURCE_COORDINATE_METADATA_KEY] = metadata

    literal = next(
        item
        for item in build_ir(parsed.ast, "file:///literal.js", "hash").string_literals
        if item.value == "AKIA" + "ABCDEFGHIJKLMNOP"
    )

    assert literal.source_coordinate_space == "estree_range"
    assert literal.decoded_source_provenance_version is None
    assert literal.decoded_source_spans == ()
