"""Secret detection locks for decoded JavaScript literal provenance."""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    attach_ast_source_coordinate_metadata,
)
from bundleInspector.parser.tree_sitter_backend import LanguageHint
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.storage.models import IntermediateRepresentation

_FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def _analyze(
    source: str,
    *,
    language_hint: LanguageHint | None = None,
) -> tuple[IntermediateRepresentation, list[RuleResult]]:
    parsed = parse_js(source, language_hint=language_hint)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "file:///literal.js", "asset-hash")
    context = AnalysisContext(
        file_url=ir.file_url,
        file_hash=ir.file_hash,
        source_content=source,
    )
    return ir, list(SecretDetector().match(ir, context))


def _aws_finding(findings: list[RuleResult]) -> RuleResult:
    return next(
        finding
        for finding in findings
        if finding.value_type == "aws_access_key"
        and finding.extracted_value == _FAKE_AWS_KEY
    )


@pytest.mark.parametrize("language_hint", [None, "javascript"])
def test_escaped_literal_finding_carries_hash_bound_exact_match_provenance(
    language_hint: str | None,
) -> None:
    source = r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    _, findings = _analyze(source, language_hint=language_hint)

    finding = _aws_finding(findings)
    metadata = finding.metadata
    provenance = metadata["decoded_source_provenance"]
    escape_start = source.index(r"\x41")

    assert metadata["source_start"] == source.index('"')
    assert metadata["source_end"] == source.rindex('"') + 1
    assert provenance["version"] == 1
    assert provenance["coordinate_space"] == "unicode_code_point"
    assert provenance["file_hash"] == "asset-hash"
    assert provenance["value_start"] == 0
    assert provenance["value_end"] == len(_FAKE_AWS_KEY)
    assert provenance["source_spans"][0] == {
        "value_start": 0,
        "value_end": 1,
        "source_start": escape_start,
        "source_end": escape_start + 4,
        "kind": "escape",
        "mode": "string",
    }


def test_static_const_concatenation_preserves_semantic_span_order() -> None:
    source = (
        'const suffix = "IJKLMNOP"; '
        r'const prefix = "\x41KIAABCDEFGH"; '
        "const key = prefix + suffix;"
    )
    _, findings = _analyze(source)

    finding = _aws_finding(findings)
    metadata = finding.metadata
    spans = metadata["decoded_source_provenance"]["source_spans"]
    prefix_start = source.index(r"\x41")
    suffix_start = source.index("IJKLMNOP")

    assert metadata["static_composed"] is True
    assert metadata["source_start"] == source.index("prefix + suffix")
    assert metadata["source_end"] == source.index("prefix + suffix") + len("prefix + suffix")
    assert spans[0]["source_start"] == prefix_start
    assert spans[-1]["source_start"] == suffix_start
    assert spans[0]["source_start"] > spans[-1]["source_start"]


def test_static_concatenation_preserves_each_span_recipe_mode() -> None:
    source = (
        r'const prefix = "\x41KIAABCDEFGH"; '
        r"const suffix = `IJKLMNOP`; "
        "const key = prefix + suffix;"
    )
    _, findings = _analyze(source)

    spans = _aws_finding(findings).metadata["decoded_source_provenance"]["source_spans"]

    assert {span["mode"] for span in spans} == {"string", "template"}


def test_static_resolver_preserves_repeated_literal_multiplicity() -> None:
    source = r'const unit = "\x41"; const value = unit + unit;'
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "file:///literal.js", "asset-hash")
    context = AnalysisContext(
        file_url=ir.file_url,
        file_hash=ir.file_hash,
        source_content=source,
    )

    candidate = next(
        item
        for item in public_static_analysis(ir, context).candidates
        if item.composed and item.value == "AA"
    )
    assert candidate.decoded_source_spans is not None
    assert [span.value_start for span in candidate.decoded_source_spans] == [0, 1]
    assert len({(span.source_start, span.source_end) for span in candidate.decoded_source_spans}) == 1


def test_acorn_style_utf16_ast_offsets_are_normalized_to_source_codepoints() -> None:
    source = (
        'const icon = "\U0001f600"; '
        r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
        " /* trailing comment */"
    )
    parsed = parse_js(source)
    assert parsed.ast is not None

    def utf16_offset(offset: int) -> int:
        return len(source[:offset].encode("utf-16-le")) // 2

    def convert_offsets(node: Any) -> None:
        if isinstance(node, dict):
            source_range = node.get("range")
            if isinstance(source_range, list) and len(source_range) == 2:
                source_range[:] = [utf16_offset(source_range[0]), utf16_offset(source_range[1])]
            location = node.get("loc")
            if isinstance(location, dict):
                for point in (location.get("start"), location.get("end")):
                    if isinstance(point, dict) and point.get("line") == 1:
                        point["column"] = utf16_offset(point["column"])
            for key, value in node.items():
                if key not in {"range", "loc"}:
                    convert_offsets(value)
        elif isinstance(node, list):
            for value in node:
                convert_offsets(value)

    convert_offsets(parsed.ast)
    attach_ast_source_coordinate_metadata(
        parsed.ast,
        source,
        "utf16_code_unit",
    )
    ir = build_ir(parsed.ast, "file:///literal.js", "asset-hash")
    context = AnalysisContext(
        file_url=ir.file_url,
        file_hash=ir.file_hash,
        source_content=source,
    )
    finding = _aws_finding(list(SecretDetector().match(ir, context)))
    metadata = finding.metadata
    lexical_start = source.index(r'"\x41')

    secret_literal = next(item for item in ir.string_literals if item.value == _FAKE_AWS_KEY)
    assert secret_literal.source_start == lexical_start + 1
    assert metadata["source_start"] == lexical_start
    assert (
        metadata["decoded_source_provenance"]["source_spans"][0]["source_start"]
        == source.index(r"\x41")
    )


def test_source_hash_mismatch_never_emits_authorizing_decode_provenance() -> None:
    source = r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
    parsed = parse_js(source)
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "file:///literal.js", "asset-hash")
    context = AnalysisContext(
        file_url=ir.file_url,
        file_hash="different-hash",
        source_content=source,
    )

    finding = _aws_finding(list(SecretDetector().match(ir, context)))

    assert "decoded_source_provenance" not in finding.metadata


def test_escaped_template_finding_has_exact_body_provenance() -> None:
    source = r"const key = `\x41KIAABCDEFGHIJKLMNOP`;"
    _, findings = _analyze(source)

    finding = _aws_finding(findings)
    metadata = finding.metadata
    first_span = metadata["decoded_source_provenance"]["source_spans"][0]

    assert metadata["static_composed"] is True
    assert first_span["source_start"] == source.index(r"\x41")
    assert first_span["source_end"] == source.index(r"\x41") + 4


@pytest.mark.parametrize(
    "source",
    [
        r"String.raw`\x41KIAABCDEFGHIJKLMNOP`;",
        r"(String.raw)`\x41KIAABCDEFGHIJKLMNOP`;",
        r"String['raw']`\x41KIAABCDEFGHIJKLMNOP`;",
        r"globalThis.String.raw`\x41KIAABCDEFGHIJKLMNOP`;",
        r"globalThis['String']['raw']`\x41KIAABCDEFGHIJKLMNOP`;",
        r"(String?.raw)`\x41KIAABCDEFGHIJKLMNOP`;",
        r"(globalThis?.String?.raw)`\x41KIAABCDEFGHIJKLMNOP`;",
        r"const key = `\101KIAABCDEFGHIJKLMNOP`;",
        r"const pattern = /\x41KIAABCDEFGHIJKLMNOP/;",
        r"// \x41KIAABCDEFGHIJKLMNOP",
        r'const path = "\\x41KIAABCDEFGHIJKLMNOP";',
    ],
    ids=[
        "string-raw",
        "string-raw-parenthesized",
        "string-raw-computed",
        "string-raw-global",
        "string-raw-global-computed",
        "string-raw-optional",
        "string-raw-global-optional",
        "invalid-template-octal",
        "regex",
        "comment",
        "double-escaped",
    ],
)
@pytest.mark.parametrize("language_hint", [None, "javascript"])
def test_non_cooked_or_non_string_spellings_do_not_invent_aws_secrets(
    source: str,
    language_hint: LanguageHint | None,
) -> None:
    _, findings = _analyze(source, language_hint=language_hint)

    assert not any(
        finding.value_type == "aws_access_key"
        and finding.extracted_value == _FAKE_AWS_KEY
        for finding in findings
    )


@pytest.mark.parametrize("language_hint", [None, "javascript"])
def test_non_raw_tagged_template_retains_cooked_secret_detection(
    language_hint: LanguageHint | None,
) -> None:
    _, findings = _analyze(
        r"tag`\x41KIAABCDEFGHIJKLMNOP`;",
        language_hint=language_hint,
    )

    _aws_finding(findings)
