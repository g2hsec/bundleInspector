"""WP-K2: valid sources bind to their exact coordinates on every parser path.

S-1 (REVIEW-R1): esprima 4.0.x derives a node's start line/column in ``Parser.startNode`` from the
line state its scanner recorded on the node's first token, which is the state at the token's END.
A first token that spans line terminators (template text with a raw or escaped line break, a string
with a line continuation) gave every node it opens through ``startNode`` (call, member,
tagged-template, binary, logical, conditional and sequence expressions) a wrong start position
while ``range`` stayed exact. The source-coordinate binding rejects such an AST, so on the
unhinted parse path (every remote asset of a URL scan, inline scripts, extensionless URLs and
sourcemap sources without a JavaScript suffix) the whole file lost all findings.

The same coordinate contract is pinned for the esprima blank-line chunk recovery (whose Program
carried no range/loc and whose line offsets ignored U+2028/U+2029), for the zero-length source
(esprima numbers its lines from 0), and the binding authority must keep rejecting resealed ASTs
whose coordinates or structure do not belong to the source.
"""

from __future__ import annotations

import bisect
import copy
import json
from collections.abc import Iterator
from typing import Any

import esprima
import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser import js_parser
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.parser.js_string_codec import (
    attach_ast_source_coordinate_metadata,
    authoritative_ast_source_coordinate_space,
)
from bundleInspector.parser.language import LanguageHint
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

LS = chr(0x2028)
PS = chr(0x2029)
BOM = chr(0xFEFF)
ASTRAL = chr(0x1F600)
BACKSLASH = chr(92)

_TOKEN = "ghp_" + "R8xQ2mZk7Lp4Wn9Tb3Vc6Yd1Fs5Hj0Ga2Ke8"
_ENDPOINT = "/api/v1/users"
_SUFFIX = '\nfetch("' + _ENDPOINT + '");\nconst k = "' + _TOKEN + '";\n'
_FILE_HASH = "wpk2-source-binding-hash"
# An extensionless script URL: the product parses it without a language hint.
_UNHINTED_URL = "https://cdn.example.test/static/js/main?v=1"
_HINTED_URL = "https://cdn.example.test/static/js/main.js"

# The exact source of the S-1 report (REVIEW-R1 section 2).
_S1_SOURCE = 'function q(){\n  return `\n  x\n  `.trim();\n}\n' + _SUFFIX[1:]

# Expressions whose FIRST token spans line terminators, in every context that opens a node with
# esprima's `startNode`. `@@` marks where the multi-line token goes.
_MULTI_LINE_TOKENS = {
    "template": "`\n  x\n  `",
    "template_head": "`a\n${b}c`",
    "template_three_lines": "`\n\n\n`",
    "template_escaped_line_break": "`a" + BACKSLASH + "\nb`",
    "string_line_continuation": "'a" + BACKSLASH + "\nb'",
    "astral_template": "`" + ASTRAL + "\n" + ASTRAL + "`",
}
_NODE_CONTEXTS = {
    "call_receiver": "v = @@.trim();",
    "computed_member": "v = @@[0];",
    "member_chain": "v = @@.a.b.c(1)(2);",
    "tagged_template": "v = @@`tag`;",
    "binary_left": "v = @@ + y;",
    "binary_reduce": "v = @@ * y + z - w;",
    "exponent": "v = @@ ** 2;",
    "logical": "v = @@ || y && z;",
    "conditional": "v = @@ ? a : b;",
    "sequence": "@@, y;",
    "in": "v = @@ in y;",
    "instanceof": "v = @@ instanceof Y;",
    "return_receiver": "function q(){\n  return @@.trim();\n}",
}
_LINE_ENDINGS = {
    "lf": "\n",
    "crlf": "\r\n",
    "cr": "\r",
    "ls": LS,
    "ps": PS,
}


def _line_starts(source: str) -> list[int]:
    """Independent oracle: code-point line starts of the ECMAScript line model (CRLF is one)."""
    starts = [0]
    index = 0
    while index < len(source):
        char = source[index]
        if char == "\r" and source[index + 1 : index + 2] == "\n":
            index += 2
            starts.append(index)
            continue
        index += 1
        if char in ("\n", "\r", LS, PS):
            starts.append(index)
    return starts


def _iter_nodes(root: Any) -> Iterator[dict[str, Any]]:
    pending = [root]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
            continue
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current.get("type"), str):
            yield current
        pending.extend(
            value
            for key, value in current.items()
            if key not in {"loc", "range"} and isinstance(value, (dict, list))
        )


def _coordinate_disagreements(ast: dict[str, Any], source: str) -> list[tuple[Any, ...]]:
    starts = _line_starts(source)
    mismatches: list[tuple[Any, ...]] = []
    for node in _iter_nodes(ast):
        node_range = node.get("range")
        location = node.get("loc")
        if not isinstance(node_range, list) or not isinstance(location, dict):
            mismatches.append((node.get("type"), "missing range/loc"))
            continue
        for which, offset in zip(("start", "end"), node_range, strict=True):
            row = bisect.bisect_right(starts, offset) - 1
            expected = {"line": row + 1, "column": offset - starts[row]}
            if location.get(which) != expected:
                mismatches.append((node.get("type"), which, offset, location.get(which), expected))
    return mismatches


def _bind(
    source: str,
    *,
    language_hint: LanguageHint | None = None,
    parser: JSParser | None = None,
) -> tuple[Any, Any, AnalysisContext]:
    url = _UNHINTED_URL if language_hint is None else _HINTED_URL
    parsed = (parser or JSParser()).parse(source, language_hint=language_hint)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, url, _FILE_HASH)
    context = AnalysisContext(file_url=url, file_hash=_FILE_HASH, source_content=source)
    return parsed, public_static_analysis(ir, context), context


def _binding_events(context: AnalysisContext) -> list[dict[str, Any]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("phase") == "static_atob_authority"
    ]


def _engine_results(
    source: str,
    *,
    language_hint: LanguageHint | None = None,
) -> tuple[set[tuple[str, str]], list[tuple[Any, Any]]]:
    url = _UNHINTED_URL if language_hint is None else _HINTED_URL
    parsed = parse_js(source, language_hint=language_hint)
    assert parsed.ast is not None
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    context = AnalysisContext(file_url=url, file_hash=_FILE_HASH, source_content=source)
    findings = engine.analyze(build_ir(parsed.ast, url, _FILE_HASH), context)
    events = sorted(
        (event.get("component"), event.get("reason"))
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )
    return {(finding.value_type, finding.extracted_value) for finding in findings}, events


def _assert_hinted_parity(source: str) -> None:
    """The unhinted product path reports exactly what the structural (hinted) path reports."""
    unhinted, unhinted_events = _engine_results(source)
    hinted, hinted_events = _engine_results(source, language_hint="javascript")
    assert ("github_pat", _TOKEN) in unhinted
    assert any(value == _ENDPOINT for _value_type, value in unhinted)
    assert unhinted == hinted
    assert unhinted_events == hinted_events
    assert not any(
        str(reason).startswith(("coordinate_", "authenticated_reparse"))
        for _component, reason in unhinted_events
    )


def _reseal(ast: dict[str, Any], source: str) -> None:
    coordinate_space = authoritative_ast_source_coordinate_space(ast)
    assert coordinate_space is not None
    attach_ast_source_coordinate_metadata(ast, source, coordinate_space)


def _assert_unbound(source: str, ast: dict[str, Any], reason: str | None = None) -> None:
    ir = build_ir(ast, _UNHINTED_URL, _FILE_HASH)
    context = AnalysisContext(file_url=_UNHINTED_URL, file_hash=_FILE_HASH, source_content=source)
    analysis = public_static_analysis(ir, context)
    assert analysis.source_binding_valid is False
    events = _binding_events(context)
    assert len(events) == 1
    if reason is not None:
        assert events[0].get("reason") == reason
    serialized = json.dumps(events, sort_keys=True)
    assert _TOKEN not in serialized and _ENDPOINT not in serialized


def _esprima_dict(source: str) -> Any:
    return JSParser()._esprima_to_dict(
        esprima.parseScript(source, {"tolerant": True, "loc": True, "range": True})
    )


def _value_differences(left: Any, right: Any, path: str = "") -> list[str]:
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left) != set(right):
            return [f"{path}:keys"]
        return [
            difference
            for key in left
            for difference in _value_differences(left[key], right[key], f"{path}.{key}")
        ]
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return [f"{path}:length"]
        return [
            difference
            for index, (item, other) in enumerate(zip(left, right, strict=True))
            for difference in _value_differences(item, other, f"{path}[{index}]")
        ]
    return [] if left == right and type(left) is type(right) else [path]


# ---------------------------------------------------------------------------------------------
# S-1: esprima start positions of nodes opened by a multi-line token
# ---------------------------------------------------------------------------------------------


def test_s1_reported_source_binds_and_keeps_every_finding_unhinted() -> None:
    parsed, analysis, context = _bind(_S1_SOURCE)

    assert parsed.parser_used == "esprima"
    assert parsed.completeness == "complete"
    assert _coordinate_disagreements(parsed.ast, _S1_SOURCE) == []
    assert analysis.source_binding_valid is True
    assert _binding_events(context) == []
    unhinted, unhinted_events = _engine_results(_S1_SOURCE)
    hinted, hinted_events = _engine_results(_S1_SOURCE, language_hint="javascript")
    assert {("api_endpoint", _ENDPOINT), ("github_pat", _TOKEN)} <= unhinted
    assert unhinted == hinted
    assert unhinted_events == hinted_events == []


@pytest.mark.parametrize("ending", sorted(_LINE_ENDINGS))
@pytest.mark.parametrize("context_name", sorted(_NODE_CONTEXTS))
@pytest.mark.parametrize("token_name", sorted(_MULTI_LINE_TOKENS))
def test_multi_line_first_token_nodes_have_exact_starts_and_bind(
    token_name: str,
    context_name: str,
    ending: str,
) -> None:
    # The leading line keeps the token off line 1: esprima's own `lastLineStart` patch in its
    # final binary reduce happened to be right for a one-break token that starts on line 1.
    text = (
        "var pad = 0;\n"
        + _NODE_CONTEXTS[context_name].replace("@@", _MULTI_LINE_TOKENS[token_name])
        + _SUFFIX
    )
    source = text.replace("\n", _LINE_ENDINGS[ending])

    parsed, analysis, context = _bind(source)

    assert parsed.parser_used == "esprima"
    assert parsed.completeness == "complete"
    assert _coordinate_disagreements(parsed.ast, source) == []
    assert analysis.source_binding_valid is True
    assert _binding_events(context) == []


@pytest.mark.parametrize(
    "prefix",
    [BOM, "var s = '" + ASTRAL + ASTRAL + "';\n", "/* lead\r\n * comment */\r\n", "'use strict';\n"],
    ids=["bom", "astral_line", "crlf_comment", "directive"],
)
def test_prefixes_keep_code_point_columns_and_binding(prefix: str) -> None:
    source = prefix + "v = '" + ASTRAL + "' + `\n" + ASTRAL + "\n`.trim() + `a\n${b}`.length;" + _SUFFIX

    parsed, analysis, context = _bind(source)

    assert parsed.parser_used == "esprima"
    assert _coordinate_disagreements(parsed.ast, source) == []
    assert analysis.source_binding_valid is True
    assert _binding_events(context) == []
    _assert_hinted_parity(source)


def test_single_line_first_tokens_keep_esprima_own_markers(monkeypatch: pytest.MonkeyPatch) -> None:
    sources = [
        "a.b(c)[d] + e * f ? g : h, i;",
        "var a = `x`.trim() + `p${q}r`.length;\nvar b = 'y'.concat(\n  'z'\n);",
        "var t = `\nmulti-line but not a node-opening token\n`;\nfn(`\n`);",
        "x = a\n  + b\n  + c;\ny = (`\n`).trim();",
        "async function f() { return await g(`a`) || h ** 2; }",
        "o = { k: `v`.trim(), [`c`]: 1 };\nl: for (var i = 0, j = `${i}`; i < 1; i++) break l;",
    ]
    installed = esprima.parser.Parser.startNode
    corrected = [_esprima_dict(source) for source in sources]
    monkeypatch.setattr(esprima.parser.Parser, "startNode", installed.__wrapped__)
    original = [_esprima_dict(source) for source in sources]

    assert corrected == original


def test_multi_line_first_token_changes_only_the_start_of_opened_nodes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "v = `\n  x\n  `.trim() + 'a" + BACKSLASH + "\nb'.length;\nw = `\n` ? 1 : 2;"
    installed = esprima.parser.Parser.startNode
    corrected = _esprima_dict(source)
    monkeypatch.setattr(esprima.parser.Parser, "startNode", installed.__wrapped__)
    original = _esprima_dict(source)

    differences = _value_differences(corrected, original)
    assert differences
    assert all(path.endswith((".loc.start.line", ".loc.start.column")) for path in differences)
    assert _coordinate_disagreements(corrected, source) == []
    assert _coordinate_disagreements(original, source) != []


def test_start_position_correction_is_installed_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    installed = esprima.parser.Parser.startNode
    original = installed.__wrapped__
    assert getattr(installed, js_parser._ESPRIMA_EXACT_START_MARK, False) is True
    assert getattr(original, js_parser._ESPRIMA_EXACT_START_MARK, False) is False
    # Restore the installed method after the re-installation below.
    monkeypatch.setattr(esprima.parser.Parser, "startNode", installed)

    js_parser._install_exact_esprima_start_positions(esprima.parser.Parser)

    reinstalled = esprima.parser.Parser.startNode
    assert reinstalled is not installed
    assert reinstalled.__wrapped__ is original
    assert _coordinate_disagreements(_esprima_dict(_S1_SOURCE), _S1_SOURCE) == []


def test_line_start_table_is_built_once_per_parse_and_only_when_needed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []
    build = js_parser._esprima_line_starts

    def counted(text: str) -> Any:
        calls.append(len(text))
        return build(text)

    monkeypatch.setattr(js_parser, "_esprima_line_starts", counted)
    many = "".join(f"v{index} = `\n{index}\n`.trim() + `\n`.length;\n" for index in range(300))
    _esprima_dict(many)
    assert calls == [len(many) + 1]  # one table over the scanner text (source + NUL sentinel)

    calls.clear()
    _esprima_dict("v = `a`.trim() + 'b'.length;\nw = `\n`;")
    assert calls == []


# ---------------------------------------------------------------------------------------------
# Chunk recovery (blank-line partial parse) and the zero-length source
# ---------------------------------------------------------------------------------------------


# Blank-line chunk delimiter and in-chunk line break per line-ending family. U+2028/U+2029 are line
# terminators but never chunk delimiters, so their sources keep LF blank lines between chunks.
_CHUNK_LINE_ENDINGS = {
    "lf": ("\n\n", "\n"),
    "crlf": ("\r\n\r\n", "\r\n"),
    "cr": ("\r\r", "\r"),
    "ls": ("\n\n", LS),
    "ps": ("\n\n", PS),
}


def _chunked_source(ending: str) -> str:
    delimiter, line_break = _CHUNK_LINE_ENDINGS[ending]
    return (
        "var a = ;" + delimiter + "v = `" + line_break + "q`.trim();" + delimiter
        + "w = 'x' + y;" + _SUFFIX.replace("\n", line_break)
    )


@pytest.mark.parametrize("ending", sorted(_CHUNK_LINE_ENDINGS))
def test_chunk_recovery_program_binds_with_exact_coordinates(ending: str) -> None:
    source = _chunked_source(ending)
    direct = JSParser()._partial_parse_esprima(source, "forced syntax failure")

    assert direct.parser_used == "esprima" and direct.partial is True
    assert direct.ast is not None
    assert direct.ast["range"] == [0, len(source)]
    assert [statement["type"] for statement in direct.ast["body"]] == [
        "ExpressionStatement",
        "ExpressionStatement",
        "ExpressionStatement",
        "VariableDeclaration",
    ]
    assert _coordinate_disagreements(direct.ast, source) == []


@pytest.mark.parametrize("ending", sorted(_CHUNK_LINE_ENDINGS))
def test_selected_chunk_recovery_binds_and_keeps_findings(ending: str) -> None:
    source = _chunked_source(ending)
    parsed, analysis, context = _bind(source)

    assert parsed.parser_used == "esprima" and parsed.completeness == "partial"
    assert _coordinate_disagreements(parsed.ast, source) == []
    assert analysis.source_binding_valid is True
    assert [event.get("reason") for event in _binding_events(context)] == ["partial_ast_authority"]
    _assert_hinted_parity(source)


@pytest.mark.parametrize(
    ("source", "statement_start"),
    [
        ("var a = `" + LS + "`;\nvar b = ;\n\nconst AWS = 1;", "const AWS"),
        ("/*" + PS + PS + "*/ var b = ;\n\nconst AWS = 1;", "const AWS"),
        ("var a = ;\r\r\nconst AWS = 1;\r\r\nconst GCP = 2;", "const GCP"),
    ],
    ids=["ls_before_chunk", "ps_in_comment_before_chunk", "crlf_split_by_cr_cr_delimiter"],
)
def test_chunk_recovery_line_offsets_follow_the_esprima_line_model(
    source: str,
    statement_start: str,
) -> None:
    result = JSParser()._partial_parse_esprima(source, "forced syntax failure")
    assert result.ast is not None
    offset = source.index(statement_start)
    statement = next(node for node in result.ast["body"] if node["range"][0] == offset)
    starts = _line_starts(source)
    row = bisect.bisect_right(starts, offset) - 1

    assert statement["loc"]["start"] == {"line": row + 1, "column": offset - starts[row]}
    assert _coordinate_disagreements(result.ast, source) == []


_LEXICAL_FALLBACK_SOURCE = (
    "#!/usr/bin/env node\nclass A { #x = '/api/v1/private'; static y = `\n"
    + ASTRAL
    + "\n`; }\nlet j = '{\"u\":\"/api/v1/json\"}';"
    + _SUFFIX
)


def test_lexical_fallback_pseudo_ast_has_exact_coordinates() -> None:
    for ending in sorted(_LINE_ENDINGS):
        source = _LEXICAL_FALLBACK_SOURCE.replace("\n", _LINE_ENDINGS[ending])
        result = JSParser()._parse_regex_fallback(source)

        assert result.parser_used == "regex" and result.ast is not None
        assert result.ast["range"] == [0, len(source)]
        assert result.ast["body"]
        for statement in result.ast["body"]:
            literal = statement["expression"]
            assert statement["range"] == literal["range"]
            assert statement["range"] is not literal["range"]
            assert statement["loc"] == literal["loc"] and statement["loc"] is not literal["loc"]
        assert _coordinate_disagreements(result.ast, source) == []


def test_lexical_fallback_binds_and_keeps_findings_without_structural_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bundleInspector.parser import tree_sitter_backend

    # A degraded install (structural grammars unavailable): esprima cannot parse this source, no
    # blank-line chunk recovers, so the lexical fallback is the only parse result.
    monkeypatch.setattr(tree_sitter_backend, "tree_sitter_available", lambda: False)
    parsed, analysis, context = _bind(_LEXICAL_FALLBACK_SOURCE)

    assert parsed.parser_used == "regex" and parsed.completeness == "partial"
    assert analysis.source_binding_valid is True
    assert [event.get("reason") for event in _binding_events(context)] == ["partial_ast_authority"]
    findings, events = _engine_results(_LEXICAL_FALLBACK_SOURCE)
    assert ("github_pat", _TOKEN) in findings
    assert not any(str(reason).startswith("coordinate_") for _component, reason in events)


def test_resealed_lexical_fallback_with_shifted_literal_stays_unbound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bundleInspector.parser import tree_sitter_backend

    monkeypatch.setattr(tree_sitter_backend, "tree_sitter_available", lambda: False)
    parsed = parse_js(_LEXICAL_FALLBACK_SOURCE)
    assert parsed.parser_used == "regex" and parsed.ast is not None
    statement = next(
        node
        for node in parsed.ast["body"]
        if node["expression"]["value"] == _TOKEN
    )
    # Point the secret's literal (and its statement) one unit later, consistently.
    for node in (statement, statement["expression"]):
        node["range"] = [node["range"][0] + 1, node["range"][1] + 1]
        node["loc"]["start"]["column"] += 1
        node["loc"]["end"]["column"] += 1
    attach_ast_source_coordinate_metadata(parsed.ast, _LEXICAL_FALLBACK_SOURCE, "unicode_code_point")

    _assert_unbound(_LEXICAL_FALLBACK_SOURCE, parsed.ast)


def test_empty_source_binds_on_every_backend() -> None:
    for hint in (None, "javascript"):
        parsed, analysis, context = _bind("", language_hint=hint)
        assert parsed.ast["loc"] == {
            "start": {"line": 1, "column": 0},
            "end": {"line": 1, "column": 0},
        }
        assert analysis.source_binding_valid is True
        assert _binding_events(context) == []
    assert JSParser().parse("").parser_used == "esprima"
    findings, events = _engine_results("")
    assert findings == set() and events == []


# ---------------------------------------------------------------------------------------------
# Tamper resistance: a resealed AST that does not belong to the source stays unbound
# ---------------------------------------------------------------------------------------------


def test_resealed_stale_esprima_start_position_stays_unbound() -> None:
    parsed = parse_js(_S1_SOURCE)
    assert parsed.ast is not None
    template_start = _S1_SOURCE.index("`")
    call = next(
        node
        for node in _iter_nodes(parsed.ast)
        if node["type"] == "CallExpression" and node["range"][0] == template_start
    )
    # The position esprima 4.0.x reported before the correction: the END line of the template
    # token and a column relative to that line's start.
    last_line_start = _S1_SOURCE.rindex("\n", 0, _S1_SOURCE.index("`.trim"))
    call["loc"]["start"] = {
        "line": _S1_SOURCE.count("\n", 0, template_start) + 2,
        "column": template_start - (last_line_start + 1),
    }
    _reseal(parsed.ast, _S1_SOURCE)

    _assert_unbound(_S1_SOURCE, parsed.ast, "coordinate_ast_structure_invalid")


def test_resealed_shifted_chunk_recovery_line_stays_unbound() -> None:
    source = "var a = `" + LS + "`;\nvar b = ;\n\nconst k = '" + _TOKEN + "';"
    parsed = parse_js(source)
    assert parsed.parser_used == "esprima" and parsed.ast is not None
    statement = parsed.ast["body"][-1]
    # The off-by-one line the old CR/LF-only chunk line counter produced after a U+2028.
    for node in _iter_nodes(statement):
        node["loc"]["start"]["line"] -= 1
        node["loc"]["end"]["line"] -= 1
    _reseal(parsed.ast, source)

    _assert_unbound(source, parsed.ast, "coordinate_ast_structure_invalid")


def test_resealed_recovered_program_without_coordinates_stays_unbound() -> None:
    source = "var a = ;\n\nconst k = '" + _TOKEN + "';"
    parsed = parse_js(source)
    assert parsed.parser_used == "esprima" and parsed.ast is not None
    del parsed.ast["range"]
    del parsed.ast["loc"]
    attach_ast_source_coordinate_metadata(parsed.ast, source, "unicode_code_point")

    _assert_unbound(source, parsed.ast)


def test_resealed_truncated_recovered_program_range_stays_unbound() -> None:
    source = "var a = ;\n\nconst k = '" + _TOKEN + "';\n"
    parsed = parse_js(source)
    assert parsed.parser_used == "esprima" and parsed.ast is not None
    parsed.ast["range"] = [0, len(source) - 1]
    starts = _line_starts(source)
    row = bisect.bisect_right(starts, len(source) - 1) - 1
    parsed.ast["loc"]["end"] = {"line": row + 1, "column": len(source) - 1 - starts[row]}
    attach_ast_source_coordinate_metadata(parsed.ast, source, "unicode_code_point")

    _assert_unbound(source, parsed.ast)


def test_resealed_foreign_chunk_statement_stays_unbound() -> None:
    source = "var a = ;\n\nconst k = '" + _TOKEN + "';"
    foreign = "var a = ;\n\nconst k = '" + _TOKEN[:-1] + "X';"
    parsed = parse_js(source)
    other = parse_js(foreign)
    assert parsed.ast is not None and other.ast is not None
    assert parsed.parser_used == other.parser_used == "esprima"
    parsed.ast["body"][-1] = copy.deepcopy(other.ast["body"][-1])
    _reseal(parsed.ast, source)

    _assert_unbound(source, parsed.ast)
