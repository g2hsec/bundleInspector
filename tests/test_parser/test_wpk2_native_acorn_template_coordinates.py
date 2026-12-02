"""WP-K2: the opt-in acorn backend emits esprima's TemplateElement token spans.

ESTree (acorn) spans a TemplateElement over its raw text only and normalizes CR / CRLF in
``value.raw``; esprima and the structural backend span the whole template token including its
delimiters and keep the exact source text. Every consumer (IR builder template decoding,
public_config decoded spans) is written against the esprima shape, so before the adapter
normalized it ``build_ir`` rejected every non-empty template element of an acorn AST and the whole
file was lost on the native path.

The acorn outputs under ``tests/fixtures/wpk2_acorn`` were produced by the unmodified product
sidecar ``parser/acorn_parse.js`` (versions in ``provenance.json``); ``subprocess.run`` is replaced
by that recorded output, so these tests need neither Node.js nor acorn.
"""

from __future__ import annotations

import bisect
import copy
import json
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser import native_acorn
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import public_static_analysis
from bundleInspector.rules.engine import RuleEngine

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wpk2_acorn"
NAMES = ("s1_template_receiver", "crlf_astral_templates", "nested_tagged_templates")
LINE_TERMINATORS = ("\n", "\r", chr(0x2028), chr(0x2029))
_TOKEN = "ghp_" + "R8xQ2mZk7Lp4Wn9Tb3Vc6Yd1Fs5Hj0Ga2Ke8"
_ENDPOINT = "/api/v1/users"
_FILE_HASH = "wpk2-acorn-hash"
_URL = "https://cdn.example.test/static/js/main?v=1"


def _fixture_source(name: str) -> str:
    return (FIXTURES / f"{name}.js").read_bytes().decode("utf-8")


def _use_recorded_acorn(monkeypatch: pytest.MonkeyPatch, name: str) -> str:
    source = _fixture_source(name)
    stdout = (FIXTURES / f"{name}.acorn.json").read_bytes().decode("utf-8")

    def run(args: list[str], **_kwargs: Any) -> SimpleNamespace:
        with open(args[-1], encoding="utf-8", newline="") as handle:
            assert handle.read() == source
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(native_acorn, "native_parser_available", lambda: True)
    monkeypatch.setattr(native_acorn, "_node_executable", "node")
    monkeypatch.setattr(native_acorn.subprocess, "run", run)
    return source


def _iter_nodes(root: Any) -> Iterator[dict[str, Any]]:
    pending = [root]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, dict):
            if isinstance(current.get("type"), str):
                yield current
            pending.extend(
                value
                for key, value in current.items()
                if key not in {"loc", "range"} and isinstance(value, (dict, list))
            )


def _unit_index(source: str) -> list[int]:
    """Code point index of every UTF-16 code unit boundary (-1 inside an astral pair)."""
    index: list[int] = []
    for position, char in enumerate(source):
        index.append(position)
        if ord(char) > 0xFFFF:
            index.append(-1)
    index.append(len(source))
    return index


def _utf16_line_starts(source: str) -> list[int]:
    starts = [0]
    unit = 0
    position = 0
    while position < len(source):
        char = source[position]
        if char == "\r" and source[position + 1 : position + 2] == "\n":
            position += 2
            unit += 2
            starts.append(unit)
            continue
        position += 1
        unit += 2 if ord(char) > 0xFFFF else 1
        if char in LINE_TERMINATORS:
            starts.append(unit)
    return starts


def _template_tokens(ast: dict[str, Any], source: str, *, utf16: bool) -> list[tuple[str, str, str]]:
    index = _unit_index(source) if utf16 else list(range(len(source) + 1))
    tokens = []
    for node in _iter_nodes(ast):
        if node["type"] == "TemplateElement":
            start, end = node["range"]
            text = source[index[start] : index[end]]
            value = node["value"]
            tokens.append((text, value["raw"], value["cooked"]))
    return sorted(tokens)


@pytest.mark.parametrize("name", NAMES)
def test_acorn_template_elements_span_their_whole_token(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    source = _use_recorded_acorn(monkeypatch, name)

    parsed = JSParser().parse(source)

    assert parsed.parser_used == "acorn" and parsed.ast is not None
    index = _unit_index(source)
    line_starts = _utf16_line_starts(source)
    elements = [node for node in _iter_nodes(parsed.ast) if node["type"] == "TemplateElement"]
    assert elements
    for element in elements:
        start, end = element["range"]
        assert (element["start"], element["end"]) == (start, end)
        text = source[index[start] : index[end]]
        assert text[:1] in {"`", "}"}
        closing = "`" if element["tail"] else "${"
        assert text.endswith(closing)
        assert element["value"]["raw"] == text[1 : len(text) - len(closing)]
        for which, offset in (("start", start), ("end", end)):
            row = bisect.bisect_right(line_starts, offset) - 1
            assert element["loc"][which] == {"line": row + 1, "column": offset - line_starts[row]}


@pytest.mark.parametrize("name", NAMES)
def test_acorn_template_tokens_match_esprima_and_the_structural_backend(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    source = _use_recorded_acorn(monkeypatch, name)
    acorn_ast = JSParser().parse(source).ast
    esprima_result, error = JSParser()._parse_esprima_complete(source)
    structural = parse_js(source, language_hint="javascript")

    assert error == "" and esprima_result is not None and esprima_result.ast is not None
    assert structural.parser_used == "tree-sitter-javascript" and structural.ast is not None
    expected = _template_tokens(esprima_result.ast, source, utf16=False)
    assert _template_tokens(acorn_ast, source, utf16=True) == expected
    assert _template_tokens(structural.ast, source, utf16=False) == expected


@pytest.mark.parametrize("name", NAMES)
def test_acorn_ast_builds_binds_and_reports_like_the_structural_path(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    source = _use_recorded_acorn(monkeypatch, name)
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()

    def analyze(language_hint: Any) -> tuple[str, bool, set[tuple[str, str]], list[Any]]:
        parsed = parse_js(source, language_hint=language_hint)
        assert parsed.ast is not None
        binding_context = AnalysisContext(file_url=_URL, file_hash=_FILE_HASH, source_content=source)
        bound = public_static_analysis(
            build_ir(parsed.ast, _URL, _FILE_HASH), binding_context
        ).source_binding_valid
        context = AnalysisContext(file_url=_URL, file_hash=_FILE_HASH, source_content=source)
        findings = engine.analyze(build_ir(parsed.ast, _URL, _FILE_HASH), context)
        events = sorted(
            (event.get("component"), event.get("reason"))
            for event in context.metadata.get("analysis_incomplete", [])
            if isinstance(event, dict)
        )
        return (
            parsed.parser_used,
            bound,
            {(finding.value_type, finding.extracted_value) for finding in findings},
            events,
        )

    acorn = analyze(None)
    structural = analyze("javascript")

    assert acorn[0] == "acorn" and acorn[1] is True
    assert ("github_pat", _TOKEN) in acorn[2]
    assert any(value == _ENDPOINT for _value_type, value in acorn[2])
    assert acorn[2] == structural[2]
    assert acorn[3] == structural[3]


def test_resealed_acorn_template_column_shift_stays_unbound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _use_recorded_acorn(monkeypatch, "s1_template_receiver")
    parsed = JSParser().parse(source)
    assert parsed.parser_used == "acorn" and parsed.ast is not None
    element = next(node for node in _iter_nodes(parsed.ast) if node["type"] == "TemplateElement")
    element["loc"]["start"]["column"] += 1
    attach_ast_source_coordinate_metadata(parsed.ast, source, "utf16_code_unit")
    context = AnalysisContext(file_url=_URL, file_hash=_FILE_HASH, source_content=source)

    analysis = public_static_analysis(build_ir(parsed.ast, _URL, _FILE_HASH), context)

    assert analysis.source_binding_valid is False
    events = [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("phase") == "static_atob_authority"
    ]
    assert [event.get("reason") for event in events] == ["coordinate_ast_structure_invalid"]
    assert _TOKEN not in json.dumps(events, sort_keys=True)


def test_template_normalization_leaves_template_free_and_malformed_input_untouched() -> None:
    recorded = json.loads(
        (FIXTURES / "s1_template_receiver.acorn.json").read_bytes().decode("utf-8")
    )
    untouched = copy.deepcopy(recorded)
    native_acorn._esprima_template_elements(untouched, "var plain = 'no template literal';")
    assert untouched == recorded

    malformed = {
        "type": "Program",
        "body": [
            {
                "type": "TemplateLiteral",
                "quasis": [
                    {"type": "TemplateElement", "range": [1, "x"], "loc": {}},
                    {"type": "TemplateElement", "loc": {"start": {"line": 1, "column": 1}}},
                    "not a node",
                ],
            }
        ],
    }
    expected = copy.deepcopy(malformed)
    native_acorn._esprima_template_elements(malformed, "`x`\r")
    assert malformed == expected
