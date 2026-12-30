"""Reading a script's text alone when its syntax tree does not fit (F10-f)."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.parse_cache_runtime import CachedWorkerParser
from bundleInspector.parser import text_mode
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.storage.models import JSAsset

_MIB = 1024 * 1024
_SOURCE = (
    'const a = "https://api.example.test/v1/users"; // "in a comment"\n'
    "fetch('/v1/orders?id=' + a); const t = `/v2/${a}/x`; const r = /\"quoted\"/;\n"
)


@pytest.fixture(autouse=True)
def _no_limit_afterwards():
    yield
    text_mode.set_process_memory_limit(None)


def _literals(result):
    return [node["expression"]["value"] for node in result.ast["body"]]


def test_the_literals_are_read_and_the_reason_is_recorded():
    parser = JSParser()
    with text_mode.text_only_analysis(text_mode.MEMORY_LIMIT):
        assert text_mode.active_text_analysis() == "memory_limit"
        result = parser.parse(_SOURCE)
    assert text_mode.active_text_analysis() is None
    assert _literals(result) == ["https://api.example.test/v1/users", "/v1/orders?id="]
    assert (result.success, result.partial, result.parser_used) == (True, True, "regex")
    assert result.errors[0] == "Analyzed as text only (memory_limit) - structural AST unavailable"
    assert text_mode.recorded_text_analysis(result.ast) == "memory_limit"
    # The same parser reads the next source normally.
    full = parser.parse(_SOURCE)
    assert not full.partial and text_mode.recorded_text_analysis(full.ast) is None


def test_a_language_hint_does_not_bring_the_tree_back():
    with text_mode.text_only_analysis(text_mode.TIME_LIMIT):
        result = JSParser().parse("const a: string = 'x';", language_hint="typescript")
    assert text_mode.recorded_text_analysis(result.ast) == "time_limit" and _literals(result) == ["x"]


def test_an_unknown_reason_is_refused_and_never_read_back():
    with pytest.raises(ValueError, match="text_analysis_reason_invalid"), text_mode.text_only_analysis("other"):
        pass
    for tree in (None, {}, {"parse_completeness": {"text_analysis": "other"}}, {"parse_completeness": 1}):
        assert text_mode.recorded_text_analysis(tree) is None


def test_partial_results_can_be_switched_off():
    with text_mode.text_only_analysis(text_mode.WORKER_LOST):
        result = JSParser(partial_on_error=False).parse(_SOURCE)
    assert (result.success, result.ast, result.completeness) == (False, None, "failed")
    assert result.errors == ["Not parsed (worker_lost)"]


def test_the_estimate_counts_punctuators_outside_of_strings():
    literals = JSParser()._scan_js_literals
    code, data = "a.b(c);" * 5_000, '"' + "a.b(c);" * 5_000 + '";'
    # Without a limit every source fits.
    assert not text_mode.exceeds_process_memory(code, literals)
    # 5,000 times 4 punctuators at 4,500 bytes: 86 MiB on top of the 64 MiB of the process.
    text_mode.set_process_memory_limit(128 * _MIB)
    assert text_mode.exceeds_process_memory(code, literals)
    assert not text_mode.exceeds_process_memory(data, literals)
    text_mode.set_process_memory_limit(160 * _MIB)
    assert not text_mode.exceeds_process_memory(code, literals)


def test_the_estimate_scans_a_source_once_and_a_small_one_never():
    scans = []

    def literals(source):
        scans.append(len(source))
        return []

    source = "f();" * 20_000
    text_mode.set_process_memory_limit(65 * _MIB)
    assert text_mode.exceeds_process_memory(source, literals) and text_mode.exceeds_process_memory(source, literals)
    assert scans == [len(source)]
    assert not text_mode.exceeds_process_memory("f();" * 10, literals)
    assert scans == [len(source)]
    # Another limit asks again.
    text_mode.set_process_memory_limit(1024 * _MIB)
    assert not text_mode.exceeds_process_memory(source, literals)


def test_a_source_that_cannot_fit_is_read_as_text_at_once():
    text_mode.set_process_memory_limit(65 * _MIB)
    result = JSParser().parse('f("/v1/a");' * 5_000)
    assert text_mode.recorded_text_analysis(result.ast) == "input_size"
    small = JSParser().parse('f("/v1/a");')
    assert text_mode.recorded_text_analysis(small.ast) is None and not small.partial


def test_the_second_half_of_the_limit_is_kept_for_new_values(monkeypatch):
    monkeypatch.setattr(JSParser, "MAX_TEXT_ANALYSIS_STRINGS", 6)
    source = "f('a','a','a','a','b','b','c','d','e');"
    with text_mode.text_only_analysis(text_mode.MEMORY_LIMIT):
        result = JSParser().parse(source)
    assert _literals(result) == ["a", "a", "a", "b", "c", "d"]
    assert result.truncation_reasons == ("'-literal count cap 6", "repeated literals after 3")


def test_the_limit_of_a_text_analysis_is_one_for_all_quotes(monkeypatch):
    monkeypatch.setattr(JSParser, "MAX_TEXT_ANALYSIS_STRINGS", 3)
    with text_mode.text_only_analysis(text_mode.MEMORY_LIMIT):
        assert _literals(JSParser().parse("f('a',\"b\",`c`,'d',\"e\");")) == ["a", "b", "c"]


def test_a_cached_full_tree_never_answers_a_text_analysis():
    calls = []

    class Parser:
        def text_analysis_reason(self, source):
            return text_mode.active_text_analysis()

        def parse(self, source, **options):
            calls.append(source)
            return "parsed"

    config = SimpleNamespace(performance=SimpleNamespace(parse_cache_enabled=True))
    parser = object.__new__(CachedWorkerParser)
    parser._parser, parser._config, parser._binding = Parser(), config, ("a" * 64, "b" * 64)
    parser._cache = None  # any use of the cache would fail
    with text_mode.text_only_analysis(text_mode.MEMORY_LIMIT):
        assert parser.parse("x") == "parsed"
    assert calls == ["x"]


def _analyze(source, reason=None):
    content = source.encode()
    asset = JSAsset(
        url="https://example.test/app.js", content=content, size=len(content),
        content_hash=hashlib.sha256(content).hexdigest(), is_first_party=True,
    )
    events: list[dict] = []
    analyzer = _build_analyzer(Config(), None)
    if reason is None:
        return analyzer.analyze_asset_standalone(asset, None, None, events), events
    with text_mode.text_only_analysis(reason):
        return analyzer.analyze_asset_standalone(asset, None, None, events), events


def test_text_analysis_reports_values_and_says_what_it_was():
    token = "ghp_" + "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz1A2"
    source = (
        f'const token = "{token}"; fetch("/api/v1/orders", {{method: "POST"}});\n'
        'const host = "https://internal-admin.example-corp.test/panel";\n'
    )
    full, full_events = _analyze(source)
    text, events = _analyze(source, text_mode.MEMORY_LIMIT)
    assert not [event for event in full_events if event["component"] == "text_analysis"]
    assert {finding.value_type for finding in full} >= {"api_endpoint"}
    # Without the calls a path is not a request that the page makes.
    assert "api_endpoint" not in {finding.value_type for finding in text}
    assert token in {finding.extracted_value for finding in text}
    [event] = [event for event in events if event["component"] == "text_analysis"]
    assert event == {
        "component": "text_analysis", "phase": "parse", "reason": "memory_limit",
        "partial_results": True, "coverage_preserved": False,
    }
