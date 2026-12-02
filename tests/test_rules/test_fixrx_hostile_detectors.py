"""FIX-RX: every registered detector is total over hostile target-controlled input.

A single exception inside a detector drops ALL of that detector's findings for the file (the engine
contains it as `rule_execution_error`); an exception in parsing or post-processing drops every
finding of the file. Each hostile value is embedded in every context of the corpus (`CONTEXTS`),
next to anchors that must survive: the GitHub token (secret), `fetch("/api/v1/users")` (endpoint,
any evidence lane - degradation is allowed, erasure is not) and `innerHTML = location.hash` (sink).
Both parse paths run: the unhinted legacy path (inline / extension-less scripts) and the hinted
structural path (`.js` assets).

Recorded BEFORE FIX-RX (workspace snapshot, `wp/FIX-RX_REPORT.md` has the per-case table):
regex-grammar values -> secret-detector OverflowError / ValueError (FutureWarning under -W error);
lone/escaped surrogates in a secret value -> context filter UnicodeEncodeError (every finding of
the file lost, legacy path); 5,000-digit numeric literals -> parse ValueError (file lost);
`1e999` -> `coordinate_ast_structure_invalid` (endpoint/secret/flag/route/sink/taint silent);
5,000-digit chunk-map key -> chunk-analyzer ValueError.
"""

from __future__ import annotations

import warnings

import pytest

from tests.fixtures.fixrx_hostile_corpus import (
    ANCHOR_SOURCE,
    BUILTIN_RULE_IDS,
    COMPLETE_PARSE_ANCHORS,
    ENDPOINT,
    HOSTILE_VALUES,
    LARGE_HOSTILE_VALUES,
    RAW_STATEMENTS,
    SECRET,
    SINK,
    Analysis,
    analyze,
    embed,
    new_engine,
)

# Generous: an ordinary run takes well under a second; the bound only catches unbounded work.
_MAX_SECONDS_PER_FILE = 60.0
_MAX_SECONDS_PER_LARGE_FILE = 180.0

_MODES = [pytest.param(False, id="legacy"), pytest.param(True, id="structural")]


@pytest.fixture(scope="module")
def engine():
    return new_engine()


def _assert_total(result: Analysis) -> None:
    assert result.error is None, f"analysis raised {type(result.error).__name__}: {result.error}"
    assert [(event.get("rule_id"), event.get("error_type")) for event in result.rule_errors] == []
    assert not any(event.get("reason") == "context_filter_failed" for event in result.events)


def _assert_degraded_anchors(result: Analysis) -> None:
    found = result.found
    assert ("secret-detector", "github_pat", SECRET) in found
    assert result.endpoint_present(ENDPOINT)
    assert ("sink-detector", "dom_html_sink", SINK) in found


def test_registered_builtin_detectors_are_the_corpus_targets(engine) -> None:
    assert {rule.id for rule in engine.rules} >= BUILTIN_RULE_IDS


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize("name", sorted(HOSTILE_VALUES))
def test_hostile_value_in_every_context_keeps_every_detector_total(engine, name, hinted) -> None:
    source = embed(HOSTILE_VALUES[name])

    # `re` warns (FutureWarning) while compiling set-operation shapes; under `-W error` that used to
    # abort the secret detector, so the matrix runs with the warning escalated.
    with warnings.catch_warnings():
        warnings.simplefilter("error", FutureWarning)
        result = analyze(source, hinted=hinted, engine=engine)

    _assert_total(result)
    _assert_degraded_anchors(result)
    if result.parse is not None and not result.parse.partial:
        assert COMPLETE_PARSE_ANCHORS <= result.found
    assert result.seconds < _MAX_SECONDS_PER_FILE


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize("name", sorted(LARGE_HOSTILE_VALUES))
def test_large_hostile_value_keeps_every_detector_total(engine, name, hinted) -> None:
    value, context = LARGE_HOSTILE_VALUES[name]
    source = embed(value, (context,))

    result = analyze(source, hinted=hinted, engine=engine)

    _assert_total(result)
    _assert_degraded_anchors(result)
    assert result.seconds < _MAX_SECONDS_PER_LARGE_FILE


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize("name", sorted(RAW_STATEMENTS))
def test_hostile_statement_keeps_every_detector_total(engine, name, hinted) -> None:
    statement = RAW_STATEMENTS[name]
    source = ANCHOR_SOURCE + statement.source + "\n"

    result = analyze(source, hinted=hinted, engine=engine)

    _assert_total(result)
    _assert_degraded_anchors(result)
    if statement.complete:
        assert result.parse is not None and not result.parse.partial, result.parse.errors
        assert COMPLETE_PARSE_ANCHORS <= result.found
        assert not any(
            event.get("reason") == "coordinate_ast_structure_invalid" for event in result.events
        )
    assert result.seconds < _MAX_SECONDS_PER_FILE


@pytest.mark.parametrize("hinted", _MODES)
def test_confirmed_regexp_grammar_defect_keeps_the_secret(engine, hinted) -> None:
    # The coordinator's repro: before FIX-RX only `api_endpoint` survived and the incomplete list
    # was exactly [("rule_engine", "rule_execution_error")].
    source = (
        'var pattern = "a{4294967296}+";\n'
        f'var key = "{SECRET}";\n'
        f'fetch("{ENDPOINT}");\n'
    )

    result = analyze(source, hinted=hinted, engine=engine)

    _assert_total(result)
    assert ("secret-detector", "github_pat", SECRET) in result.found
    assert ("endpoint-detector", "api_endpoint", ENDPOINT) in result.found
