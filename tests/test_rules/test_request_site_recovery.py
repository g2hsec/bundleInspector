"""F02-4 (§9.2, §9.3): the recovery lane for request sites the provenance walk left unvisited."""

from __future__ import annotations

import pytest

from bundleInspector.rules import request_sites, source_syntax
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import ASSUMED_TAG, analyze, candidates, events

_USER_EXAMPLE = (
    'const ue="https://api.example.com/v1",Ge="group-7";\n'
    'const Ee=async(l,i)=>{const I=await fetch("".concat(ue,"/lan001A05"),{method:"POST",'
    'headers:{"Content-Type":"application/json","Group-Seq":Ge},body:l,signal:i});return I.json()};\n'
    'const Oe=async e=>{const A={page:1,size:2,prompt_title:[e]},t=await fetch("".concat(ue,"/prompt001A03"),'
    '{method:"POST",headers:{"Content-Type":"application/json","Group-Seq":Ge},body:JSON.stringify(A)});'
    "return t.json()};\nexport{Ee,Oe};\n"
)


@pytest.fixture
def index_off_and_walk_exhausted(monkeypatch: pytest.MonkeyPatch) -> None:
    """No syntax index, and a provenance walk that stops before it reaches any request."""

    def unavailable(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr(source_syntax, "syntax_index", unavailable)
    monkeypatch.setattr(request_sites, "syntax_index", unavailable)
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 10)


def _rows(results):
    return [item for item in results if item.value_type == "api_endpoint"]


def _unpublished(context):
    return [event for event in events(context) if event["reason"] == "request_sites_unpublished"]


@pytest.mark.usefixtures("index_off_and_walk_exhausted")
def test_unvisited_user_calls_are_recovered_as_assumed_rows() -> None:
    results, context = analyze(_USER_EXAMPLE)

    rows = _rows(results)
    assert sorted(item.extracted_value for item in rows) == [
        "https://api.example.com/v1/lan001A05", "https://api.example.com/v1/prompt001A03",
    ]
    for row in rows:
        assert ASSUMED_TAG in row.tags
        assert row.confidence == Confidence.MEDIUM
        assert row.metadata["method"] == "POST"
        # Without an index the `.concat` it computed may be replaced in this file: both named.
        assert row.metadata["analysis_assumptions"] == ["request_site_unverified", "string_builtins_preserved"]
        assert row.metadata["request_contract"]["headers"]["Content-Type"] == "application/json"
    assert _unpublished(context) == []


@pytest.mark.usefixtures("index_off_and_walk_exhausted")
def test_local_resolver_failure_leaves_an_unverified_candidate() -> None:
    source = 'function u(){return location.hash.slice(1)}fetch(u(),{method:"POST"});' + _USER_EXAMPLE
    results, context = analyze(source)

    # The argument is a function's return value: the local resolver does not follow it.
    assert candidates(results) == [("${dynamic}", "POST", "fetch")]
    (candidate,) = [item for item in results if item.value_type == "request_site_candidate"]
    assert candidate.confidence == Confidence.LOW
    assert candidate.metadata["projection_assumptions"] == ["request_site_unverified"]
    assert len(_rows(results)) == 2
    assert _unpublished(context) == []


@pytest.mark.usefixtures("index_off_and_walk_exhausted")
def test_recovery_bound_records_the_unpublished_sites(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(EndpointDetector, "_MAX_RECOVERY_SITES", 1)
    results, context = analyze(_USER_EXAMPLE)

    assert [row.extracted_value for row in _rows(results)] == ["https://api.example.com/v1/lan001A05"]
    reasons = [(event["phase"], event["reason"], event["limit"]) for event in events(context)
               if event["component"] == "endpoint_detector" and event["phase"] == "request_site_recovery"]
    assert ("request_site_recovery", "request_site_recovery_budget_exhausted", 1) in reasons
    (unpublished,) = _unpublished(context)
    assert unpublished["affected_count"] == 1
    assert unpublished["sample_locations"] == [{"line": 3, "column": 68}]
    assert unpublished["partial_results"] is True and "coverage_preserved" not in unpublished


@pytest.mark.usefixtures("index_off_and_walk_exhausted")
def test_per_site_bound_leaves_a_large_target_unpublished(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(EndpointDetector, "_MAX_RECOVERY_UNITS_PER_SITE", 3)
    results, context = analyze(_USER_EXAMPLE)

    assert _rows(results) == []
    (unpublished,) = _unpublished(context)
    assert unpublished["affected_count"] == 2
    assert unpublished["sample_locations"] == [{"line": 2, "column": 36}, {"line": 3, "column": 68}]
    assert any(
        event["reason"] == "request_site_recovery_budget_exhausted" and event["limit"] == 3
        for event in events(context)
    )


def test_unpublished_sample_is_bounded() -> None:
    detector = EndpointDetector()
    results, context = analyze("window.boot=1;")
    detector._analysis_context = context
    detector._record_unpublished_sites([(1, column) for column in range(40)], {(1, 0)})
    (unpublished,) = _unpublished(context)
    assert unpublished["affected_count"] == 39
    assert unpublished["sample_locations"] == [{"line": 1, "column": column} for column in range(1, 17)]
    assert results == []


def test_network_call_argument_is_a_path_clue_without_api_shape() -> None:
    # `$` may be any object here: its call argument stays a clue, not a request.
    results, _ = analyze('function load($,d){return $.post("service/extdirect",d)}window.x=load;')
    (clue,) = [item for item in results if item.value_type == "api_path"]
    assert clue.extracted_value == "service/extdirect"
    assert clue.metadata["literal_context"] == "network_call_argument"
    # The same text anywhere else is not a request path.
    other, _ = analyze('window.x="service/extdirect";')
    assert not [item for item in other if item.value_type == "api_path"]


def test_documentation_word_far_away_on_the_same_line_keeps_the_url_clue() -> None:
    padding = "".join(f"var a{index}=1;" for index in range(40))
    far, _ = analyze(
        'window.cfg={api:"https://api.acme-corp.com/v1/data"};' + padding + "Sentry.init({tracesSampleRate:0.1});"
    )
    assert [item.extracted_value for item in far if item.value_type == "full_url"] == [
        "https://api.acme-corp.com/v1/data",
    ]
    # Within the window the word still marks documentation context.
    near, _ = analyze('window.cfg={api:"https://api.acme-corp.com/v1/data"};Sentry.init({tracesSampleRate:0.1});')
    assert not [item for item in near if item.value_type == "full_url"]


@pytest.mark.usefixtures("index_off_and_walk_exhausted")
@pytest.mark.parametrize(
    "rebinding",
    ["for(p of xs);", "for(p in xs);", "try{}catch(p){fetch(p)}", "[p]=xs;"],
    ids=["for-of", "for-in", "catch", "destructuring"],
)
def test_recovery_reads_no_constant_the_file_rebinds(rebinding: str) -> None:
    results, _ = analyze('var p="/api/v1/fixed";' + rebinding + 'fetch(p,{method:"POST"});')

    # The name holds another value at some point: no row claims the literal as the target.
    assert not [item for item in _rows(results) if item.extracted_value == "/api/v1/fixed"]
    assert ("${dynamic}", "POST", "fetch") in candidates(results)
