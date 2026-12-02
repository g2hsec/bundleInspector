"""Assigned helpers should receive known arguments before dormant fallback."""

from __future__ import annotations

import pytest

from tests.test_rules.test_endpoint_closure_execution import _analyze

_BODY = 'fetch(url, {method: "PATCH", headers: {"X-Assigned": "yes"}})'
_FUNCTIONS = (
    f"url => {_BODY}",
    f"function(url) {{ return {_BODY}; }}",
    f"function named(url) {{ return {_BODY}; }}",
)


def _assert_exact_requests(source: str, expected: set[str]) -> None:
    findings, context, _ = _analyze(source)
    assert len(findings) == len(expected)
    assert {finding.extracted_value for finding in findings} == expected
    for finding in findings:
        assert finding.value_type == "api_endpoint"
        assert finding.confidence.value == "high"
        assert finding.metadata["request_contract"] == {
            "method": "PATCH",
            "url": finding.extracted_value,
            "headers": {"X-Assigned": "yes"},
            "auth": None,
            "query_params": {},
            "body": {"kind": "none", "shape": {}, "raw_preview": None},
            "content_type": None,
            "confidence": "high",
            "notes": [],
        }
    assert not context.metadata.get("analysis_incomplete")


@pytest.mark.parametrize("kind", ("let", "var"))
@pytest.mark.parametrize("function", _FUNCTIONS)
@pytest.mark.parametrize("entry_first", (False, True))
@pytest.mark.parametrize("invoked", (False, True))
def test_assigned_helper_is_not_visited_without_arguments_before_its_caller(
    kind: str, function: str, entry_first: bool, invoked: bool
) -> None:
    entry = 'function zEntry() { send("/api/assigned"); }'
    assignment = f"{kind} send; send = {function};"
    source = entry + assignment if entry_first else assignment + entry
    if invoked:
        source += "zEntry();"
    _assert_exact_requests(source, {"/api/assigned"})


@pytest.mark.parametrize("exported", (False, True))
def test_assigned_helper_alias_keeps_the_same_invocation_identity(exported: bool) -> None:
    source = (
        ('export ' if exported else '')
        + 'function entry(){ alias("/api/alias"); }'
        + f"let send; send = {_FUNCTIONS[0]}; const alias = send;"
    )
    _assert_exact_requests(source, {"/api/alias"})


@pytest.mark.parametrize("reverse", (False, True))
def test_multiple_dormant_callers_keep_distinct_concrete_arguments(reverse: bool) -> None:
    entries = [
        'function aEntry(){ send("/api/first"); }',
        'function zEntry(){ send("/api/second"); }',
    ]
    if reverse:
        entries.reverse()
    _assert_exact_requests(
        f"let send; send = {_FUNCTIONS[0]};" + "".join(entries),
        {"/api/first", "/api/second"},
    )


@pytest.mark.parametrize(
    "source",
    (
        'function entry(){box.send("/api/assigned")} '
        + f"const box = {{send: {_FUNCTIONS[0]}}};",
        'function entry(){box.send("/api/assigned")} '
        + f"const box = {{send(url){{ return {_BODY}; }}}};",
        'function entry(){box.send("/api/assigned")} '
        + f"const box = {{}}; box.send = {_FUNCTIONS[0]};",
        f"class Client {{ static send(url){{ return {_BODY}; }} }}"
        + 'function entry(){Client.send("/api/assigned")}',
        'const entry = () => send("/api/assigned"); '
        + f"let send; send = {_FUNCTIONS[0]};",
    ),
    ids=("object-arrow", "object-method", "assigned-member", "class-static", "named-arrow"),
)
def test_other_inline_identities_wait_for_named_callers(source: str) -> None:
    _assert_exact_requests(source, {"/api/assigned"})


@pytest.mark.parametrize("function", _FUNCTIONS)
def test_uninvoked_assigned_helper_still_has_dynamic_fallback(function: str) -> None:
    findings, _, _ = _analyze(f"let send; send = {function};")
    assert len(findings) == 1
    assert findings[0].value_type == "api_endpoint"
    assert findings[0].extracted_value == "${dynamic}"
    assert findings[0].metadata["request_contract"]["headers"] == {"X-Assigned": "yes"}


@pytest.mark.parametrize("unknown_first", (False, True))
def test_real_unknown_invocation_is_not_removed_by_a_concrete_invocation(
    unknown_first: bool,
) -> None:
    calls = ['send(externalUrl);', 'send("/api/known");']
    if not unknown_first:
        calls.reverse()
    findings, _, _ = _analyze(f"let send; send = {_FUNCTIONS[0]};" + "".join(calls))
    assert {finding.extracted_value for finding in findings} == {"${dynamic}", "/api/known"}
    assert all(finding.value_type == "api_endpoint" for finding in findings)


def test_unused_assigned_sibling_is_not_suppressed_by_an_invoked_helper() -> None:
    findings, _, _ = _analyze(
        'function entry(){ send("/api/known"); }'
        + f"let send; send = {_FUNCTIONS[0]};"
        + 'let unused; unused = url => fetch(url, {method: "DELETE"});'
    )
    assert len(findings) == 2
    observed = {
        (finding.extracted_value, finding.metadata["request_contract"]["method"])
        for finding in findings
    }
    assert observed == {("/api/known", "PATCH"), ("${dynamic}", "DELETE")}
