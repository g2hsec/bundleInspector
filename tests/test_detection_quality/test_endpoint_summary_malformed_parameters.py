"""Malformed-parameter boundaries for Endpoint callable-write summaries."""

from __future__ import annotations

import hashlib
from typing import Any, NamedTuple

import pytest

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.detectors.endpoints import EndpointDetector

_SummarySnapshot = tuple[tuple[str, ...], tuple[str, ...], bool, bool]
_EMPTY_SUMMARY: _SummarySnapshot = ((), (), False, False)
_CB_WRITE_SUMMARY: _SummarySnapshot = (("cb",), (), False, False)


class _Case(NamedTuple):
    case_id: str
    source: str
    expected: _SummarySnapshot
    malformed_kind: str | None = None
    malformed_index: int | None = None


_MALFORMED_CASES = (
    _Case(
        "malformed-param-first-none",
        'function malformed_first_none(bad, cb){void "first-none";arguments[1]=()=>{}}',
        _EMPTY_SUMMARY,
        "none",
        0,
    ),
    _Case(
        "malformed-param-first-integer",
        'function malformed_first_integer(bad, cb){void "first-integer";arguments[1]=()=>{}}',
        _EMPTY_SUMMARY,
        "integer",
        0,
    ),
    _Case(
        "malformed-param-first-empty-string",
        'function malformed_first_empty(bad, cb){void "first-empty";arguments[1]=()=>{}}',
        _EMPTY_SUMMARY,
        "empty-string",
        0,
    ),
    _Case(
        "malformed-param-first-list",
        'function malformed_first_list(bad, cb){void "first-list";arguments[1]=()=>{}}',
        _EMPTY_SUMMARY,
        "list",
        0,
    ),
    _Case(
        "malformed-param-first-dict",
        'function malformed_first_dict(bad, cb){void "first-dict";arguments[1]=()=>{}}',
        _EMPTY_SUMMARY,
        "dict",
        0,
    ),
    _Case(
        "malformed-param-last-none",
        'function malformed_last_none(cb, bad){void "last-none";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
        "none",
        1,
    ),
    _Case(
        "malformed-param-last-integer",
        'function malformed_last_integer(cb, bad){void "last-integer";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
        "integer",
        1,
    ),
    _Case(
        "malformed-param-last-empty-string",
        'function malformed_last_empty(cb, bad){void "last-empty";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
        "empty-string",
        1,
    ),
    _Case(
        "malformed-param-last-list",
        'function malformed_last_list(cb, bad){void "last-list";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
        "list",
        1,
    ),
    _Case(
        "malformed-param-last-dict",
        'function malformed_last_dict(cb, bad){void "last-dict";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
        "dict",
        1,
    ),
)

_CONTROL_CASES = (
    _Case(
        "control-ordinary-identifier-maps",
        'function ordinary(cb){void "ordinary";arguments[0]=()=>{}}',
        _CB_WRITE_SUMMARY,
    ),
    _Case(
        "control-sloppy-duplicate-first-unmapped",
        'function duplicate_first(cb,cb){void "duplicate-first";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
    ),
    _Case(
        "control-sloppy-duplicate-last-maps",
        'function duplicate_last(cb,cb){void "duplicate-last";arguments[1]=()=>{}}',
        _CB_WRITE_SUMMARY,
    ),
    _Case(
        "control-strict-identifier-unmapped",
        'function strict_identifier(cb){"use strict";void "strict";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
    ),
    _Case(
        "control-default-parameter-unmapped",
        'function default_parameter(cb=()=>{}){void "default";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
    ),
    _Case(
        "control-rest-parameter-unmapped",
        'function rest_parameter(...cb){void "rest";arguments[0]=()=>{}}',
        _EMPTY_SUMMARY,
    ),
    _Case(
        "control-destructuring-parameter-unmapped",
        'function destructuring_parameter([cb]){void "destructure";arguments[0]=()=>{}}',
        # Parameter iteration can invoke arbitrary code before the unmapped
        # arguments write. It has no definite named write, but remains partial.
        ((), (), True, True),
    ),
)

_ALL_CASES = (*_MALFORMED_CASES, *_CONTROL_CASES)


def _malformed_name(kind: str) -> object:
    if kind == "none":
        return None
    if kind == "integer":
        return 7
    if kind == "empty-string":
        return ""
    if kind == "list":
        return ["invalid"]
    if kind == "dict":
        return {"invalid": True}
    raise AssertionError(f"unknown malformed-name kind: {kind}")


def _function_node(case: _Case) -> dict[str, Any]:
    parsed = parse_js(case.source)
    assert parsed.success
    assert not parsed.partial
    assert isinstance(parsed.ast, dict)
    statements = parsed.ast.get("body")
    assert isinstance(statements, list) and len(statements) == 1
    function_node = statements[0]
    assert isinstance(function_node, dict)
    assert function_node.get("type") == "FunctionDeclaration"

    if case.malformed_kind is not None:
        parameters = function_node.get("params")
        assert isinstance(parameters, list) and len(parameters) == 2
        assert case.malformed_index in {0, 1}
        malformed_parameter = parameters[case.malformed_index]
        assert isinstance(malformed_parameter, dict)
        assert malformed_parameter.get("type") == "Identifier"
        malformed_parameter["name"] = _malformed_name(case.malformed_kind)

    return function_node


def _summary_snapshot(case: _Case) -> _SummarySnapshot:
    detector = EndpointDetector()
    flow: dict[str, Any] = {}
    summary = detector._flow_callable_write_summary(_function_node(case), flow)
    return (
        tuple(sorted(summary.parameter_writes)),
        tuple(sorted(summary.free_writes)),
        summary.unknown_parameter_write,
        summary.unknown_free_write,
    )


def _summary_outcome(case: _Case) -> tuple[str, object]:
    try:
        return "ok", _summary_snapshot(case)
    except Exception as exc:
        return "error", (type(exc).__name__, str(exc))


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _MALFORMED_CASES],
)
def test_malformed_identifier_disables_all_mapped_arguments(case: _Case) -> None:
    try:
        snapshot = _summary_snapshot(case)
    except Exception as exc:
        pytest.fail(
            f"{case.case_id} raised {type(exc).__name__}: {exc}",
            pytrace=False,
        )

    assert snapshot == _EMPTY_SUMMARY


@pytest.mark.parametrize(
    "case",
    [pytest.param(case, id=case.case_id) for case in _CONTROL_CASES],
)
def test_valid_parameter_mapping_controls(case: _Case) -> None:
    assert _summary_snapshot(case) == case.expected


def test_parameter_matrix_has_unique_ids_and_sources() -> None:
    case_ids = [case.case_id for case in _ALL_CASES]
    sources = [case.source for case in _ALL_CASES]
    source_hashes = [hashlib.sha256(source.encode("utf-8")).hexdigest() for source in sources]
    malformed_coordinates = {
        (case.malformed_kind, case.malformed_index) for case in _MALFORMED_CASES
    }

    assert len(_MALFORMED_CASES) == 10
    assert len(_CONTROL_CASES) == 7
    assert len(case_ids) == len(set(case_ids)) == 17
    assert len(sources) == len(set(sources)) == 17
    assert len(source_hashes) == len(set(source_hashes)) == 17
    assert malformed_coordinates == {
        (kind, index)
        for kind in ("none", "integer", "empty-string", "list", "dict")
        for index in (0, 1)
    }


def test_parameter_matrix_is_order_and_repeat_deterministic() -> None:
    expected = {case.case_id: ("ok", case.expected) for case in _ALL_CASES}
    forward = {case.case_id: _summary_outcome(case) for case in _ALL_CASES}
    reverse = {case.case_id: _summary_outcome(case) for case in reversed(_ALL_CASES)}
    repeated = {case.case_id: _summary_outcome(case) for case in _ALL_CASES}

    assert forward == reverse == repeated == expected
