"""Native integrity methods preserve a fresh carrier and its occurrence proof."""

from __future__ import annotations

import pytest

from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run

_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_DECODED = "/api/admin-export"


@pytest.mark.parametrize("method", ["freeze", "seal", "preventExtensions"])
@pytest.mark.parametrize("container,access", [("[{value}]", "[0]"), ("{url:{value}}", ".url")])
@pytest.mark.parametrize("reverse", [False, True])
def test_native_integrity_return_preserves_the_exact_public_occurrence(
    method: str, container: str, access: str, reverse: bool,
) -> None:
    value = f'atob("{_ENCODED}")'
    literal = container.replace("{value}", value)
    source = f'const carrier=Object.{method}({literal});fetch(carrier{access});'
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    assert [row.extracted_value for row in findings if row.value_type == "api_endpoint"] == [_DECODED]
    assert [row for row in findings if row.value_type == "potential_secret"] == []


@pytest.mark.parametrize("reverse", [False, True])
def test_failed_frozen_slot_write_keeps_the_consumed_origin(reverse: bool) -> None:
    source = f'const a=Object.freeze([atob("{_ENCODED}")]);a[0]="/safe";fetch(a[0]);'
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    assert [row.extracted_value for row in findings if row.value_type == "api_endpoint"] == [_DECODED]
    assert [row for row in findings if row.value_type == "potential_secret"] == []


_RAW_CARRIERS = {
    "raw-after": f'const raw="{_ENCODED}";const a=Object.freeze([atob(raw)]);fetch(a[0]);void raw;',
    "custom-method": (
        'const original=Object.freeze;Object.freeze=function(a){void a[0];return original(a)};'
        f'const a=Object.freeze([atob("{_ENCODED}")]);fetch(a[0]);'
    ),
    "shadowed-object": (
        'const Object={freeze(a){void a[0];return a}};'
        f'const a=Object.freeze([atob("{_ENCODED}")]);fetch(a[0]);'
    ),
    "ambient-before": f'void globalThis.prepare;const a=Object.freeze([atob("{_ENCODED}")]);fetch(a[0]);',
    "opaque-before": f'opaque();const a=Object.freeze([atob("{_ENCODED}")]);fetch(a[0]);',
    "earlier-declarator": (
        f'const before=opaque(),a=Object.freeze([atob("{_ENCODED}")]);fetch(a[0]);'
    ),
    "escaped-carrier": f'const a=Object.freeze(["{_ENCODED}"]);consume(a);fetch(atob(a[0]));',
    "extra-argument": f'const a=Object.freeze([atob("{_ENCODED}")],opaque());fetch(a[0]);',
}


@pytest.mark.parametrize("source", _RAW_CARRIERS.values(), ids=_RAW_CARRIERS)
@pytest.mark.parametrize("reverse", [False, True])
def test_unproved_or_raw_integrity_carriers_keep_the_source_occurrence(source: str, reverse: bool) -> None:
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    assert [row.extracted_value for row in findings if row.value_type == "potential_secret"] == [_ENCODED]
