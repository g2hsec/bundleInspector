"""Array slot replacement preserves occurrence identity and all raw-use paths."""

from __future__ import annotations

import pytest

from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run

_FIRST = "L2FwaS9hZG1pbi1leHBvcnQ="
_SECOND = "L2FwaS9vdGhlcg=="
_PREFIX = f'const args=["{_FIRST}"],invoke=atob.apply;const decode=invoke.bind(atob,null,args);'
_CASES = {
    "alias-write": (
        f'const args=["{_FIRST}"],alias=args,invoke=atob.apply;'
        f'const decode=invoke.bind(atob,null,args);alias[0]="{_SECOND}";fetch(decode());',
        ("/api/other",), (_FIRST,),
    ),
    "parameter-write": (
        _PREFIX + f'function write(a){{a[0]="{_SECOND}"}}write(args);fetch(decode());',
        ("/api/other",), (_FIRST,),
    ),
    "post-consumption-write": (
        _PREFIX + f'fetch(decode());args[0]="{_SECOND}";',
        ("/api/admin-export",), (_SECOND,),
    ),
    "two-epochs": (
        _PREFIX + f'fetch(decode());args[0]="{_SECOND}";fetch(decode());',
        ("/api/admin-export", "/api/other"), (),
    ),
    "raw-before": (_PREFIX + 'void args[0];fetch(decode());', ("/api/admin-export",), (_FIRST,)),
    "raw-after": (_PREFIX + 'fetch(decode());void args[0];', ("/api/admin-export",), (_FIRST,)),
    "raw-alias-after": (
        _PREFIX + 'const alias=args;fetch(decode());void alias[0];',
        ("/api/admin-export",), (_FIRST,),
    ),
    "raw-write-result": (
        _PREFIX + f'const raw=(args[0]="{_SECOND}");void raw;fetch(decode());',
        ("/api/other",), (_FIRST, _SECOND),
    ),
    "raw-parameter-read": (
        _PREFIX + f'function write(a){{a[0]="{_SECOND}";void a[0]}}write(args);fetch(decode());',
        ("/api/other",), (_FIRST, _SECOND),
    ),
    "reflect-set": (
        _PREFIX + f'Reflect.set(args,0,"{_SECOND}");fetch(decode());',
        ("/api/other",), (_FIRST,),
    ),
    "object-assign": (
        _PREFIX + f'Object.assign(args,{{0:"{_SECOND}"}});fetch(decode());',
        ("/api/other",), (_FIRST,),
    ),
    "define-property": (
        _PREFIX + f'Object.defineProperty(args,"0",{{value:"{_SECOND}"}});fetch(decode());',
        ("/api/other",), (_FIRST,),
    ),
}


@pytest.mark.parametrize("source,endpoints,raw", _CASES.values(), ids=_CASES)
@pytest.mark.parametrize("reverse", [False, True])
def test_vector_write_occurrences(source: str, endpoints: tuple[str, ...], raw: tuple[str, ...], reverse: bool) -> None:
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    assert tuple(row.extracted_value for row in findings if row.value_type == "api_endpoint") == endpoints
    assert sorted(row.extracted_value for row in findings if row.value_type == "potential_secret") == sorted(raw)


_UNPROVED_WRITES = {
    "custom-intrinsic": (
        'const original=Object.assign;Object.assign=function(t,s){void s[0];return original(t,s)};'
        + _PREFIX + f'Object.assign(args,{{0:"{_SECOND}"}});fetch(decode());'
    ),
    "opaque-prefix": _PREFIX + f'opaque();Object.assign(args,{{0:"{_SECOND}"}});fetch(decode());',
    "ambient-prefix": _PREFIX + f'void globalThis.prepare;Reflect.set(args,0,"{_SECOND}");fetch(decode());',
    "shadowed-intrinsic": (
        'const Object={assign(t,s){void s[0];t[0]=s[0]}};'
        + _PREFIX + f'Object.assign(args,{{0:"{_SECOND}"}});fetch(decode());'
    ),
    "descriptor-getter": (
        _PREFIX + f'Object.defineProperty(args,"0",{{get(){{return "{_SECOND}"}}}});fetch(decode());'
    ),
    "returned-receiver": (
        _PREFIX + f'const escaped=Object.assign(args,{{0:"{_SECOND}"}});void escaped[0];fetch(decode());'
    ),
}


@pytest.mark.parametrize("source", _UNPROVED_WRITES.values(), ids=_UNPROVED_WRITES)
@pytest.mark.parametrize("reverse", [False, True])
def test_unproved_or_raw_vector_writes_keep_the_exact_source_occurrence(source: str, reverse: bool) -> None:
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    second = [row for row in findings if row.value_type == "potential_secret" and row.extracted_value == _SECOND]
    assert len(second) == 1
