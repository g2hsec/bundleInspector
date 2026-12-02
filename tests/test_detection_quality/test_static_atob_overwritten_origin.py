"""A later decoder call cannot consume an earlier, overwritten occurrence."""

from __future__ import annotations

import pytest

from tests.test_detection_quality.test_semantic_occurrence_secret_suppression import _run

_ENCODED = 'L2FwaS9hZG1pbi1leHBvcnQ='
_DECODED = '/api/admin-export'

_OVERWRITTEN = {
    'object': f'const a={{value:"{_ENCODED}"}};a.value="safe";fetch(atob(a.value));',
    'array': f'const a=["{_ENCODED}"];a[0]="safe";fetch(atob(a[0]));',
    'object-alias': f'const a={{value:"{_ENCODED}"}},b=a;b.value="safe";fetch(atob(a.value));',
    'array-alias': f'const a=["{_ENCODED}"],b=a;b[0]="safe";fetch(atob(a[0]));',
    'nested': f'const a={{box:{{value:"{_ENCODED}"}}}};a.box.value="safe";fetch(atob(a.box.value));',
    'parameter-write': f'const a=["{_ENCODED}"];function write(v){{v[0]="safe"}}write(a);fetch(atob(a[0]));',
    'captured-write': f'const a=["{_ENCODED}"];function write(){{a[0]="safe"}}write();fetch(atob(a[0]));',
    'reflect-set': f'const a=["{_ENCODED}"];Reflect.set(a,0,"safe");fetch(atob(a[0]));',
    'define-property': f'const a=["{_ENCODED}"];Object.defineProperty(a,"0",{{value:"safe"}});fetch(atob(a[0]));',
    'object-assign': f'const a=["{_ENCODED}"];Object.assign(a,{{0:"safe"}});fetch(atob(a[0]));',
    'scalar': f'let value="{_ENCODED}";value="safe";fetch(atob(value));',
    'invalid-replacement': f'const a={{value:"{_ENCODED}"}};a.value="!";fetch(atob(a.value));',
    'same-value-new-occurrence': f'const a=["{_ENCODED}"];a[0]="{_ENCODED}";fetch(atob(a[0]));',
}


@pytest.mark.parametrize('name,source', _OVERWRITTEN.items(), ids=_OVERWRITTEN)
@pytest.mark.parametrize('reverse', [False, True])
def test_overwritten_occurrence_survives_a_later_native_decode(name: str, source: str, reverse: bool) -> None:
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    raw = [row for row in findings if row.value_type == 'potential_secret']
    # Without a producer receipt for the replacement, both equal-valued
    # occurrences stay visible; the fallback cannot swap their identities.
    count = 2 if name == 'same-value-new-occurrence' else 1
    assert [row.extracted_value for row in raw] == [_ENCODED] * count
    assert min(row.metadata['source_start'] for row in raw) == source.index('"' + _ENCODED + '"')
    if name != 'same-value-new-occurrence':
        assert all(row.extracted_value != _DECODED for row in findings if row.value_type == 'api_endpoint')


_CONSUMED = {
    'write-after-use': f'const a=["{_ENCODED}"];fetch(atob(a[0]));a[0]="safe";',
    'write-between-uses': f'const a=["{_ENCODED}"];fetch(atob(a[0]));a[0]="safe";fetch(atob(a[0]));',
    'different-member': f'const a={{value:"{_ENCODED}",other:"x"}};a.other="safe";fetch(atob(a.value));',
    'severed-alias': f'const a=["{_ENCODED}"];let b=a;b=["safe"];fetch(atob(a[0]));',
}


@pytest.mark.parametrize('name,source', _CONSUMED.items(), ids=_CONSUMED)
@pytest.mark.parametrize('reverse', [False, True])
def test_actual_consumption_and_unrelated_writes_keep_suppression(name: str, source: str, reverse: bool) -> None:
    findings, _context, _ir = _run(source, reverse_rule_order=reverse)
    targets = [row.extracted_value for row in findings if row.value_type == 'api_endpoint']
    if name in {'different-member', 'severed-alias'}:
        assert targets == ['${dynamic}']
    else:
        assert _DECODED in targets
    assert [row for row in findings if row.value_type == 'potential_secret'] == []
