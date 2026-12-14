"""FIX-R3A R3-05: a literal fetch verb survives the conversion of the init's other members.

The fetch `RequestInit` dictionary converts its members in lexicographic order, so `body` and
`headers` convert (and may run code) before `method` is read. The provenance walk models that
conversion as an unresolved effect and used to publish `UNKNOWN` for every upload
(`{method: "POST", body: formData}`). When the only unresolved part is the conversion of another
member whose value comes from outside the walk's view (a parameter, a global, an external result),
the strict lane now publishes the init's own verb under the explicit projection assumption
`init_member_conversion_preserves_members` (F02-7 §12.2.1 generalised the former
`init_member_conversion_preserves_method`: the conversion is assumed to preserve every member the
init holds, so its headers and body are kept too). `UNKNOWN` stays when `method` itself is
unresolved, and when this file's own code (an accessor, an in-file object) may rewrite it during the
conversion.
"""

from __future__ import annotations

import pytest

from tests.fixtures.wpa_lane_support import analyze, is_assumed, method_of

# F02-7 §12.2.1: the member-preservation assumption replaced the verb-only one.
_ASSUMPTION = "init_member_conversion_preserves_members"


def _requests(source: str) -> list[tuple[str, str, tuple[str, ...], bool]]:
    results, _ = analyze(source)
    return sorted(
        (
            result.extracted_value, method_of(result),
            tuple((result.metadata or {}).get("projection_assumptions") or ()), is_assumed(result),
        )
        for result in results
        if result.value_type == "api_endpoint"
    )


@pytest.mark.parametrize(
    ("source", "target", "method"),
    [
        ('export function up(fd){return fetch("/api/upload",{method:"POST",body:fd})}', "/api/upload", "POST"),
        ('export function up(id,blob){return fetch("/api/docs/"+id,{method:"PUT",body:blob})}', "/api/docs/${...}", "PUT"),
        ('export function up(h){return fetch("/api/upload",{method:"POST",headers:h,body:"x"})}', "/api/upload", "POST"),
        ('export function up(o){return fetch("/api/upload",{method:"PATCH",body:o.data})}', "/api/upload", "PATCH"),
        ('export function up(){return fetch("/api/upload",{method:"POST",body:window.payload})}', "/api/upload", "POST"),
        ('export function up(o){return fetch("/api/upload",{...o,method:"DELETE"})}', "/api/upload", "DELETE"),
        (
            'export function up(fd){return fetch("/api/mixed",{method:"POST",headers:{"X-A":"1"},body:fd})}',
            "/api/mixed", "POST",
        ),
        ('function up(fd){return fetch("/api/called",{method:"POST",body:fd})}up(new FormData);', "/api/called", "POST"),
        ('export function up(fd){const o={method:"DELETE",body:fd};return fetch("/api/opts",o)}', "/api/opts", "DELETE"),
        ('export function up(u,fd){return fetch(u+"/upload",{method:"PUT",body:fd})}', "${...}/upload", "PUT"),
        # A proven omission keeps fetch's default.
        ('export function up(fd){return fetch("/api/default",{body:fd})}', "/api/default", "GET"),
    ],
)
def test_the_init_verb_is_published_under_the_conversion_assumption(source: str, target: str, method: str) -> None:
    assert _requests(source) == [(target, method, (_ASSUMPTION,), False)]


def test_a_request_base_supplies_the_verb_an_init_omits() -> None:
    source = 'export function up(fd){return fetch(new Request("/api/req",{method:"POST"}),{body:fd})}'
    assert _requests(source) == [("/api/req", "POST", (_ASSUMPTION,), False)]


@pytest.mark.parametrize(
    "source",
    [
        # A later spread may replace the verb.
        'export function up(o){return fetch("/api/upload",{method:"POST",...o})}',
        # This file's own code may rewrite the verb while the init converts.
        'export function up(){const o={method:"POST",get body(){o.method="GET";return "x"}};return fetch("/api/getter",o)}',
        'export function up(){const o={method:"POST"};o.body={toString(){o.method="GET";return "x"}};return fetch("/api/hook",o)}',
        'export function up(){return fetch("/api/inline",{method:"POST",body:{toString(){return "x"}}})}',
    ],
)
def test_an_unresolved_or_in_file_rewritable_verb_stays_unknown(source: str) -> None:
    rows = _requests(source)
    assert len(rows) == 1
    assert rows[0][1] == "UNKNOWN" and _ASSUMPTION not in rows[0][2]


@pytest.mark.parametrize(
    "source",
    [
        # `method` itself is unresolved.
        'export function up(m,fd){return fetch("/api/upload",{method:m,body:fd})}',
        # Not a standard verb.
        'export function up(fd){return fetch("/api/purge",{method:"PURGE",body:fd})}',
    ],
)
def test_an_unresolved_verb_stays_unknown_while_the_other_members_are_kept(source: str) -> None:
    # F02-7 §12.2.1: the init's other members (its body) survive the conversion under the
    # member-preservation assumption even when the verb itself stays unresolved.
    results, _ = analyze(source)
    (row,) = [result for result in results if result.value_type == "api_endpoint"]
    assert method_of(row) == "UNKNOWN"
    assert (row.metadata or {}).get("projection_assumptions") == [_ASSUMPTION]
    assert row.metadata["request_contract"]["body"]["kind"] == "unknown"


def test_an_inert_init_needs_no_assumption() -> None:
    source = 'export function up(d){return fetch("/api/json",{method:"PUT",body:JSON.stringify(d)})}'
    assert _requests(source) == [("/api/json", "PUT", (), False)]


def test_the_strict_and_assumed_lanes_agree_on_the_verb() -> None:
    strict = 'export function up(fd){return fetch("/api/upload",{method:"POST",body:fd})}'
    # The same call in a script that hands the function to external code: the assumed lane.
    assumed = 'function up(fd){return fetch("/api/upload",{method:"POST",body:fd})}window.up=up;'
    (strict_row,) = _requests(strict)
    (assumed_row,) = _requests(assumed)
    assert assumed_row[3] is True and strict_row[3] is False
    assert strict_row[1] == assumed_row[1] == "POST"
