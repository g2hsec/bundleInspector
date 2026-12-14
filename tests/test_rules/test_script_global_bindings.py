"""A script's top-level `var` and function bindings are properties of the global object.

In a classic script (a file without `import`/`export`), `var f` and `function f(){}` at the top
level create the global object's property `f`: `window.f = other` rebinds `f`, and `var fetch =
custom` replaces what `window.fetch` reads. The callee evidence of such a binding therefore
includes writes through the global object, and that of a global path includes the binding's
writes and declarations. A module's top-level bindings, `let`, `const` and `class` bindings and
bindings inside functions are not global properties, and a write of the binding's own value back
to it (`window.api = api`) replaces nothing. A computed write through the global object
(`window[k] = g`) may rebind such a binding, so its call is a candidate, and hoisting does not
reset a script's global: until the file assigns it, `var fetch` reads the native.
"""

from __future__ import annotations

import pytest

from tests.fixtures.wpa_lane_support import analyze, candidates, lane_a

AXIOS_INSTANCE = 'var api = axios.create({baseURL: "https://a.example"}); '


@pytest.mark.parametrize(
    "source",
    [
        # The binding is rebound through the global object.
        'var f = fetch; window.f = other; f("/api/x");',
        'var f = fetch; globalThis.f = other; f("/api/x");',
        'var f = fetch; self["f"] = other; f("/api/x");',
        'var f = fetch; Object.assign(window, {f: other}); f("/api/x");',
        'var f = fetch; Object.defineProperty(window, "f", {value: other}); f("/api/x");',
        'function go() { window.f = other; } var f = fetch; go(); f("/api/x");',
        # The axios-instance analogue: a member call and a call of the instance.
        AXIOS_INSTANCE + 'window.api = other; api.get("/x");',
        AXIOS_INSTANCE + 'window.api = other; api("/x");',
        # The other direction: the script declares the global the call reads.
        'var fetch = custom; window.fetch("/api/x");',
        'function fetch() {} window.fetch("/api/x");',
        'var fetch; fetch = custom; window.fetch("/api/x");',
    ],
)
def test_a_global_write_of_a_script_binding_is_evidence_against_it(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []


@pytest.mark.parametrize(
    "source",
    [
        # A module's top-level bindings are private to it.
        'export {}; var f = fetch; window.f = other; f("/api/x");',
        'import "./polyfill.js"; var fetch = custom; window.fetch("/api/x");',
        # `let`, `const` and nested bindings are no global properties.
        'let f = fetch; window.f = other; f("/api/x");',
        'const f = fetch; window.f = other; f("/api/x");',
        'function run() { var f = fetch; window.f = other; f("/api/x"); } run();',
        # Another name, a property of the binding, and the binding's own value written back.
        'var f = fetch; window.g = other; f("/api/x");',
        'var f = fetch; window.f.x = 1; f("/api/x");',
        'var f = fetch; window.f = f; f("/api/x");',
        # A declaration without a value keeps the global's value.
        'var fetch; window.fetch("/api/x");',
        # A computed global write cannot reach a binding that is no global property.
        'const f = fetch; window[k] = other; f("/api/x");',
    ],
)
def test_bindings_that_are_no_global_property_keep_their_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == [("/api/x", "GET")]


@pytest.mark.parametrize(
    "source",
    [
        'var f = fetch; window[k] = other; f("/api/x");',
        'var f = fetch; self[k] = other; f("/api/x");',
        'var f = fetch; globalThis[k] = other; f("/api/x");',
    ],
)
def test_a_computed_global_write_makes_a_script_binding_s_call_a_candidate(source: str) -> None:
    # The write may rebind the binding: in-file doubt, as for `fetch` itself.
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results) == [("/api/x", "GET", "fetch")]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # A call made before the replacement sends the request.
        ('var f = fetch; f("/api/a"); window.f = other; f("/api/b");', [("/api/a", "GET")]),
        ('fetch("/api/a"); var fetch = custom; window.fetch("/api/b");', [("/api/a", "GET")]),
        # Hoisting does not reset a script's global: `fetch` is the native until assigned.
        ('fetch("/api/a"); var fetch;', [("/api/a", "GET")]),
        ('fetch("/api/a"); var fetch = custom; fetch("/api/b");', [("/api/a", "GET")]),
        # In a module the hoisted binding is `undefined` until its declaration runs.
        ('export {}; fetch("/api/a"); var fetch = custom;', []),
    ],
)
def test_a_call_before_the_replacement_keeps_its_request(
    source: str, expected: list[tuple[str, str]],
) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == expected


@pytest.mark.parametrize(
    "source",
    [
        # A declaration that stores the global property's own value back replaces nothing.
        'var fetch = window.fetch; fetch("/api/x");',
        'var fetch = window.fetch; window.fetch("/api/x");',
        'var fetch = globalThis.fetch; fetch("/api/x");',
    ],
)
def test_a_declaration_of_the_global_s_own_value_keeps_the_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == [("/api/x", "GET")]
    assert candidates(results) == []


def test_a_script_s_native_binding_read_later_is_the_global_under_its_assumption() -> None:
    # `fetch` is `window.fetch`: read in a callback the page runs later, it rests on the same
    # assumption as the global itself, and its own value written back is no evidence against it.
    results, _ = analyze('var fetch = window.fetch; window.onload = function () { fetch("/api/x"); };')

    (row,) = [item for item in results if item.value_type == "api_endpoint"]
    assert row.extracted_value == "/api/x"
    assert "provenance-assumed" in row.tags
    assert candidates(results) == []


def test_an_instance_exported_to_the_global_object_keeps_its_request() -> None:
    results, _ = analyze(AXIOS_INSTANCE + 'window.api = api; api.get("/x");')

    assert lane_a(results) == [("https://a.example/x", "GET")]
