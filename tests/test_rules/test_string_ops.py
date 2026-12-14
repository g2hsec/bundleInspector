"""`rules.string_ops`: the String semantics the three request resolvers share (F02 §7.2)."""

from __future__ import annotations

import pytest

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.string_ops import (
    UNDEFINED,
    Hole,
    JsRegExp,
    apply_method,
    js_number_to_string,
    known_text,
    parts,
    parts_from_text,
    render,
    split_join,
    string_method_call,
    to_string,
)

_DYNAMIC = Hole()


def _text(value: str) -> tuple[str, ...]:
    """A known string operand (the empty string has no pieces)."""
    return parts([value])


def _expression(source: str) -> dict:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    return parsed.ast["body"][0]["expression"]


@pytest.mark.parametrize(
    ("receiver", "arguments", "expected"),
    [
        (_text(""), [], ()),
        (_text("/api"), [_text("/v1")], ("/api/v1",)),
        (_text(""), [_text("https://a.example"), _text("/x"), _text("/y")], ("https://a.example/x/y",)),
        (_text("/q/"), [_DYNAMIC, _text("/items")], ("/q/", _DYNAMIC, "/items")),
        ((Hole("base"),), [_text("/v1")], (Hole("base"), "/v1")),
        (_text("/n/"), [7, True, None, UNDEFINED], ("/n/7truenullundefined",)),
        (_text("/f/"), [1.5, float("inf")], ("/f/1.5Infinity",)),
    ],
    ids=["no-arguments", "one", "many", "hole-argument", "hole-receiver", "primitives", "numbers"],
)
def test_concat_keeps_holes_in_place(receiver, arguments, expected) -> None:
    assert apply_method(receiver, "concat", arguments) == expected


def test_to_string_and_value_of_return_the_receiver() -> None:
    receiver = ("/a/", _DYNAMIC)
    assert apply_method(receiver, "toString", []) == receiver
    assert apply_method(receiver, "valueOf", []) == receiver


@pytest.mark.parametrize(
    ("receiver", "method", "arguments", "expected"),
    [
        ("  /api/x \n", "trim", [], "/api/x"),
        ("  /api/x ", "trimStart", [], "/api/x "),
        ("  /api/x ", "trimEnd", [], "  /api/x"),
        ("/API/V1", "toLowerCase", [], "/api/v1"),
        ("/api/v1", "toUpperCase", [], "/API/V1"),
        ("https://a.example/api", "slice", [17], "/api"),
        ("https://a.example/api", "slice", [-4, -1], "/ap"),
        ("https://a.example/api", "substring", [21, 17], "/api"),
        ("/a/b/a", "replace", ["a", "x"], "/x/b/a"),
        ("/a/b/a", "replaceAll", ["a", "x"], "/x/b/x"),
        ("/a/b/a", "replace", [JsRegExp("a", "g"), "x"], "/x/b/x"),
        ("/v1/items", "replace", ["v1", "$&-$$"], "/v1-$/items"),
        ("/v1/items", "replace", ["/items", "$`"], "/v1/v1"),
    ],
)
def test_computed_methods_over_known_operands(receiver, method, arguments, expected) -> None:
    operands = [_text(item) if isinstance(item, str) else item for item in arguments]
    assert known_text(apply_method(_text(receiver), method, operands)) == expected


def test_computed_methods_never_compute_a_partial_result() -> None:
    # An unknown operand leaves the whole value unknown, never a trimmed prefix.
    assert apply_method(("  /api/", _DYNAMIC), "trim", []) == (Hole(),)
    assert apply_method(_text("/api/x"), "replace", [_DYNAMIC, _text("y")]) == (Hole(),)


@pytest.mark.parametrize(
    ("method", "arguments"),
    [
        ("replace", [JsRegExp("(a)", ""), _text("$1")]),
        ("replace", [_text("a"), _text("$1")]),
        ("replaceAll", [JsRegExp("a", ""), _text("x")]),
        ("replace", [JsRegExp("a", "i"), _text("x")]),
        ("slice", [JsRegExp("a", "")]),
    ],
    ids=["capture-group", "numbered-substitution", "non-global-replace-all", "flag", "regexp-index"],
)
def test_operations_outside_the_model_return_none(method, arguments) -> None:
    assert apply_method(_text("/a"), method, arguments) is None


def test_case_mapping_is_ascii_only() -> None:
    # Unicode case mappings depend on the locale tables of the engine.
    assert apply_method(_text("/İ"), "toLowerCase", []) is None


def test_split_join() -> None:
    assert split_join(_text("/a.b.c"), _text("."), _text("/")) == ("/a/b/c",)
    assert split_join(("/a.", _DYNAMIC), _text("."), _text("/")) == (Hole(),)


def test_number_to_string_follows_javascript() -> None:
    assert [js_number_to_string(value) for value in (0, -0.0, 1e21, 1.0, 0.000001, 1e-7, float("nan"))] == [
        "0", "0", "1e+21", "1", "0.000001", "1e-7", "NaN",
    ]
    assert to_string(UNDEFINED) == ("undefined",)


def test_parts_render_and_parse() -> None:
    value = parts(["/a", "", "/b", Hole("id"), "/c"])
    assert value == ("/a/b", Hole("id"), "/c")
    assert render(value, lambda hole: "${" + (hole.name or "...") + "}") == "/a/b${id}/c"
    assert parts_from_text("/a/${dynamic}/b", "${dynamic}") == ("/a/", Hole(), "/b")


def test_string_method_call_recognizes_the_three_call_forms() -> None:
    direct = string_method_call(_expression('"".concat(a, "/x")'))
    assert direct is not None and direct.method == "concat" and direct.via == "member"
    assert len(direct.arguments) == 2

    called = string_method_call(_expression('String.prototype.concat.call(b, "/v2/", "items")'))
    assert called is not None and called.method == "concat" and called.via == "call"
    assert called.receiver["name"] == "b" and len(called.arguments) == 2

    applied = string_method_call(_expression('String.prototype.concat.apply(b, ["/v2/", "items"])'))
    assert applied is not None and applied.via == "apply" and len(applied.arguments) == 2

    assert string_method_call(_expression("a.push(b)")) is None
    assert string_method_call(_expression("String.prototype.concat.apply(b, list)")) is None
