"""Property keys of digits that are not array indices (ECMAScript array index).

``str.isdigit`` accepts digits of every script (U+00B2 superscript two, U+2460 circled one,
U+0661 Arabic-Indic one) and ``int`` rejects some of them and any text of more than 4300 digits:
such a key in a request body, a destructuring pattern or an array write once stopped a rule for
the whole file (`rule_execution_error`). In JavaScript only the canonical ASCII decimal text of
an integer below ``2**32 - 1`` is an array index; ``"01"`` and keys of other digits are ordinary
property names. Every site below follows ``string_ops.js_array_index``.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.url_program import JsObject, evaluate_program_value
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import _StaticStringAnalyzer
from bundleInspector.rules.module_exports import module_export_index
from bundleInspector.rules.string_ops import js_array_index
from bundleInspector.storage.models import Finding

LONG = "1" * 5000


def _short_id(value: object) -> str | None:
    """A readable test id for the long keys (`LONG` and its quoted forms)."""
    text = value if isinstance(value, str) else None
    return f"<{len(text)} chars>" if text is not None and len(text) > 40 else None
ATOB_FETCH = 'fetch(atob("L2FwaS9hZG1pbi1leHBvcnQ="));'
UPLOAD = (
    'fd.append("file", document.querySelector("input").files[0]);\n'
    'fetch("/api/upload", {method: "POST", body: fd});'
)


@pytest.mark.parametrize(
    ("key", "index"),
    [
        ("0", 0), ("1", 1), ("10", 10), ("4294967294", 2**32 - 2),
        ("4294967295", None), ("4294967296", None), ("9999999999", None), ("12345678901", None),
        ("01", None), ("00", None), ("", None), ("-1", None), ("+1", None), (" 1", None),
        ("1 ", None), ("1.0", None), ("1e3", None), ("0x1", None),
        ("\u00b2", None), ("\u2460", None), ("\u0661", None), ("\uff11", None), ("1\u00b2", None),
        (LONG, None), ("0" * 5000, None),
    ], ids=_short_id)
def test_only_canonical_ascii_decimals_below_the_limit_are_indices(key: str, index: int | None) -> None:
    assert js_array_index(key) == index


class _Analysis:
    def __init__(self, source: str) -> None:
        analyzer = _build_analyzer(Config())
        file = "file:///dist/index.js"
        self.context = AnalysisContext(file, hashlib.sha256(source.encode()).hexdigest(), source)
        self.ir = analyzer.ir_builder.build(analyzer.parser.parse(source).ast, file, self.context.file_hash)
        self.findings: list[Finding] = analyzer.analyze_prebuilt_ir(self.ir, self.context)

    @property
    def events(self) -> list[tuple[Any, Any]]:
        return [(item.get("rule_id"), item.get("reason")) for item in self.context.metadata.get("analysis_incomplete", [])]

    @property
    def rule_errors(self) -> list[Any]:
        return [rule for rule, reason in self.events if reason == "rule_execution_error"]

    def values(self, value_type: str) -> list[str]:
        return [item.extracted_value for item in self.findings if item.value_type == value_type]

    def endpoint(self) -> Finding:
        (finding,) = [item for item in self.findings if item.value_type == "api_endpoint"]
        return finding


def _analysis(source: str) -> _Analysis:
    analysis = _Analysis(source)
    assert analysis.rule_errors == []
    return analysis


def test_request_body_keys_follow_javascript_property_order() -> None:
    reconstruction = _analysis(
        'fetch("/api/a", {method: "POST", body: JSON.stringify({b: 1, "\u00b2": 2, "\u0661": 3, "1": 4, "01": 5})});',
    ).endpoint().metadata["request_reconstruction"]

    assert reconstruction["body"]["text"] == '{"1":4,"b":1,"\u00b2":2,"\u0661":3,"01":5}'


def test_array_reads_with_digit_keys_take_an_element_only_for_an_index() -> None:
    reconstruction = _analysis(
        'const a = ["x", "y"]; fetch("/api/b", {headers: {"X-A": a["\u00b2"], "X-B": a["1"], "X-C": a["01"]}});',
    ).endpoint().metadata["request_reconstruction"]

    headers = {item["name"]: item["value"] for item in reconstruction["headers"]}
    assert headers["X-B"] == "y"
    assert headers["X-A"].startswith("{{") and headers["X-C"].startswith("{{")


def test_url_program_objects_order_any_digit_keys() -> None:
    def lit(text: str) -> dict[str, Any]:
        return {"op": "lit", "text": text}

    program = {"op": "object", "entries": [
        ["b", lit("x")], [LONG, lit("long")], ["\u00b2", lit("sup")], ["01", lit("zero-one")], ["1", lit("one")],
    ]}

    assert evaluate_program_value(program, "https://ex.test/") == JsObject((
        ("1", "one"), ("b", "x"), (LONG, "long"), ("\u00b2", "sup"), ("01", "zero-one"),
    ))


def test_route_tables_with_a_long_digit_key_keep_every_route() -> None:
    analysis = _analysis(f'const ROUTES = Object.values({{Home: "/home", "{LONG}": "/digits", Admin: "/admin"}});')

    assert sorted(analysis.values("client_route")) == ["/admin", "/digits", "/home"]


@pytest.mark.parametrize(("key", "program_index"), [('"\u00b2"', None), ('"01"', None), ('"1"', 1)])
def test_location_split_reads_index_only_a_canonical_key(key: str, program_index: int | None) -> None:
    url = _analysis(
        f'fetch(location.origin + "/c/" + location.pathname.split("/")[{key}]);',
    ).endpoint().metadata["request_reconstruction"]["url"]

    last = url["program"]["items"][-1]
    if program_index is None:
        assert last["op"] == "placeholder"
    else:
        assert last["op"] == "index" and last["index"] == program_index


def _exports(source: str) -> dict[tuple[str, ...], Any]:
    analysis = _analysis(source)
    index = module_export_index(analysis.ir, analysis.context)
    assert index is not None
    (exports,) = index.values().values()
    return exports


def test_module_exports_read_and_write_arrays_by_index_only() -> None:
    exports = _exports(
        'export const obj = {"\u00b2": "a", "1": "b"};\n'
        'export const list1 = ["u", "v"];\n'
        'export const pick = list1["\u00b2"];\n'
        'export const pick2 = list1["01"];\n'
        'export const pick3 = list1["1"];\n'
        'export const arr = ["e", "f"]; arr["\u00b2"] = "g";\n'
        'export const arr2 = ["e", "f"]; arr2["01"] = "g";\n',
    )

    assert exports[("obj",)] == {"1": "b", "\u00b2": "a"}
    assert exports[("pick3",)] == "v"
    # `list1["\u00b2"]` and `list1["01"]` are undefined: no static value.
    assert ("pick",) not in exports and ("pick2",) not in exports
    # A named property leaves the elements as they are.
    assert exports[("arr",)] == ["e", "f"] and exports[("arr2",)] == ["e", "f"]


def test_module_exports_through_a_binding_keep_the_elements_a_named_write_leaves() -> None:
    exports = _exports(
        'const base = ["e", "f"]; base["\u00b2"] = "g"; export const viaBinding = base;\n'
        'const base2 = ["e", "f"]; base2["01"] = "g"; export const via2 = base2;\n',
    )

    assert exports[("viaBinding",)] == ["e", "f"]
    assert exports[("via2",)] == ["e", "f"]


def test_taint_follows_arrays_with_digit_named_properties() -> None:
    analysis = _analysis(
        'const h = [location.hash]; h["\u00b2"] = 1; h.reverse(); document.write(h[0]);\n'
        'const k = [1]; k["01"] = location.search; k.reverse(); document.body.innerHTML = k["01"];\n',
    )

    assert sorted(analysis.values("taint_flow")) == ["URL/location -> document.write()", "URL/location -> innerhtml="]


@pytest.mark.parametrize("key", ['"\u00b2"', f'"{LONG}"'], ids=_short_id)
def test_static_atob_survives_any_digit_key(key: str) -> None:
    analysis = _analysis(f"eval('[1][{key}]');{ATOB_FETCH}")

    assert analysis.values("api_endpoint") == ["/api/admin-export"]


@pytest.mark.parametrize(("key", "proven"), [('"1"', True), ('"01"', False), ('"\u0661"', False), (f'"{LONG}"', False)], ids=_short_id)
def test_static_atob_proves_an_array_read_safe_only_for_an_index(key: str, proven: bool) -> None:
    # A named property of an array may be an inherited getter that replaces `atob`.
    analysis = _analysis(f"[1, 2][{key}];{ATOB_FETCH}")

    assert analysis.values("api_endpoint") == ["/api/admin-export"]
    unresolved = ("public-config-detector", "static_atob_effect_authority_unresolved") in analysis.events
    assert unresolved is not proven


def test_static_atob_argument_vectors_take_named_writes_as_properties() -> None:
    analysis = _analysis(
        'const args = ["L2FwaS9hZG1pbi1leHBvcnQ="], invoke = atob.apply;\n'
        'const decode = invoke.bind(atob, null, args); args["\u00b2"] = "x"; fetch(decode());',
    )

    assert analysis.values("api_endpoint") == ["/api/admin-export"]


@pytest.mark.parametrize(("key", "index"), [("0", 0), ("01", None), ("\u00b2", None), (LONG, None), (None, None)], ids=_short_id)
def test_static_argument_vector_index(key: str | None, index: int | None) -> None:
    assert _StaticStringAnalyzer._static_argument_vector_index(key) == index


@pytest.mark.parametrize(("pattern", "items", "upload"), [
    ('{"\u00b2": F}', "[FormData]", False), ('{"01": F}', "[0, FormData]", False), ('{"0": F}', "[FormData]", True),
])
def test_upload_constructor_patterns_take_an_element_only_for_an_index(pattern: str, items: str, upload: bool) -> None:
    analysis = _analysis(f"const {pattern} = {items};\nconst fd = new F();\n{UPLOAD}")

    assert bool(analysis.values("file_upload")) is upload


@pytest.mark.parametrize(("pattern", "items", "upload"), [
    ('{"\u00b2": fd}', "[new FormData()]", False), ('{"01": fd}', "[0, new FormData()]", False),
    ('{"1": fd}', "[0, new FormData()]", True),
])
def test_upload_form_data_patterns_take_an_element_only_for_an_index(pattern: str, items: str, upload: bool) -> None:
    analysis = _analysis(f"const {pattern} = {items};\n{UPLOAD}")

    assert bool(analysis.values("file_upload")) is upload


def test_bound_carrier_patterns_with_digit_keys_do_not_fail_the_context_filter() -> None:
    analysis = _analysis(
        'function make([v]) { return function () { return atob(v); }; }\n'
        'const b = make.bind(null, {"\u00b2": "L2FwaS9hZG1pbi1leHBvcnQ="}); const f = b(); fetch(f());',
    )

    assert (None, "context_filter_failed") not in analysis.events
