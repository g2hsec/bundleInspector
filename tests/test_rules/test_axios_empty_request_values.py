"""axios leaves out header and param values that are empty (request reconstruction, F02).

axios 1.x sends ``headers.toJSON()``, which drops a header whose value is null, undefined or
false (axios 0.x sent their text), and serializes ``params`` through ``toFormData``, which skips
null and undefined in both lines. ``fetch`` and ``XMLHttpRequest`` send the text of every value.
The reconstruction describes what the request sends; ``request_contract`` keeps the value the
code gives each entry.
"""

from __future__ import annotations

from typing import Any

from bundleInspector.rules.module_exports import AppliedReference, update_request_reconstruction
from bundleInspector.rules.request_reconstruction import (
    AXIOS_HEADER_ASSUMPTION,
    AXIOS_OMITTED_VALUES,
    resolve_request_values,
)
from bundleInspector.storage.models import Finding
from tests.test_correlator.test_member_path_linker import PAGE, A, B, _reconstruction, _Run
from tests.test_correlator.test_member_path_linker import _request as _linked_request
from tests.test_correlator.test_module_export_linker import _BASE
from tests.test_correlator.test_module_export_linker import _Run as _ExportRun
from tests.test_rules.test_global_request_values import _request

HEADER_OMITTED = ["null", "undefined", "false"]
PARAM_OMITTED = ["null", "undefined"]


def _named(items: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    return [(item["name"], item["value"], item["source"]) for item in items]


def _parts(finding: Finding) -> tuple[dict[str, Any], dict[str, Any]]:
    return finding.metadata["request_reconstruction"], finding.metadata["request_contract"]


def test_the_rule_table_matches_axios() -> None:
    assert dict(AXIOS_OMITTED_VALUES) == {"header": tuple(HEADER_OMITTED), "query": tuple(PARAM_OMITTED)}
    assert AXIOS_HEADER_ASSUMPTION == "axios_1x_header_semantics"


def test_axios_leaves_out_literal_empty_headers_and_params() -> None:
    reconstruction, contract = _parts(_request(
        'axios.get("/api/a", {headers: {"X-N": null, "X-F": false, "X-U": undefined, "X-T": true, '
        '"X-S": "s", "X-Z": 0, "X-E": ""}, params: {n: null, f: false, u: undefined, t: true, z: 0}});',
    ))

    assert _named(reconstruction["headers"]) == [
        ("X-T", "true", "literal"), ("X-S", "s", "literal"), ("X-Z", "0", "literal"), ("X-E", "", "literal"),
    ]
    # A false param is sent as `f=false`; only null and undefined are skipped.
    assert _named(reconstruction["query"]) == [
        ("f", "false", "literal"), ("t", "true", "literal"), ("z", "0", "literal"),
    ]
    assert reconstruction["analysis_assumptions"] == [AXIOS_HEADER_ASSUMPTION]
    # The contract still lists every entry the code declares.
    assert set(contract["headers"]) == {"X-N", "X-F", "X-U", "X-T", "X-S", "X-Z", "X-E"}
    assert set(contract["query_params"]) == {"n", "f", "u", "t", "z"}


def test_axios_config_calls_and_instances_follow_the_same_rule() -> None:
    for source in (
        'axios({url: "/api/c", method: "get", headers: {"X-N": null, "X-S": "s"}, params: {n: null, s: "s"}});',
        'const api = axios.create({baseURL: "/v1"}); api.post("/e", {a: 1}, {headers: {"X-N": null, "X-S": "s"}, '
        'params: {n: null, s: "s"}});',
        'import ax from "axios"; ax.get("/i", {headers: {"X-N": null, "X-S": "s"}, params: {n: null, s: "s"}});',
    ):
        reconstruction, _contract = _parts(_request(source))
        assert _named(reconstruction["headers"]) == [("X-S", "s", "literal")], source
        assert _named(reconstruction["query"]) == [("s", "s", "literal")], source
        assert reconstruction["analysis_assumptions"] == [AXIOS_HEADER_ASSUMPTION], source


def test_a_left_out_param_alone_assumes_nothing() -> None:
    # Every axios line skips a null param: no assumption about the version.
    reconstruction, _contract = _parts(_request('axios.get("/api/p", {params: {n: null, s: "s"}});'))

    assert _named(reconstruction["query"]) == [("s", "s", "literal")]
    assert reconstruction["analysis_assumptions"] == []


def test_fetch_and_xhr_send_the_text_of_empty_values() -> None:
    reconstruction, _contract = _parts(_request(
        'fetch("/api/f", {headers: {"X-N": null, "X-F": false, "X-U": undefined}, params: {n: null}});',
    ))
    assert _named(reconstruction["headers"]) == [
        ("X-N", "null", "literal"), ("X-F", "false", "literal"), ("X-U", "undefined", "literal"),
    ]
    assert reconstruction["analysis_assumptions"] == []
    assert all("omitted_if" not in item for item in reconstruction["headers"] + reconstruction["query"])

    reconstruction, _contract = _parts(_request(
        'const x = new XMLHttpRequest(); x.open("GET", "/api/h"); x.setRequestHeader("X-N", null); x.send();',
    ))
    assert _named(reconstruction["headers"]) == [("X-N", "null", "literal")]


def test_an_unknown_whole_axios_value_lists_the_values_that_leave_it_out() -> None:
    reconstruction, _contract = _parts(_request(
        'function go(token, id) { axios.get("/api/u", {headers: {Authorization: token, "X-T": `${token}`, '
        '"X-S": String(token), "X-C": "Bearer " + token}, params: {id: id, q: "a" + id}}); }\n'
        'go(window.T, 1);',
    ))

    headers = {item["name"]: item for item in reconstruction["headers"]}
    assert headers["Authorization"]["value"] == "{{token}}"
    assert headers["Authorization"]["omitted_if"] == HEADER_OMITTED
    # A string conversion sends the text whatever the value is.
    assert all("omitted_if" not in headers[name] for name in ("X-T", "X-S", "X-C"))
    query = {item["name"]: item for item in reconstruction["query"]}
    assert query["id"]["omitted_if"] == PARAM_OMITTED
    assert "omitted_if" not in query["q"]

    reconstruction, _contract = _parts(_request(
        'function go(token) { fetch("/api/v", {headers: {Authorization: token}}); }\ngo(window.T);',
    ))
    assert "omitted_if" not in reconstruction["headers"][0]


def test_global_values_leave_axios_entries_out_or_fill_them() -> None:
    reconstruction, contract = _parts(_request(
        'window.APP_N = null; window.APP_F = false; window.APP_S = "s";\n'
        'axios.get("/api/d", {headers: {"X-N": window.APP_N, "X-F": window.APP_F, "X-S": window.APP_S, '
        '"X-STR": String(window.APP_N), "X-TPL": `${window.APP_F}`, "X-ENC": encodeURIComponent(window.APP_N)}, '
        'params: {n: window.APP_N, f: window.APP_F}});',
    ))

    assert _named(reconstruction["headers"]) == [
        ("X-S", "s", "member_path"), ("X-STR", "null", "member_path"),
        ("X-TPL", "false", "member_path"), ("X-ENC", "null", "member_path"),
    ]
    # A filled value is known: the entry is sent, and its `omitted_if` is gone.
    assert all("omitted_if" not in item for item in reconstruction["headers"] + reconstruction["query"])
    assert _named(reconstruction["query"]) == [("f", "false", "member_path")]
    assert reconstruction["placeholders"] == []
    assert AXIOS_HEADER_ASSUMPTION in reconstruction["analysis_assumptions"]
    # The contract holds the value the code gives each entry.
    assert contract["headers"]["X-N"] == "null" and contract["headers"]["X-F"] == "false"
    assert contract["query_params"] == {"n": "null", "f": "false"}


def test_a_global_with_several_values_keeps_the_entry_and_its_rule() -> None:
    reconstruction, _contract = _parts(_request(
        'if (window.flag) { window.APP_N = null; } else { window.APP_N = "x"; }\n'
        'axios.get("/api/w", {headers: {"X-N": window.APP_N}});',
    ))

    (header,) = reconstruction["headers"]
    assert header["value"] == "{{window.APP_N}}"
    assert header["omitted_if"] == HEADER_OMITTED
    (placeholder,) = reconstruction["placeholders"]
    assert sorted(placeholder["candidates"]) == ["null", "x"]
    assert AXIOS_HEADER_ASSUMPTION not in reconstruction["analysis_assumptions"]


def test_another_script_s_null_leaves_the_axios_header_out() -> None:
    linked, _events, findings = _Run({
        A: ('window.APP_N = null; window.APP_S = "s";', (PAGE,)),
        B: ('axios.get("/api/x", {headers: {"X-N": window.APP_N, "X-S": window.APP_S}, '
            'params: {n: window.APP_N}});', (PAGE,)),
    }).link()

    assert linked == 1
    request = _linked_request(findings)
    reconstruction = _reconstruction(request)
    assert _named(reconstruction["headers"]) == [("X-S", "s", "member_path")]
    assert reconstruction["query"] == []
    assert reconstruction["placeholders"] == []
    assert AXIOS_HEADER_ASSUMPTION in reconstruction["analysis_assumptions"]
    # The reference names the write the value came from, also for the entries it left out.
    targets = sorted(
        (tuple(item["path"]), item["target"]) for item in request.metadata["member_path_resolution"]["references"]
    )
    assert targets == [(("APP_N",), "header"), (("APP_N",), "query"), (("APP_S",), "header")]


_EXPORTS = (
    '"use strict";\n'
    "(self.webpackChunkapp = self.webpackChunkapp || []).push([[179], {\n"
    "  5678: function (e, A, t) {\n"
    "    t.d(A, { Z: function () { return r; } });\n"
    '    var r = { API_BASE_URL: "https://api.example.com/v1", DEBUG: false, FLAG: "false" };\n'
    "  }\n"
    "}]);\n"
)


def _export_user(call: str) -> str:
    return (
        '"use strict";\n'
        "(self.webpackChunkapp = self.webpackChunkapp || []).push([[412], {\n"
        "  1234: function (e, A, t) {\n"
        "    var ue = t(5678).Z.API_BASE_URL, Dg = t(5678).Z.DEBUG, Fl = t(5678).Z.FLAG;\n"
        f"    A.default = async function (l) {{ return await {call}; }};\n"
        "  }\n"
        "}]);\n"
    )


def _export_headers(call: str) -> tuple[list[tuple[str, str, str]], list[str], list[tuple[str, Any]]]:
    from bundleInspector.correlator.module_export_linker import link_module_exports

    run = _ExportRun({_BASE + "179.chunk.js": _EXPORTS, _BASE + "412.chunk.js": _export_user(call)})
    copies = [finding.model_copy(deep=True) for finding in run.findings]
    assert link_module_exports(copies, list(run.summaries)) == (1, [])
    (endpoint,) = [finding for finding in copies if finding.value_type == "api_endpoint"]
    reconstruction = endpoint.metadata["request_reconstruction"]
    references = [
        (item["target"], item.get("header")) for item in endpoint.metadata["module_export_resolution"]["references"]
    ]
    return _named(reconstruction["headers"]), reconstruction["analysis_assumptions"], references


def test_a_module_export_of_false_leaves_the_axios_header_out() -> None:
    headers, assumptions, references = _export_headers(
        'axios.post("".concat(ue, "/x"), l, {headers: {"X-Debug": Dg, "X-Flag": Fl}})',
    )
    # The string "false" is sent; the boolean is not.
    assert headers == [("X-Flag", "false", "module_export")]
    assert AXIOS_HEADER_ASSUMPTION in assumptions
    # The resolution still names the export that left the header out.
    assert references == [("url", None), ("header", "X-Debug"), ("header", "X-Flag")]

    headers, assumptions, _references = _export_headers(
        'fetch("".concat(ue, "/x"), {method: "POST", headers: {"X-Debug": Dg, "X-Flag": Fl}, body: l})',
    )
    assert headers == [("X-Debug", "false", "module_export"), ("X-Flag", "false", "module_export")]
    assert AXIOS_HEADER_ASSUMPTION not in assumptions


def _marked_reconstruction() -> dict[str, Any]:
    return {
        "version": 1,
        "headers": [
            {"name": "X-A", "value": "{{window.A}}", "source": "unresolved", "expr": "window.A",
             "omitted_if": list(HEADER_OMITTED)},
            {"name": "X-B", "value": "{{window.A}}", "source": "unresolved", "expr": "window.A"},
        ],
        "query": [
            {"name": "a", "value": "{{window.A}}", "source": "unresolved", "expr": "window.A",
             "omitted_if": list(PARAM_OMITTED)},
        ],
        "body": {"kind": "none", "text": None, "source": "literal", "variants": [], "truncated": False},
        "placeholders": [
            {"token": "{{window.A}}", "expr": "window.A", "reason": "external_value", "candidates": []},
        ],
        "analysis_assumptions": ["member_path_not_aliased"],
    }


def test_the_fill_leaves_out_only_the_values_omitted_if_lists() -> None:
    cases: list[tuple[Any, list[tuple[str, str]], list[tuple[str, str]], bool]] = [
        (None, [("X-B", "null")], [], True),
        (False, [("X-B", "false")], [("a", "false")], True),
        (0, [("X-A", "0"), ("X-B", "0")], [("a", "0")], False),
        (True, [("X-A", "true"), ("X-B", "true")], [("a", "true")], False),
    ]
    for value, headers, query, assumed in cases:
        reconstruction = _marked_reconstruction()
        metadata: dict[str, Any] = {
            "request_reconstruction": reconstruction,
            "request_contract": {"headers": {"X-A": "${...}", "X-B": "${...}"}, "query_params": {"a": "unknown"}},
        }
        fill = resolve_request_values(metadata, {"{{window.A}}": [value]})
        assert [(item["name"], item["value"]) for item in reconstruction["headers"]] == headers, value
        assert [(item["name"], item["value"]) for item in reconstruction["query"]] == query, value
        assert all("omitted_if" not in item for item in reconstruction["headers"] + reconstruction["query"])
        assert reconstruction["placeholders"] == []
        assert (AXIOS_HEADER_ASSUMPTION in reconstruction["analysis_assumptions"]) is assumed, value
        assert "member_path_not_aliased" in reconstruction["analysis_assumptions"]
        assert set(fill.filled["{{window.A}}"]) == {"header", "query"}
        # The contract holds the value the code gives the entries, sent or not.
        assert metadata["request_contract"]["headers"]["X-A"] != "${...}"


def test_a_value_spelled_two_ways_in_one_part_is_listed_not_left_out() -> None:
    reconstruction = _marked_reconstruction()
    # One place writes the value as it is, another as a JSON value: no one spelling.
    reconstruction["placeholders"][0]["encodings"] = {"header": [[], ["json_value"]]}
    metadata: dict[str, Any] = {"request_reconstruction": reconstruction}

    fill = resolve_request_values(metadata, {"{{window.A}}": [None]})

    assert [item["name"] for item in reconstruction["headers"]] == ["X-A", "X-B"]
    assert reconstruction["placeholders"][0]["candidates"] == ["null"]
    assert fill.listed == frozenset({"{{window.A}}"})


def _applied(scalar: Any, value: str) -> AppliedReference:
    return AppliedReference(
        "Dg", "5678", ("Z", "DEBUG"), "${...}", value, _BASE + "179.chunk.js", 5, 20, "high",
        "header", "X-Debug", scalar=scalar,
    )


def test_update_request_reconstruction_drops_a_marked_header_for_false_only() -> None:
    def reconstruction(marked: bool) -> dict[str, Any]:
        item: dict[str, Any] = {"name": "X-Debug", "value": "{{Dg}}", "source": "unresolved", "expr": "Dg"}
        if marked:
            item["omitted_if"] = list(HEADER_OMITTED)
        return {"headers": [item], "placeholders": [
            {"token": "{{Dg}}", "expr": "Dg", "reason": "unresolved_binding", "candidates": []},
        ], "analysis_assumptions": []}

    dropped = update_request_reconstruction(reconstruction(True), [_applied(False, "false")])
    assert dropped["headers"] == []
    assert dropped["placeholders"] == []
    assert dropped["analysis_assumptions"] == [AXIOS_HEADER_ASSUMPTION]

    for marked, scalar in ((True, "false"), (True, None), (False, False)):
        kept = update_request_reconstruction(reconstruction(marked), [_applied(scalar, "false")])
        assert kept["headers"] == [
            {"name": "X-Debug", "value": "false", "source": "module_export", "expr": "Dg"},
        ], (marked, scalar)
        assert kept["analysis_assumptions"] == []
