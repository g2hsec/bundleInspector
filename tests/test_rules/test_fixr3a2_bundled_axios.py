"""FIX-R3A2 item 5: a call of an export of a module this file bundles as axios is a request (Lane A).

FIX-R3A kept every bundler-renamed axios call (`r.Z.get(url)`, `(0, r.Z)({url, method})`,
`o().post(url)`, `o.a.get(url)`) an unverified candidate (Lane B): the receiver is another module's
export and nothing in the file said which module it is. When that module's factory is in the same
file (one factory for the module id, or a CommonJS `e.exports = n(id)` re-export of one) and its body
carries at least `_MIN_AXIOS_SIGNATURES` of axios's own names (`AxiosError`, `isAxiosError`,
`CancelToken`, `XSRF-TOKEN`, ...), the call is axios's under the explicit assumption
`bundled_module_identity_by_signatures`, and published in Lane A like a call of a named axios import
(assumed: tag `provenance-assumed`, MEDIUM at most, both assumptions listed, `defaults.baseURL` applied
when the file assigns it once). Everything else stays exactly as before: two signatures, a module in
another file, two factories for one id, a module with the same verbs. A write of the called export
(or of a prefix of it) through any binding of the module keeps the call a candidate.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import request_sites
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine

_W5 = "(self.webpackChunkshop=self.webpackChunkshop||[]).push([[1],{%s}]);"
_AXIOS = (
    "function o(e){return new i(e)}var a=o({});a.Axios=i;a.CanceledError=s;a.CancelToken=c;"
    "a.isCancel=l;a.AxiosError=u;a.isAxiosError=function(e){return!!e&&!0===e.isAxiosError};"
    "a.toFormData=d;a.AxiosHeaders=f;t.Z=a"
)
_AXIOS_CJS = (
    "function o(e){return new i(e)}var a=o({});a.Axios=i;a.Cancel=s;a.CancelToken=c;a.isCancel=l;"
    'a.isAxiosError=function(e){return!!e&&!0===e.isAxiosError};a.xsrfCookieName="XSRF-TOKEN";e.exports=a'
)
_IDENTITY = "bundled_module_identity_by_signatures"
_EXTERNAL = "external_code_preserves_network_globals"
_BASIS = "bundled_module_signatures"


def _rows(source: str) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence="low"))
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)
    rows = []
    for finding in findings:
        if finding.value_type not in {"api_endpoint", "request_site_candidate"}:
            continue
        metadata = dict(finding.metadata or {})
        metadata["_tags"] = sorted(finding.tags or [])
        method = str(metadata.get("method") or metadata.get("expected_method") or "")
        rows.append((finding.value_type, finding.extracted_value, method, finding.confidence.value, metadata))
    return sorted(rows, key=lambda row: row[:4])


def _summary(source: str) -> list[tuple[str, str, str]]:
    return [(kind, value, method) for kind, value, method, _, _ in _rows(source)]


def _assert_identified(row: tuple[str, str, str, str, dict[str, Any]]) -> None:
    kind, _, _, confidence, metadata = row
    assert kind == "api_endpoint"
    assert confidence in {"low", "medium"}
    assert metadata["request_callee_basis"] == _BASIS
    assert metadata["provenance_assumptions"] == [_IDENTITY, _EXTERNAL]
    assert "provenance-assumed" in metadata["_tags"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            _W5 % ('4569:function(e,t,n){' + _AXIOS + '},8120:(e,t,n)=>{var r=n(4569);t.s={list:()=>r.Z.get("/orders"),'
                   'purge:i=>(0,r.Z)({url:"/admin/users/"+i,method:"delete"})}}'),
            [("api_endpoint", "/admin/users/${...}", "DELETE"), ("api_endpoint", "/orders", "GET")],
            id="webpack5-verb-and-config-call",
        ),
        pytest.param(
            _W5 % ('9669:function(e,t,n){e.exports=n(5113)},5113:function(e,t,n){' + _AXIOS_CJS + '},'
                   '8812:function(e,t,n){var r=n(9669),o=n.n(r);t.s=function(d){return o().post("/invoices",d)}}'),
            [("api_endpoint", "/invoices", "POST")],
            id="commonjs-reexport-through-the-getter-call",
        ),
        pytest.param(
            _W5 % ('5113:function(e,t,n){' + _AXIOS_CJS + '},'
                   '8812:function(e,t,n){var r=n(5113),o=n.n(r);t.s=function(d){return o.a.put("/profile",d)}}'),
            [("api_endpoint", "/profile", "PUT")],
            id="webpack4-getter-property",
        ),
        pytest.param(
            _W5 % ('5113:function(e,t,n){' + _AXIOS_CJS + '},8812:function(e,t,n){var r=n(5113);t.s=function(){return r.get("/catalog")}}'),
            [("api_endpoint", "/catalog", "GET")],
            id="commonjs-exports-object",
        ),
        pytest.param(
            '(window.webpackJsonp=window.webpackJsonp||[]).push([[3],{vDqi:function(e,t,n){e.exports=n("zuR4")},'
            'zuR4:function(e,t,n){' + _AXIOS_CJS + '},"9Xt1":function(e,t,n){var r=n("vDqi"),o=n.n(r);'
            't.s=function(i){return o()({url:"/tenants/"+i,method:"delete"})}}}]);',
            [("api_endpoint", "/tenants/${...}", "DELETE")],
            id="webpack4-hashed-identifier-ids",
        ),
        pytest.param(
            _W5 % ('4569:function(e,t,n){' + _AXIOS + '},7000:(e,t,n)=>{var q=n(4569);q.Z.post=function(){}},'
                   '8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.Z.get("/orders")}'),
            [("api_endpoint", "/orders", "GET")],
            id="a-write-of-another-verb-leaves-the-call",
        ),
    ],
)
def test_a_call_of_a_bundled_axios_export_is_a_lane_a_request(source: str, expected: list[tuple[str, str, str]]) -> None:
    rows = _rows(source)
    assert [(kind, value, method) for kind, value, method, _, _ in rows] == expected
    for row in rows:
        _assert_identified(row)


def test_the_base_url_the_file_assigns_once_is_applied() -> None:
    once = _W5 % ('4569:function(e,t,n){' + _AXIOS + '},8120:(e,t,n)=>{var r=n(4569);r.Z.defaults.baseURL="/api/v2";'
                  'r.Z.defaults.headers.common.Authorization="Bearer FAKE";t.s=()=>r.Z.get("/orders")}')
    (row,) = _rows(once)
    assert row[:3] == ("api_endpoint", "/api/v2/orders", "GET")
    _assert_identified(row)
    twice = once.replace('r.Z.defaults.baseURL="/api/v2";', 'r.Z.defaults.baseURL="/api/v2";r.Z.defaults.baseURL="/api/v3";')
    assert _summary(twice) == [("api_endpoint", "/orders", "GET")]


@pytest.mark.parametrize(
    "replacement",
    [
        pytest.param('7000:(e,t,n)=>{var q=n(4569);q.Z.get=function(u){return u}}', id="verb-through-another-binding"),
        pytest.param('7000:(e,t,n)=>{var q=n(4569);Object.defineProperty(q,"Z",{value:{}})}', id="export-defined-again"),
        pytest.param('7000:(e,t,n)=>{var q=n(4569);delete q.Z.get}', id="verb-deleted"),
        pytest.param('7000:(e,t,n)=>{var q=n(4569);[q.Z.get]=[function(){}]}', id="verb-destructured-into"),
    ],
)
def test_a_replacement_through_any_binding_keeps_the_call_a_candidate(replacement: str) -> None:
    source = _W5 % ('4569:function(e,t,n){' + _AXIOS + '},' + replacement + ',8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.Z.get("/orders")}')
    (row,) = [row for row in _rows(source) if row[1] == "/orders"]
    kind, _, method, confidence, metadata = row
    assert (kind, method, confidence) == ("request_site_candidate", "GET", "low")
    assert metadata["request_family"] == "axios"
    assert metadata["request_callee_basis"] == _BASIS
    assert "callee_replacement_unverified" in metadata["projection_assumptions"]


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(_W5 % ('4569:function(e,t,n){t.Z={AxiosError:1,isCancel:2,get:function(){}}},'
                            '8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.Z.get("/orders")}'), id="two-signatures"),
        pytest.param(_W5 % '8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.Z.get("/orders")}', id="module-in-another-file"),
        pytest.param(_W5 % ('4569:function(e,t,n){' + _AXIOS + '},8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.Z.get("/orders")}')
                     + _W5 % '4569:function(e,t,n){t.Z={}}', id="two-factories-for-one-id"),
        pytest.param(_W5 % ('4569:function(e,t,n){t.Z={get:function(u){return u},post:function(u){return u}}},'
                            '8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.Z.get("/orders")}'), id="same-verbs-no-signatures"),
        pytest.param(_W5 % ('4569:function(e,t,n){e.exports=n(4570)},4570:function(e,t,n){e.exports=n(4569)},'
                            '8120:(e,t,n)=>{var r=n(4569);t.s=()=>r.get("/orders")}'), id="re-export-cycle"),
    ],
)
def test_without_axios_identity_the_call_stays_a_module_convention_candidate(source: str) -> None:
    (row,) = _rows(source)
    kind, value, method, confidence, metadata = row
    assert (kind, value, method, confidence) == ("request_site_candidate", "/orders", "GET", "low")
    assert metadata["request_family"] == "http_client"
    assert metadata["request_callee_basis"] == "module_binding_convention"


def test_the_signature_scan_is_bounded_and_cached_per_file(monkeypatch: pytest.MonkeyPatch) -> None:
    source = _W5 % ('4569:function(e,t,n){' + _AXIOS + '},8120:(e,t,n)=>{var r=n(4569);t.s={a:()=>r.Z.get("/orders"),'
                    'b:()=>r.Z.post("/orders"),c:()=>r.Z.delete("/orders/1")}}')
    scans: list[tuple[int, str]] = []
    original = request_sites._Builder._module_scan

    def counted(self: Any, module_id: str) -> Any:
        if module_id not in self._module_scans:
            scans.append((id(self), module_id))
        return original(self, module_id)

    monkeypatch.setattr(request_sites._Builder, "_module_scan", counted)
    assert {row[0] for row in _rows(source)} == {"api_endpoint"}
    # Every call of the module in one inventory reuses that inventory's one scan of it.
    assert scans and len(scans) == len(set(scans))
    monkeypatch.setattr(request_sites, "_MAX_AXIOS_SCAN_NODES", 5)
    assert {row[0] for row in _rows(source)} == {"request_site_candidate"}
