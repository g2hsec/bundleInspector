"""F02-5: the per-file bundler module-export index and same-file request resolution."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.module_exports import (
    MAX_VALUE_ITEMS,
    RESOLUTION_METADATA_KEY,
    AppliedReference,
    apply_resolution,
    module_export_index,
    module_export_summary,
    update_request_reconstruction,
)
from bundleInspector.storage.models import Category, Confidence, Finding, Severity

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"
_URL = "https://cdn.example.com/static/js/179.chunk.js"


def _context(source: str, url: str = _URL) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, url, file_hash)
    return ir, AnalysisContext(file_url=url, file_hash=file_hash, source_content=source)


def _analyze(source: str, url: str = _URL) -> tuple[list[Finding], Any, AnalysisContext]:
    ir, context = _context(source, url)
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context), ir, context


def _endpoint(findings: list[Finding]) -> Finding:
    (endpoint,) = [finding for finding in findings if finding.value_type == "api_endpoint"]
    return endpoint


def test_same_chunk_export_resolves_the_url_and_the_exported_header() -> None:
    source = (FIXTURES / "user_snippet_a_imported.js").read_text(encoding="utf-8")

    findings, ir, context = _analyze(source)

    endpoint = _endpoint(findings)
    assert endpoint.extracted_value == "https://api.example.com/v1/lan001A05"
    assert endpoint.title == "API Endpoint: POST https://api.example.com/v1/lan001A05"
    contract = endpoint.metadata["request_contract"]
    assert contract["url"] == "https://api.example.com/v1/lan001A05"
    assert contract["headers"] == {"Content-Type": "application/json", "Group-Seq": "group-7"}
    # the resolved URL has no placeholder segment left to report as a path parameter
    assert "path_parameter" not in endpoint.tags
    assert "path_params" not in endpoint.metadata
    resolution = endpoint.metadata[RESOLUTION_METADATA_KEY]
    assert resolution["basis"] == "module_export"
    assert resolution["confidence"] == "high"
    assert [
        (item["target"], item["expr"], item["module_id"], item["path"], item["location"])
        for item in resolution["references"]
    ] == [
        ("url", "ue", "5678", ["Z", "API_BASE_URL"], {"asset_url": _URL, "line": 5, "column": 28}),
        ("header", "Ge", "5678", ["Z", "GROUP_SEQ"], {"asset_url": _URL, "line": 5, "column": 69}),
    ]
    summary = module_export_summary(ir, context)
    assert summary is not None
    # resolved inside the file: nothing is left for the linker
    assert "unresolved" not in summary and "rewrites" not in summary
    assert summary["chunk_globals"] == ["webpackChunkapp"]


def test_reference_to_a_module_of_another_chunk_waits_for_the_linker() -> None:
    source = (FIXTURES / "user_snippet_a_split" / "412.chunk.js").read_text(encoding="utf-8")

    findings, ir, context = _analyze(source)

    endpoint = _endpoint(findings)
    assert endpoint.extracted_value == "${...}/lan001A05"
    assert RESOLUTION_METADATA_KEY not in endpoint.metadata
    summary = module_export_summary(ir, context)
    assert summary is not None
    assert summary["unresolved"] == [
        {
            "placeholder": "${...}", "kind": "module_export", "module_id": "5678",
            "path": ["Z", "API_BASE_URL"], "expr": "ue", "finding_ids": [endpoint.id],
        },
        {
            "placeholder": "${...}", "kind": "module_export", "module_id": "5678",
            "path": ["Z", "GROUP_SEQ"], "expr": "Ge", "finding_ids": [endpoint.id],
        },
    ]
    (rewrite,) = summary["rewrites"]
    assert rewrite["finding_id"] == endpoint.id
    assert rewrite["value"] == "${...}/lan001A05"
    assert rewrite["url"][1] == "/lan001A05"
    assert rewrite["contract_url"] is True
    assert rewrite["severity"] == "info"
    assert [header["name"] for header in rewrite["headers"]] == ["Group-Seq"]
    assert "modules" not in summary


def test_index_recognizes_the_webpack_registration_forms() -> None:
    source = """
(self.webpackChunkshop = self.webpackChunkshop || []).push([[1], {
  10: (e, t, n) => {
    n.d(t, { Z: () => r, b: () => "https://b.example.com" });
    const r = { api: `https://api.example.com/${"v2"}`, retries: 3, beta: !0, tags: ["a", "b"] };
  },
  11: function (e, t, n) {
    n.d(t, "a", function () { return c; });
    var c = "https://legacy.example.com";
  },
  12: function (e, t) { t.Z = { root: "https://" + "z.example.com" }; },
  13: function (e) { e.exports = { url: "".concat("https://cjs.example.com", "/v1") }; },
  14: function (module) { module.exports = "https://whole.example.com"; },
  15: function (e, t, n) { n.d(t, { Q: () => o.Z }); var o = n(10); }
}]);
!function (e) { return e; }([function (e, t, n) { t.API = "https://array.example.com"; }]);
"""
    ir, context = _context(source)

    index = module_export_index(ir, context)

    assert index is not None
    assert index.chunk_globals == ("webpackChunkshop",)
    assert index.values() == {
        "0": {("API",): "https://array.example.com"},
        "10": {
            ("Z",): {
                "api": "https://api.example.com/v2", "beta": True, "retries": 3, "tags": ["a", "b"],
            },
            ("b",): "https://b.example.com",
        },
        "11": {("a",): "https://legacy.example.com"},
        "12": {("Z",): {"root": "https://z.example.com"}},
        "13": {(): {"url": "https://cjs.example.com/v1"}},
        "14": {(): "https://whole.example.com"},
        "15": {},
    }
    # module 15 re-exports module 10's `Z`
    assert index.modules["15"][("Q",)].forward == ("10", ("Z",))
    assert not index.conflicts


def test_index_records_rollup_and_vite_exports_under_the_file_url() -> None:
    source = (
        'const a = { API_BASE_URL: "https://api.example.com/v1" };\n'
        'const k = "secret-free-label";\n'
        "export { a as B, k };\n"
        'export const C = "https://c.example.com";\n'
    )
    ir, context = _context(source, "https://cdn.example.com/assets/index-1a2b3c.js?v=1")

    index = module_export_index(ir, context)

    assert index is not None
    assert index.esm_module_id == "https://cdn.example.com/assets/index-1a2b3c.js"
    assert index.values() == {
        "https://cdn.example.com/assets/index-1a2b3c.js": {
            ("B",): {"API_BASE_URL": "https://api.example.com/v1"},
            ("C",): "https://c.example.com",
            ("k",): "secret-free-label",
        },
    }


def test_static_values_are_bounded_by_depth_and_item_count() -> None:
    deep = "{ v: \"leaf\" }"
    for _ in range(9):
        deep = "{ n: " + deep + " }"
    wide = ", ".join(f"k{index}: {index}" for index in range(MAX_VALUE_ITEMS + 40))
    source = (
        "(self.webpackChunkapp = self.webpackChunkapp || []).push([[1], {\n"
        f"  1: function (e, t) {{ t.deep = {deep}; t.wide = {{ {wide} }}; t.ok = {{ n: {{ v: 1 }} }}; }}\n"
        "}]);\n"
    )
    ir, context = _context(source)

    index = module_export_index(ir, context)

    assert index is not None
    exports = index.modules["1"]
    # depth 8: the leaf under ten nested objects is not a static value (nothing else is left)
    assert ("deep",) not in exports
    assert len(exports[("wide",)].leaves) == MAX_VALUE_ITEMS
    assert exports[("ok",)].leaves[("n", "v")].value == 1


def test_mutated_or_escaping_exports_are_not_high_confidence() -> None:
    source = """
(self.webpackChunkapp = self.webpackChunkapp || []).push([[1], {
  1: function (e, t, n) {
    n.d(t, { A: () => a, B: () => b, C: () => c });
    var a = { u: "https://a.example.com", keep: "k" };
    a.u = location.origin;
    var b = { u: "https://b.example.com" };
    register(b);
    var c = { u: "https://c.example.com" };
    Object.assign(c, window.overrides);
  }
}]);
"""
    ir, context = _context(source)

    index = module_export_index(ir, context)

    assert index is not None
    exports = index.modules["1"]
    # a written member is not a static value; the rest of the object still is
    assert set(exports[("A",)].leaves) == {("keep",)}
    assert exports[("A",)].confidence == "medium"
    # an object passed to other code may be changed there
    assert exports[("B",)].leaves[("u",)].value == "https://b.example.com"
    assert exports[("B",)].confidence == "medium"
    # `Object.assign` may replace any member
    assert ("C",) not in exports


def test_a_module_registered_twice_with_different_values_is_a_conflict() -> None:
    source = """
(self.webpackChunkapp = self.webpackChunkapp || []).push([[1], {
  5678: function (e, A, t) { t.d(A, { Z: () => r }); var r = { API_BASE_URL: "https://one.example.com" }; }
}]);
(self.webpackChunkapp = self.webpackChunkapp || []).push([[2], {
  5678: function (e, A, t) { t.d(A, { Z: () => r }); var r = { API_BASE_URL: "https://two.example.com" }; },
  1234: function (e, A, t) {
    var ue = t(5678).Z.API_BASE_URL;
    A.default = function () { return fetch(ue + "/lan001A05", { method: "POST" }); };
  }
}]);
"""
    findings, ir, context = _analyze(source)

    endpoint = _endpoint(findings)
    assert endpoint.extracted_value == "${...}/lan001A05"
    summary = module_export_summary(ir, context)
    assert summary is not None
    assert summary["conflicts"] == ["5678"]
    assert [item["module_id"] for item in summary["unresolved"]] == ["5678"]


def test_a_whole_dynamic_target_is_rewritten_only_when_it_is_one_reference() -> None:
    template = """
(self.webpackChunkapp = self.webpackChunkapp || []).push([[1], {
  5678: function (e, A, t) { t.d(A, { Z: () => r }); var r = { URL: "https://api.example.com/v1/ping" }; },
  1234: function (e, A, t) {
    A.default = function () { return fetch(TARGET); };
  }
}]);
"""
    findings, _, _ = _analyze(template.replace("TARGET", "t(5678).Z.URL"))
    assert _endpoint(findings).extracted_value == "https://api.example.com/v1/ping"

    findings, _, _ = _analyze(template.replace("TARGET", "t(5678).Z.URL + location.search"))
    values = [finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"]
    assert "https://api.example.com/v1/ping" not in values


def test_endpoint_category_off_produces_no_index_work() -> None:
    source = (FIXTURES / "user_snippet_a_imported.js").read_text(encoding="utf-8")
    ir, context = _context(source)
    config = Config().rules
    config.enabled_categories = ["secret"]
    engine = RuleEngine(config)
    engine.register_defaults()

    engine.analyze(ir, context)

    assert context.module_export_facts is None


def _applied(**overrides: Any) -> AppliedReference:
    values: dict[str, Any] = {
        "expr": "ue", "module_id": "5678", "path": ("Z", "API_BASE_URL"), "placeholder": "${...}",
        "value": "https://api.example.com/v1", "asset_url": _URL, "line": 5, "column": 28,
        "confidence": "high", "target": "url",
    }
    values.update(overrides)
    return AppliedReference(**values)


def test_request_reconstruction_follows_the_c1_contract() -> None:
    reconstruction = {
        "method": {"value": "POST", "source": "literal"},
        "url": {
            "template": "{{ue}}/lan001A05",
            "parts": [
                {"kind": "placeholder", "token": "ue", "expr": "ue"},
                {"kind": "literal", "text": "/lan001A05"},
            ],
            "resolution": "unresolved",
            "variants": [],
            "variants_truncated": False,
            "absolute": [
                {"url": "https://guess.example.com/lan001A05", "basis": "base_candidate",
                 "basis_detail": "url_literal", "target_ids": [], "confidence": "low"},
                {"url": "https://literal.example.com/lan001A05", "basis": "literal",
                 "target_ids": [], "confidence": "high"},
            ],
            "absolute_total": 2,
        },
        "headers": [
            {"name": "Content-Type", "value": "application/json", "source": "literal"},
            {"name": "Group-Seq", "value": "{{Ge}}", "source": "unresolved", "expr": "Ge"},
        ],
        "placeholders": [
            {"token": "ue", "expr": "ue", "reason": "unresolved_binding", "candidates": []},
            {"token": "Ge", "expr": "Ge", "reason": "unresolved_binding", "candidates": []},
            {"token": "id", "expr": "id", "reason": "caller_argument", "candidates": []},
        ],
    }

    updated = update_request_reconstruction(
        reconstruction,
        [_applied(), _applied(expr="Ge", path=("Z", "GROUP_SEQ"), value="group-7", column=69,
                              target="header", header="Group-Seq")],
        target_ids=["t2", "t1"],
    )

    url = updated["url"]
    assert url["template"] == "https://api.example.com/v1/lan001A05"
    assert url["parts"] == [{"kind": "literal", "text": "https://api.example.com/v1/lan001A05"}]
    assert url["resolution"] == "resolved"
    # README §4.3 order: literal, module_export, ..., base_candidate
    assert [item["basis"] for item in url["absolute"]] == ["literal", "module_export", "base_candidate"]
    assert url["absolute"][1] == {
        "url": "https://api.example.com/v1/lan001A05",
        "basis": "module_export",
        "basis_location": {"asset_url": _URL, "line": 5, "column": 28},
        "target_ids": ["t1", "t2"],
        "confidence": "high",
    }
    assert url["absolute_total"] == 3
    assert updated["headers"][1] == {
        "name": "Group-Seq", "value": "group-7", "source": "module_export", "expr": "Ge",
    }
    assert [item["token"] for item in updated["placeholders"]] == ["id"]
    # the input is not modified, and linking the same reference again adds nothing
    assert reconstruction["url"]["resolution"] == "unresolved"
    again = update_request_reconstruction(updated, [_applied()])
    assert again["url"]["absolute_total"] == 3


def test_reconstruction_stays_absent_and_assumptions_cap_confidence() -> None:
    result = RuleResult(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.INFO,
        confidence=Confidence.HIGH, title="API Endpoint: GET ${...}/x", description="",
        extracted_value="${...}/x", value_type="api_endpoint", line=1, column=0,
        metadata={"request_contract": {"url": "${...}/x", "headers": {},
                                       "notes": ["URL remained dynamic after bounded static resolution"]}},
    )

    apply_resolution(
        result, "${...}/x", "https://api.example.com/x", {}, [_applied(confidence="medium")],
        dict(result.metadata["request_contract"]),
    )

    assert result.extracted_value == "https://api.example.com/x"
    assert result.title == "API Endpoint: GET https://api.example.com/x"
    assert "request_reconstruction" not in result.metadata
    assert result.metadata["request_contract"]["notes"] == []
    assert result.confidence == Confidence.MEDIUM
    assert result.metadata[RESOLUTION_METADATA_KEY]["confidence"] == "medium"


def test_esm_import_reference_names_the_resolved_chunk_url() -> None:
    source = (
        'import { B as c } from "./index-1a2b3c.js";\n'
        'export function load() { return fetch(c.API_BASE_URL + "/lan001A05"); }\n'
    )
    findings, ir, context = _analyze(source, "https://cdn.example.com/assets/page-9f.js")

    summary = module_export_summary(ir, context)

    assert _endpoint(findings).extracted_value == "${...}/lan001A05"
    assert summary is not None
    assert [(item["module_id"], item["path"]) for item in summary["unresolved"]] == [
        ("https://cdn.example.com/assets/index-1a2b3c.js", ["B", "API_BASE_URL"]),
    ]
