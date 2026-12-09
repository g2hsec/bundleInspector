"""Report legibility layer: plain-language why/impact/fix, source->sink flow, highlighted snippet.
Pure presentation over a Finding -- must be accurate per category and never raise on odd data."""

from __future__ import annotations

import pytest

from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.explain import (
    BUILTIN_EXPLANATION_IDS,
    BUILTIN_FLOW_SOURCE_KINDS,
    explain_finding,
    explanation_key,
    explanation_params,
    flow_steps,
    highlight_snippet,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _f(cat, vt, *, meta=None, val="", snippet="", snippet_lines=(0, 0), line=1):
    return Finding(
        rule_id="r", category=cat, severity=Severity.HIGH, confidence=Confidence.HIGH,
        title=vt, value_type=vt, extracted_value=val, metadata=meta or {},
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=line,
                          snippet=snippet, snippet_lines=snippet_lines),
    )


@pytest.mark.parametrize("utf16", [False, True])
def test_megabyte_line_keeps_and_highlights_the_call_at_its_source_column(utf16):
    from bundleInspector.rules.base import AnalysisContext

    prefix = "a" * 799800 + ("😀" * 100 if utf16 else "b" * 200)
    source = prefix + "fetch(path)" + " " * 248600
    context = AnalysisContext("file:///dist.js", "", source)
    context.__dict__["_snippet_utf16"] = utf16
    column = 800000
    text, bounds = context.get_snippet(1, column=column)
    assert text.startswith("…") and "fetch(path)" in text and len(text) <= 504
    f = _f(Category.ENDPOINT, "api_endpoint", val="/elsewhere", snippet=text, snippet_lines=bounds)
    f.evidence.column = column
    f.evidence.snippet_column_offset = context.snippet_column_offset(1, column)
    f.evidence.snippet_column_utf16 = context.snippet_uses_utf16(1, column)
    assert "<mark>fetch</mark>" in highlight_snippet(f)


class TestExplainFinding:
    def test_legacy_api_remains_exactly_three_english_string_fields(self):
        explanation = explain_finding(_f(Category.SINK, "taint_flow"))

        assert set(explanation) == {"why", "impact", "fix"}
        assert all(isinstance(value, str) and value for value in explanation.values())

    def test_taint_flow_explains_the_xss_dataflow(self):
        e = explain_finding(_f(Category.SINK, "taint_flow"))
        assert "static analysis" in e["why"].lower()
        assert "not been verified" in e["why"].lower()
        assert "xss" in e["impact"].lower()
        assert e["fix"]  # non-empty remediation

    def test_secret_and_endpoint_have_distinct_framing(self):
        secret = explain_finding(_f(Category.SECRET, "potential_secret"))
        endpoint = explain_finding(_f(Category.ENDPOINT, "api_path"))
        assert "rotate" in secret["fix"].lower()
        # an endpoint is attack surface, explicitly NOT a vuln on its own
        assert "not a vulnerability" in endpoint["impact"].lower()

    def test_taint_flow_into_eval_is_code_injection_not_dom_xss(self):
        # over-fit fix: a taint_flow whose sink is eval() is code injection, not DOM-XSS
        e = explain_finding(_f(Category.SINK, "taint_flow",
                               meta={"sink": "eval()", "sink_source": "x", "source_kind": "url"}))
        assert "dompurify" not in e["fix"].lower()          # DOM fix is nonsensical for eval
        assert "eval" in e["fix"].lower() or "function" in e["fix"].lower()

    @pytest.mark.parametrize(
        ("sink", "expected_key"),
        [
            ("eval()", "finding.explanation.code_eval_sink"),
            ("location.href=", "finding.explanation.open_redirect"),
        ],
    )
    def test_taint_sink_override_has_specific_descriptor(self, sink, expected_key):
        finding = _f(Category.SINK, "taint_flow", meta={"sink": sink})

        assert explanation_key(finding) == expected_key
        assert explanation_params(finding) == {}

    def test_taint_flow_into_html_stays_dom_xss(self):
        e = explain_finding(_f(Category.SINK, "taint_flow",
                               meta={"sink": ".html()", "sink_source": "x", "source_kind": "ajax"}))
        assert "xss" in e["impact"].lower()

    def test_taint_flow_into_navigation_is_open_redirect(self):
        # a taint_flow into location.href / window.open is an open redirect, not DOM-XSS
        for sink in ("location.href=", "location.assign()", "window.open()", "location="):
            e = explain_finding(_f(Category.SINK, "taint_flow",
                                   meta={"sink": sink, "sink_source": "location.hash", "source_kind": "url"}))
            assert "redirect" in e["impact"].lower(), sink
            assert "dompurify" not in e["fix"].lower()   # DOM-sanitize fix is nonsensical here

    def test_client_route_gets_route_explanation_not_endpoint(self):
        # over-fit fix: client_route (value_type) wins over the endpoint category fallback
        e = explain_finding(_f(Category.ENDPOINT, "client_route"))
        assert "route" in e["why"].lower() and "server" in e["fix"].lower()

    @pytest.mark.parametrize("value_type", ("client_route",))
    def test_route_inventory_uses_client_route_descriptor(self, value_type):
        assert (
            explanation_key(_f(Category.ENDPOINT, value_type))
            == "finding.explanation.client_route"
        )

    @pytest.mark.parametrize(
        "value_type",
        ("client_route",),
    )
    def test_route_inventory_explanation_denies_server_and_reachability_claims(
        self,
        value_type,
    ):
        finding = _f(Category.ENDPOINT, value_type)
        explanation = explain_finding(finding)
        baseline = explain_finding(_f(Category.ENDPOINT, "client_route"))
        encoded = " ".join(explanation.values()).lower()
        report = Report(findings=[finding])
        report.compute_summary()
        fragment = build_view_model(report)["fragments"]["0"]

        assert explanation == baseline
        assert {
            field: fragment[field]
            for field in ("why", "impact", "fix")
        } == explanation
        assert "not a server api" in encoded
        assert "reachability" in encoded
        assert "not assessed" in encoded

    def test_page_filename_is_a_module_reference_not_a_route_definition(self):
        finding = _f(Category.ENDPOINT, "nextjs_page")
        assert explanation_key(finding) == "finding.explanation.module_reference"
        assert "does not define a client route" in explain_finding(finding)["impact"]

    @pytest.mark.parametrize("value_type", ("route_path", "chunk_route"))
    def test_path_patterns_keep_location_clue_explanations(self, value_type):
        finding = _f(Category.ENDPOINT, value_type)
        assert explanation_key(finding) == "finding.explanation.api_path"
        assert "location clue" in explain_finding(finding)["impact"].lower()

    def test_unknown_value_type_falls_back_to_category(self):
        # a value_type with no specific entry still gets a sensible sink-level explanation
        e = explain_finding(_f(Category.SINK, "some_new_sink_kind"))
        assert e["why"] and e["impact"] and e["fix"]

    def test_unknown_value_type_keeps_raw_legacy_path(self):
        finding = _f(Category.SINK, "custom_sink")

        assert explanation_key(finding) is None
        assert explanation_params(finding) == {}
        assert set(explain_finding(finding)) == {"why", "impact", "fix"}

    def test_custom_rule_tag_disables_builtin_taint_descriptor(self):
        finding = _f(Category.SINK, "taint_flow")
        finding.tags = ["custom_rule"]

        assert explanation_key(finding) is None

    def test_never_raises(self):
        # a finding-like object missing fields must not crash the explainer
        class Bare:
            value_type = None
            category = None
        e = explain_finding(Bare())  # type: ignore[arg-type]
        assert set(e) == {"why", "impact", "fix"}


class TestFlowSteps:
    def test_taint_flow_builds_source_value_sink(self):
        f = _f(Category.SINK, "taint_flow", meta={
            "source_kind": "filereader", "source_line": 239, "sink": ".attr(src)",
            "sink_attr": "src", "sink_line": 240, "sink_source": "e.target.result"})
        steps = flow_steps(f)
        assert [s["kind"] for s in steps] == ["source", "value", "sink"]
        assert steps[0]["label"] == "Uploaded file (FileReader)" and steps[0]["line"] == 239
        assert steps[0]["label_key"] == "flow.source.filereader"
        assert steps[1]["label"] == "e.target.result"
        assert "attr 'src'" in steps[2]["label"] and steps[2]["line"] == 240

    def test_unknown_source_keeps_raw_label_without_descriptor(self):
        finding = _f(
            Category.SINK,
            "taint_flow",
            meta={"source_kind": "custom_stream", "sink": "innerHTML="},
        )

        source = flow_steps(finding)[0]
        assert source["label"] == "custom stream"
        assert "label_key" not in source

    def test_non_taint_has_no_flow(self):
        assert flow_steps(_f(Category.ENDPOINT, "api_path")) == []

    def test_missing_value_omits_value_step(self):
        f = _f(Category.SINK, "taint_flow", meta={
            "source_kind": "dom_input", "sink": "innerHTML=", "sink_line": 10})
        assert [s["kind"] for s in flow_steps(f)] == ["source", "sink"]

    def test_builtin_registries_are_non_empty_and_match_descriptor_namespaces(self):
        assert "taint_flow" in BUILTIN_EXPLANATION_IDS
        assert "filereader" in BUILTIN_FLOW_SOURCE_KINDS


class TestHighlightSnippet:
    def test_line_numbers_and_token_highlight(self):
        f = _f(Category.SINK, "taint_flow", val="e.target.result",
               meta={"sink_source": "e.target.result"},
               snippet='const reader = new FileReader();\n$img.attr("src", e.target.result);',
               snippet_lines=(239, 240))
        html = highlight_snippet(f)
        assert "<mark>e.target.result</mark>" in html   # the matched value is highlighted
        assert '<span class="ln">239</span>' in html    # real starting line number
        assert "cl hl" in html                           # the offending line is marked

    def test_empty_snippet_returns_empty(self):
        assert highlight_snippet(_f(Category.SINK, "dom_html_sink")) == ""

    def test_html_is_escaped(self):
        f = _f(Category.SINK, "dom_html_sink",
               snippet='el.innerHTML = "<img src=x onerror=alert(1)>";',
               snippet_lines=(5, 5))
        html = highlight_snippet(f)
        assert "&lt;img" in html and "<img src=x" not in html  # no raw HTML injection

    def test_never_raises_on_odd_data(self):
        class Bare:
            evidence = None
        assert highlight_snippet(Bare()) == ""  # type: ignore[arg-type]
