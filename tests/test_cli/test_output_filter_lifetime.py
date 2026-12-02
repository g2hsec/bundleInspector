"""Isolated output filtering copies selected findings once, without changing policy."""

import pytest

import bundleInspector.cli as cli
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    RiskTier,
    Severity,
)


def _report():
    findings = [Finding(
        id=f"finding-{index}", rule_id="fixture", category=Category.CONFIG,
        severity=severity, risk_tier=tier, confidence=Confidence.HIGH,
        title="fixture", extracted_value="ordinary",
        evidence=Evidence(
            file_url="fixture.js", file_hash="a" * 64, line=4,
            snippet="one\ntwo\nthree\nfour\nfive\nsix\nseven", snippet_lines=(1, 7),
            ast_node_type="Literal", original_line=4,
        ),
        metadata={"nested": ["ordinary"], "ast_path": ["Program", "Literal"],
                  "original_snippet": "one\ntwo\nthree\nfour\nfive\nsix\nseven",
                  "original_snippet_lines": [1, 7], "matched_text": "fixture"},
    ) for index, (severity, tier) in enumerate([
        (Severity.INFO, RiskTier.P3), (Severity.MEDIUM, None), (Severity.CRITICAL, RiskTier.P1),
    ])]
    # Both occurrences must still receive their own independent filtered copy.
    findings.append(findings[0])
    return Report(
        id="filter-report", findings=findings,
        assets=[JSAsset(url="fixture.js", content=b"fixture", content_hash="a" * 64)],
        config={"shared": findings[0].metadata["nested"]},
    )


@pytest.mark.parametrize("min_severity", ["info", "medium", "critical"])
@pytest.mark.parametrize("min_risk_tier", ["P1", "P3"])
@pytest.mark.parametrize("include_snippets", [False, True])
@pytest.mark.parametrize("snippet_context_lines", [0, 3])
@pytest.mark.parametrize("include_ast", [False, True])
def test_output_filter_values_order_and_alias_isolation_match_legacy(
    min_severity, min_risk_tier, include_snippets, snippet_context_lines, include_ast,
):
    report = _report()
    before = report.model_dump()
    output = {
        "min_severity": min_severity, "min_risk_tier": min_risk_tier,
        "include_snippets": include_snippets, "snippet_context_lines": snippet_context_lines,
        "include_ast": include_ast,
    }
    expected = cli._apply_output_filters(report, cli.Config(output=output))
    actual = cli._apply_output_filters(
        report, cli.Config(output=output, performance={"execution": "isolated"}),
    )
    assert actual.model_dump() == expected.model_dump()
    assert report.model_dump() == before
    if expected is report:
        assert actual is report  # Existing fully permissive no-transform fast path.
        return
    assert actual is not report
    assert len({id(finding) for finding in actual.findings}) == len(actual.findings)
    if actual.findings:
        actual.findings[0].metadata["nested"][0] = "changed"
        assert actual.config["shared"] == ["ordinary"]
        assert all(f.metadata["nested"] == ["ordinary"] for f in actual.findings[1:])
    actual.assets[0].url = "changed"
    assert report.model_dump() == before


def test_only_selected_findings_are_copied_once(monkeypatch):
    report = _report()
    original = Finding.__deepcopy__
    copied = []

    def deepcopy(self, memo=None):
        copied.append(self.id)
        return original(self, memo)

    monkeypatch.setattr(Finding, "__deepcopy__", deepcopy)
    config = cli.Config(output={"min_severity": "critical"}, performance={"execution": "isolated"})
    filtered = cli._apply_output_filters(report, config)
    assert copied == ["finding-2"]
    assert [finding.id for finding in filtered.findings] == ["finding-2"]
    assert len(report.findings) == 4
    # Rendering filters must not hide findings from the original CI gate.
    with pytest.raises(SystemExit):
        cli._apply_fail_on_gate(report, "critical")


def test_custom_report_copy_override_keeps_legacy_call_shape():
    calls = []

    class CustomReport(Report):
        def model_copy(self, *, update=None, deep=False):
            calls.append((update, deep))
            return super().model_copy(update=update, deep=deep)

    report = CustomReport(**_report().model_dump())
    config = cli.Config(performance={"execution": "isolated"})
    filtered = cli._apply_output_filters(report, config)
    assert type(filtered) is CustomReport
    assert calls == [(None, True)]


def test_selected_copy_failure_preserves_original(monkeypatch):
    report = _report()
    before = report.model_dump()
    failure = MemoryError("PRIVATE_FILTER_COPY_ERROR")

    def fail(self, memo=None):
        raise failure

    monkeypatch.setattr(Finding, "__deepcopy__", fail)
    with pytest.raises(MemoryError) as caught:
        cli._apply_output_filters(report, cli.Config(performance={"execution": "isolated"}))
    assert caught.value is failure
    assert report.model_dump() == before
