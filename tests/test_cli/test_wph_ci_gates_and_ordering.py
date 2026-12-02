"""WP-H CLS-03 (--fail-on documentation, --fail-on-tier) and OUT-03 (tier-first console order)."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.core.report_finalizer import finalize_report_for_output
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)


def _finding(
    title: str,
    *,
    category: Category = Category.ENDPOINT,
    value_type: str = "api_endpoint",
    severity: Severity = Severity.INFO,
    confidence: Confidence = Confidence.HIGH,
    value: str = "/api/status",
    metadata: dict[str, object] | None = None,
    tags: list[str] | None = None,
    file_url: str = "https://app.example/app.js",
) -> Finding:
    finding = Finding(
        rule_id="wph-gate",
        category=category,
        severity=severity,
        confidence=confidence,
        title=title,
        description="d",
        evidence=Evidence(file_url=file_url, file_hash="h", line=1),
        extracted_value=value,
        value_type=value_type,
        metadata={"is_first_party": True, **(metadata or {})},
        tags=tags or [],
    )
    RiskClassifier().classify(finding)
    return finding


def _confirmed_flow(title: str = "flow") -> Finding:
    return _finding(
        title,
        category=Category.SINK,
        value_type="taint_flow",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        value="URL/location -> innerhtml=",
        metadata={"source_kind": "location", "confirmed": True, "evidence": "confirmed",
                  "security_impact": "unverified"},
        tags=["taint_flow", "dataflow_xss", "source:location"],
    )


_VENDOR_FILE = "https://cdn.example/jquery.min.js"


def _internal_domain(title: str = "domain", *, file_url: str = "https://app.example/app.js") -> Finding:
    return _finding(title, category=Category.DOMAIN, value_type="internal_domain",
                    severity=Severity.MEDIUM, value="admin.corp.local", file_url=file_url)


def _report(*findings: Finding) -> Report:
    report = Report(job_id="wph-gates", findings=list(findings))
    finalize_report_for_output(report)
    report.compute_summary()
    # The console summary returns early for an empty asset inventory; one analyzed file suffices.
    report.summary.total_js_files = 1
    return report


@pytest.fixture
def console_buffer(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    buffer = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=buffer, width=200, color_system=None))
    return buffer


def test_ci_gates_are_a_noop_when_unset() -> None:
    cli_module._apply_ci_gates(_report(_confirmed_flow()), None, None)


def test_fail_on_alone_keeps_the_exact_legacy_gate_behavior(console_buffer: io.StringIO) -> None:
    report = _report(_confirmed_flow())

    with pytest.raises(SystemExit) as legacy:
        cli_module._apply_fail_on_gate(report, "high")
    legacy_output = console_buffer.getvalue()
    console_buffer.truncate(0)
    console_buffer.seek(0)
    with pytest.raises(SystemExit) as combined:
        cli_module._apply_ci_gates(report, "high", None)

    assert legacy.value.code == combined.value.code == 2
    assert console_buffer.getvalue() == legacy_output
    assert "effective severity >= high" in legacy_output
    cli_module._apply_ci_gates(report, "critical", None)


def test_fail_on_tier_gates_on_the_effective_tier(console_buffer: io.StringIO) -> None:
    flow_report = _report(_confirmed_flow())
    domain_report = _report(_internal_domain())

    with pytest.raises(SystemExit) as gate:
        cli_module._apply_ci_gates(flow_report, None, "P1")
    assert gate.value.code == 2
    assert "fail-on-tier gate: 1 finding(s) at effective risk tier P1 or above" in (
        console_buffer.getvalue()
    )
    cli_module._apply_ci_gates(flow_report, None, "P0")
    cli_module._apply_ci_gates(domain_report, None, "P1")
    with pytest.raises(SystemExit):
        cli_module._apply_ci_gates(domain_report, None, "p2")


def test_fail_on_tier_ignores_demoted_noise_and_caps_low_confidence() -> None:
    vendor = _report(_internal_domain(file_url=_VENDOR_FILE))
    assert vendor.findings[0].risk_tier is RiskTier.P2
    assert vendor.findings[0].metadata["third_party_file"]
    cli_module._apply_ci_gates(vendor, None, "P2")

    low_confidence_secret = _finding(
        "secret", category=Category.SECRET, value_type="aws_access_key",
        severity=Severity.CRITICAL, confidence=Confidence.LOW, value="AKIA0000000000000000",
    )
    assert low_confidence_secret.risk_tier is RiskTier.P1
    capped = _report(low_confidence_secret)
    cli_module._apply_ci_gates(capped, None, "P1")
    with pytest.raises(SystemExit):
        cli_module._apply_ci_gates(capped, None, "P2")


def test_both_gates_report_every_match_and_exit_once(console_buffer: io.StringIO) -> None:
    report = _report(_confirmed_flow())

    with pytest.raises(SystemExit) as gate:
        cli_module._apply_ci_gates(report, "high", "P1")

    output = console_buffer.getvalue()
    assert gate.value.code == 2
    assert "fail-on gate" in output and "fail-on-tier gate" in output


def test_invalid_tier_threshold_is_a_noop() -> None:
    cli_module._apply_ci_gates(_report(_confirmed_flow()), None, "P3")
    cli_module._apply_ci_gates(_report(_confirmed_flow()), None, "bogus")


@pytest.mark.parametrize("command", ["scan", "analyze"])
def test_help_documents_effective_severity_and_the_tier_gate(command: str) -> None:
    result = CliRunner().invoke(cli_module.main, [command, "--help"], terminal_width=400)

    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert re.search(r"--fail-on-tier \[p0\|p1\|p2\]", text, re.IGNORECASE)
    assert "EFFECTIVE SEVERITY" in text
    assert "not the P0-P3 risk tier" in text
    assert "EFFECTIVE RISK TIER" in text


def test_analyze_command_applies_the_tier_gate_after_publishing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_local_analysis(*args: object, **kwargs: object) -> Report:
        return Report(job_id="wph-cli", findings=[_confirmed_flow()])

    published: list[Path] = []
    monkeypatch.setattr(cli_module, "_run_local_analysis", fake_local_analysis)
    monkeypatch.setattr(
        cli_module, "atomic_publish_text", lambda path, payload: published.append(Path(path)),
    )
    target = tmp_path / "bundle"
    target.mkdir()
    output = tmp_path / "out.json"

    gated = CliRunner().invoke(
        cli_module.main,
        ["analyze", str(target), "--quiet", "--output", str(output), "--fail-on-tier", "P1"],
    )
    passed = CliRunner().invoke(
        cli_module.main,
        ["analyze", str(target), "--quiet", "--output", str(output), "--fail-on-tier", "P0"],
    )
    legacy = CliRunner().invoke(
        cli_module.main,
        ["analyze", str(target), "--quiet", "--output", str(output), "--fail-on", "critical"],
    )

    assert gated.exit_code == 2, gated.output
    assert passed.exit_code == 0, passed.output
    assert legacy.exit_code == 0, legacy.output
    assert published == [output, output, output]


def test_console_orders_by_effective_tier_then_score(console_buffer: io.StringIO) -> None:
    plain = _finding("plain-get-endpoint", value="/api/status")
    post = _finding("post-endpoint", value="/api/orders", metadata={"method": "POST"})
    flow = _confirmed_flow("confirmed-flow")
    secret = _finding("medium-secret", category=Category.SECRET, value_type="generic_secret",
                      severity=Severity.MEDIUM, confidence=Confidence.HIGH, value="s3cr3t-value-1")
    vendor = _internal_domain("vendor-domain", file_url=_VENDOR_FILE)
    report = _report(plain, vendor, post, secret, flow)

    cli_module._print_summary(report)

    output = console_buffer.getvalue()
    positions = [output.index(title) for title in
                 ("confirmed-flow", "post-endpoint", "medium-secret", "plain-get-endpoint",
                  "vendor-domain")]
    assert positions == sorted(positions)
    assert "highest risk first" in output


def test_tier_leads_the_order_even_for_legacy_unbanded_scores() -> None:
    legacy_p0 = _finding("legacy-p0", category=Category.SECRET, value_type="github_pat",
                         severity=Severity.CRITICAL)
    legacy_p0.risk_tier = RiskTier.P0
    legacy_p0.risk_score = 6.0
    legacy_p1 = _finding("legacy-p1", category=Category.SECRET, value_type="github_pat",
                         severity=Severity.HIGH)
    legacy_p1.risk_tier = RiskTier.P1
    legacy_p1.risk_score = 6.5
    untiered = _finding("untiered")
    untiered.risk_tier = None
    untiered.risk_score = 9.9

    ordered = sorted([untiered, legacy_p1, legacy_p0], key=cli_module._console_risk_order_key)

    assert [finding.title for finding in ordered] == ["legacy-p0", "legacy-p1", "untiered"]
