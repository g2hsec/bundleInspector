"""WP-I I-01: published vendor documentation example credentials are likely-FP noise.

WP-C's SecretDetector recognizes the AWS documentation credentials (``AKIA...EXAMPLE``,
``...EXAMPLEKEY``), demotes them and tags them ``documentation_example``. The presentation layer
(``core.fp_annotate``) must then mark them as likely false positives so they are demoted to noise
(never dropped) and never presented as actionable first-party findings. Every credential-shaped value
here is a synthetic, non-functional fixture assembled from fragments.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.classifier.risk_model import classify_findings
from bundleInspector.config import Config
from bundleInspector.core.fp_annotate import annotate_false_positives
from bundleInspector.core.report_finalizer import _finalize_finding_annotations, finalize_report
from bundleInspector.core.triage import finding_is_noise
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_AWS_DOC_KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
_AWS_DOC_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"


class _Rows:
    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings


def _engine(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    ir = build_ir(parsed.ast, "https://app.example/static/js/main.js", "fixture-hash")
    context = AnalysisContext(
        file_url="https://app.example/static/js/main.js",
        file_hash="fixture-hash",
        source_content=source,
        is_first_party=True,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


def _documentation_finding(
    *,
    rule_id: str = "secret-detector",
    category: Category = Category.SECRET,
    value_type: str = "aws_access_key",
    tags: list[str] | None = None,
    metadata: dict[str, object] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        title="AWS Access Key ID",
        evidence=Evidence(
            file_url="https://app.example/static/js/main.js",
            file_hash="h",
            line=1,
            snippet=f'var ex="{_AWS_DOC_KEY_ID}";',
        ),
        extracted_value=_AWS_DOC_KEY_ID,
        value_type=value_type,
        tags=["aws", "documentation_example"] if tags is None else tags,
        metadata=(
            {
                "documentation_example": True,
                "documentation_example_provider": "aws",
                "pre_demotion_severity": "critical",
            }
            if metadata is None
            else metadata
        ),
    )


def test_detector_tagged_documentation_example_is_marked_likely_fp_without_dropping() -> None:
    finding = _documentation_finding()
    rows = _Rows([finding])

    assert annotate_false_positives(rows) == 1

    assert rows.findings == [finding]
    assert finding.metadata["likely_fp"] is True
    assert finding.metadata["fp_reason_code"] == "documentation_example"
    assert "documentation example" in finding.metadata["fp_reason"]
    # The detector's own evidence is untouched.
    assert finding.severity == Severity.LOW
    assert finding.metadata["pre_demotion_severity"] == "critical"
    assert finding_is_noise(finding)


def test_documentation_rule_takes_precedence_over_the_entropy_reason() -> None:
    finding = _documentation_finding(
        value_type="potential_secret",
        tags=["entropy", "entropy-no-context", "documentation_example"],
        metadata={
            "documentation_example": True,
            "documentation_example_provider": "aws",
            "downgrade_reason": "no_secret_context",
        },
    )
    finding.confidence = Confidence.LOW
    finding.extracted_value = _AWS_DOC_SECRET

    annotate_false_positives(_Rows([finding]))

    assert finding.metadata["fp_reason_code"] == "documentation_example"


@pytest.mark.parametrize(
    "overrides",
    [
        {"tags": ["aws"]},  # detector did not tag it
        {"metadata": {"documentation_example": "true"}},  # not the detector's boolean contract
        {"metadata": {}},  # tag without the metadata contract
        {"rule_id": "custom-rule"},  # not the built-in secret detector
        {"category": Category.ENDPOINT, "value_type": "api_endpoint"},
    ],
)
def test_incomplete_or_foreign_documentation_claims_are_not_noise(
    overrides: dict[str, Any],
) -> None:
    finding = _documentation_finding(**overrides)

    assert annotate_false_positives(_Rows([finding])) == 0
    assert "likely_fp" not in finding.metadata
    assert not finding_is_noise(finding)


def test_confirmed_documentation_tagged_finding_is_never_demoted() -> None:
    finding = _documentation_finding(
        metadata={"documentation_example": True, "confirmed": True},
    )

    assert annotate_false_positives(_Rows([finding])) == 0
    assert "likely_fp" not in finding.metadata


def test_journal_row_annotation_marks_the_documentation_example() -> None:
    finding = _documentation_finding()

    _vendor, likely_fp, _downloads, _adjustments = _finalize_finding_annotations(finding)

    assert likely_fp == 1
    assert finding.metadata["fp_reason_code"] == "documentation_example"
    assert finding.metadata["effective_noise"] is True


def test_engine_documentation_example_is_noise_and_real_key_stays_actionable() -> None:
    findings = _engine(f'var ex="{_AWS_DOC_KEY_ID}";\nvar live="{_AWS_KEY_ID}";\n')
    classify_findings(findings)
    report = Report(findings=findings)

    finalize_report(report)

    aws = {f.extracted_value: f for f in report.findings if f.value_type == "aws_access_key"}
    example, real = aws[_AWS_DOC_KEY_ID], aws[_AWS_KEY_ID]
    # Demoted, never dropped.
    assert "documentation_example" in example.tags
    assert example.metadata["likely_fp"] is True
    assert example.metadata["fp_reason_code"] == "documentation_example"
    assert example.metadata["effective_noise"] is True
    assert example.metadata["effective_severity"] == "info"
    assert example.metadata["effective_risk_tier"] == "P3"
    # The real-shaped key is not touched by the documentation rule.
    assert real.severity == Severity.CRITICAL
    assert "likely_fp" not in real.metadata
    assert real.metadata["effective_noise"] is False
    assert real.metadata["effective_risk_tier"] == "P0"


def test_bench_negative_file_shows_no_actionable_secret() -> None:
    """Shape of bench `i_secret_negatives.js`: the only secret finding is the documentation key."""
    source = (
        'var cfg={apiKey:"YOUR_API_KEY",secret:"<your-secret-here>",'
        'token:"xxxxxxxxxxxxxxxxxxxx",password:"password"};\n'
        f'var ex="{_AWS_DOC_KEY_ID}";\n'
        'var uuid="3f2504e0-4f89-41d3-9a0c-0305e82c3301";\n'
    )
    findings = _engine(source)
    classify_findings(findings)
    report = Report(findings=findings)

    finalize_report(report)

    actionable = [
        f for f in report.findings
        if f.category == Category.SECRET and not f.metadata.get("effective_noise")
    ]
    assert actionable == []
    assert any(
        f.extracted_value == _AWS_DOC_KEY_ID and f.metadata.get("effective_noise")
        for f in report.findings
    )
