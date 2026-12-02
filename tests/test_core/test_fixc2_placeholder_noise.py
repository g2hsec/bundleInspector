"""FIX-C2 item (2): a provider-shaped placeholder fill is likely-FP noise; a default password is not.

The SecretDetector demotes a provider-shaped value whose generated part is a fill
(``AKIAXXXXXXXXXXXXXXXX``) and tags it ``placeholder_credential`` (FIX-C S-3c). Like a published
documentation example (Rule E) such a value cannot be a functional credential, so the presentation
layer (``core.fp_annotate`` Rule F) marks it a likely false positive -- never dropped, the detector's
evidence untouched. An exact ``changeme`` (``default_credential``) is a functional default password
and deliberately stays actionable. Every credential-shaped value is a synthetic, non-functional
fixture assembled from fragments.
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

_AWS_PLACEHOLDER = "AKIA" + "X" * 16
_AWS_ZERO_FILL = "AKIA" + "0" * 15 + "1"
_STRIPE_PLACEHOLDER = "sk" + "_live_" + "0" * 24
_AWS_DOC_KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"
_DEFAULT_PASSWORD = "change" + "me"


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


def _finalized(source: str) -> list[Finding]:
    findings = _engine(source)
    classify_findings(findings)
    report = Report(findings=findings)
    finalize_report(report)
    return list(report.findings)


def _placeholder_finding(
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
            snippet=f'var k="{_AWS_PLACEHOLDER}";',
        ),
        extracted_value=_AWS_PLACEHOLDER,
        value_type=value_type,
        tags=["aws", "placeholder_credential"] if tags is None else tags,
        metadata=(
            {"placeholder_credential": True, "pre_demotion_severity": "critical"}
            if metadata is None
            else metadata
        ),
    )


def test_detector_tagged_placeholder_is_marked_likely_fp_without_dropping() -> None:
    finding = _placeholder_finding()
    rows = _Rows([finding])

    assert annotate_false_positives(rows) == 1

    assert rows.findings == [finding]
    assert finding.metadata["likely_fp"] is True
    assert finding.metadata["fp_reason_code"] == "placeholder_credential"
    assert "placeholder" in finding.metadata["fp_reason"]
    assert finding.severity == Severity.LOW
    assert finding.metadata["pre_demotion_severity"] == "critical"
    assert finding_is_noise(finding)


@pytest.mark.parametrize(
    "overrides",
    [
        {"tags": ["aws"]},  # detector did not tag it
        {"metadata": {"placeholder_credential": "true"}},  # not the detector's boolean contract
        {"metadata": {}},  # tag without the metadata contract
        {"rule_id": "custom-rule"},  # not the built-in secret detector
        {"category": Category.ENDPOINT, "value_type": "api_endpoint"},
        {"metadata": {"placeholder_credential": True, "confirmed": True}},
    ],
)
def test_incomplete_foreign_or_confirmed_placeholder_claims_are_not_noise(
    overrides: dict[str, Any],
) -> None:
    finding = _placeholder_finding(**overrides)

    assert annotate_false_positives(_Rows([finding])) == 0
    assert "likely_fp" not in finding.metadata
    assert not finding_is_noise(finding)


def test_documentation_example_reason_takes_precedence() -> None:
    finding = _placeholder_finding(
        tags=["aws", "documentation_example", "placeholder_credential"],
        metadata={"documentation_example": True, "placeholder_credential": True},
    )

    annotate_false_positives(_Rows([finding]))

    assert finding.metadata["fp_reason_code"] == "documentation_example"


def test_default_credential_is_not_a_likely_false_positive() -> None:
    finding = _placeholder_finding(
        value_type="generic_secret",
        tags=["secret", "default_credential"],
        metadata={"default_credential": True, "pre_demotion_severity": "medium"},
    )

    assert annotate_false_positives(_Rows([finding])) == 0
    assert "likely_fp" not in finding.metadata
    assert not finding_is_noise(finding)


def test_journal_row_annotation_marks_the_placeholder() -> None:
    finding = _placeholder_finding()

    _vendor, likely_fp, _downloads, _adjustments = _finalize_finding_annotations(finding)

    assert likely_fp == 1
    assert finding.metadata["fp_reason_code"] == "placeholder_credential"
    assert finding.metadata["effective_noise"] is True


@pytest.mark.parametrize(
    ("value", "value_type"),
    [
        (_AWS_PLACEHOLDER, "aws_access_key"),
        (_AWS_ZERO_FILL, "aws_access_key"),
        (_STRIPE_PLACEHOLDER, "stripe_secret_key"),
    ],
)
def test_engine_placeholder_is_noise_and_real_key_stays_actionable(value: str, value_type: str) -> None:
    findings = _finalized(f'var ph="{value}";\nvar live="{_AWS_KEY_ID}";\n')

    by_value = {f.extracted_value: f for f in findings if f.category == Category.SECRET}
    placeholder, real = by_value[value], by_value[_AWS_KEY_ID]
    # Demoted and marked, never dropped.
    assert placeholder.value_type == value_type
    assert "placeholder_credential" in placeholder.tags
    assert placeholder.metadata["likely_fp"] is True
    assert placeholder.metadata["fp_reason_code"] == "placeholder_credential"
    assert placeholder.metadata["effective_noise"] is True
    assert placeholder.metadata["effective_severity"] == "info"
    assert placeholder.metadata["effective_risk_tier"] == "P3"
    # The real-shaped key is not touched by the placeholder rule.
    assert real.severity == Severity.CRITICAL
    assert "likely_fp" not in real.metadata
    assert real.metadata["effective_noise"] is False
    assert real.metadata["effective_risk_tier"] == "P0"


def test_engine_documentation_example_keeps_its_own_reason() -> None:
    findings = _finalized(f'var ex="{_AWS_DOC_KEY_ID}";\n')

    (example,) = [f for f in findings if f.extracted_value == _AWS_DOC_KEY_ID]
    assert example.metadata["fp_reason_code"] == "documentation_example"


def test_engine_default_password_stays_actionable_low() -> None:
    findings = _finalized(f'export const cfg={{password:"{_DEFAULT_PASSWORD}"}};\n')

    (default,) = [f for f in findings if f.extracted_value == _DEFAULT_PASSWORD]
    assert "default_credential" in default.tags
    assert default.severity == Severity.LOW
    assert "likely_fp" not in default.metadata
    assert default.metadata["effective_noise"] is False
    assert default.metadata["effective_severity"] == "low"
