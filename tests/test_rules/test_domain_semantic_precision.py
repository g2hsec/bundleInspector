"""Semantic provenance regressions for internal/staging domain detection."""

from __future__ import annotations

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.domains import DomainDetector


def _detect(source: str):
    ir = build_ir(parse_js(source).ast, "domain.js", "hash")
    context = AnalysisContext(
        file_url="domain.js",
        file_hash="hash",
        source_content=source,
    )
    return list(DomainDetector().match(ir, context))


def test_dotted_application_namespaces_are_not_internal_or_staging_hosts() -> None:
    findings = _detect(
        'const configKey = "app.config.local.value";\n'
        'const profileKey = "test.user.profile";'
    )

    assert not findings


def test_internal_suffix_still_identifies_a_host_without_url_syntax() -> None:
    findings = _detect('const service = "orders.corp.internal";')

    assert [(item.value_type, item.extracted_value) for item in findings] == [
        ("internal_domain", "orders.corp.internal")
    ]


def test_environment_prefix_requires_and_accepts_url_or_host_provenance() -> None:
    findings = _detect(
        'const stagingHost = "staging.api.acme-services.com";\n'
        'fetch("https://test.api.acme-services.com/v1/profile");'
    )

    assert {
        (item.value_type, item.extracted_value)
        for item in findings
        if item.value_type == "staging_domain"
    } == {
        ("staging_domain", "staging.api.acme-services.com"),
        ("staging_domain", "test.api.acme-services.com"),
    }


def test_reserved_example_domain_is_not_a_staging_host() -> None:
    findings = _detect('const exampleHost = "test.example.com";')

    assert not findings


def test_documentation_example_private_ip_is_not_runtime_infrastructure() -> None:
    findings = _detect(
        'const help = "Example proxy address: 10.23.45.67; '
        'active proxy address: 10.23.45.68";'
    )

    assert not any(item.extracted_value == "10.23.45.67" for item in findings)
    assert any(item.extracted_value == "10.23.45.68" for item in findings)
