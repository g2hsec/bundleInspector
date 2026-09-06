"""Evidence-level regressions for feature-flag inventory."""

from __future__ import annotations

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.flags import FlagDetector


def _analyze(source: str) -> list[RuleResult]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "flag-evidence.js", "flag-evidence-hash")
    context = AnalysisContext(
        file_url="flag-evidence.js",
        file_hash="flag-evidence-hash",
        source_content=source,
    )
    return list(FlagDetector().match(ir, context))


def _values(findings: list[RuleResult], value_type: str) -> list[str]:
    return [finding.extracted_value for finding in findings if finding.value_type == value_type]


@pytest.mark.parametrize(
    "source",
    [
        'const eventName="setting-toggle-click";',
        "const state={toggleState:false};",
        'const query={utm_variant:"control"};',
        'const label="layout_variant";',
        "const schema={display_variant:false};",
    ],
    ids=[
        "telemetry-event",
        "ui-state-property",
        "query-property",
        "display-label",
        "schema-property",
    ],
)
def test_ambiguous_keyword_only_values_are_not_flag_inventory(source: str) -> None:
    assert _values(_analyze(source), "feature_flag") == []


def test_canonical_feature_flag_key_remains_inventory() -> None:
    findings = _analyze('const key="feature_flag_checkout_000";')

    assert _values(findings, "feature_flag") == ["feature_flag_checkout_000"]


@pytest.mark.parametrize(
    "source",
    [
        "const flags={checkout_variant:true};if(flags.checkout_variant){render();}",
        'if(bucket==="checkout_variant"){render();}',
    ],
    ids=["static-map-conditional", "literal-conditional"],
)
def test_meaningful_variant_with_conditional_witness_remains_inventory(source: str) -> None:
    assert _values(_analyze(source), "feature_flag") == ["checkout_variant"]


@pytest.mark.parametrize(
    "source",
    [
        "_variant();",
        "_variant(runtimeValue);",
    ],
    ids=["no-argument", "dynamic-argument"],
)
def test_regex_only_variant_call_without_static_key_is_not_inventory(source: str) -> None:
    assert _values(_analyze(source), "flag_check") == []


def test_variant_call_with_static_key_remains_inventory() -> None:
    findings = _analyze('_variant("checkout_variant");')

    assert _values(findings, "flag_check") == ["checkout_variant"]


def test_bare_admin_schema_and_declaration_are_not_flag_inventory() -> None:
    findings = _analyze("const schema={isAdmin:false};const isAdmin=false;")

    assert _values(findings, "admin_flag") == []


def test_admin_identifier_with_conditional_witness_remains_inventory() -> None:
    findings = _analyze("function render(user){if(user.isAdmin){renderAdmin();}}")
    admin_flags = [finding for finding in findings if finding.value_type == "admin_flag"]

    assert [finding.extracted_value for finding in admin_flags] == ["isAdmin"]
    assert admin_flags[0].metadata == {
        "gating_witness": True,
        "guard_source": "if",
        "guard_polarity": "positive",
    }


def test_verified_sdk_read_remains_higher_authority_than_generic_call_heuristic() -> None:
    findings = _analyze(
        'import * as LDClient from "launchdarkly-js-client-sdk";'
        'const client=LDClient.initialize("client-id");'
        'client.variation("checkout-redesign",false);'
    )

    sdk_flags = [finding for finding in findings if finding.value_type == "flag_sdk"]
    assert len(sdk_flags) == 1
    assert sdk_flags[0].extracted_value == "checkout-redesign"
    assert sdk_flags[0].metadata["sdk"] == "launchdarkly"
    assert _values(findings, "flag_check") == []


@pytest.mark.parametrize(
    "source",
    [
        'const endpoint="/settings";',
        'const endpoint="/api/config";',
        'const endpoint="/api/"+"variants";',
    ],
    ids=["settings", "api-config", "composed-variants"],
)
def test_config_endpoint_literals_are_not_owned_by_flag_detector(source: str) -> None:
    findings = _analyze(source)

    assert all(finding.value_type != "config_endpoint" for finding in findings)

