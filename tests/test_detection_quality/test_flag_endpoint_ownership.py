"""Paired regressions for config-path ownership between flag and endpoint rules."""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding


def _analyze(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "flag-endpoint-ownership.js", "flag-endpoint-ownership-hash")
    context = AnalysisContext(
        file_url="flag-endpoint-ownership.js",
        file_hash="flag-endpoint-ownership-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('const endpoint="/settings";', "/settings"),
        ('const endpoint="/config";', "/config"),
        ('const endpoint="/api/config";', "/api/config"),
        ('fetch("/settings");', "/settings"),
    ],
    ids=["settings", "config", "api-config", "fetch-settings"],
)
def test_config_path_has_one_endpoint_owner_and_no_flag_owner(source: str, value: str) -> None:
    findings = _analyze(source)

    assert not [
        finding
        for finding in findings
        if finding.category is Category.FLAG and finding.extracted_value == value
    ]
    endpoint_owners = [
        finding
        for finding in findings
        if finding.rule_id == "endpoint-detector" and finding.extracted_value == value
    ]
    assert len(endpoint_owners) == 1
    assert endpoint_owners[0].category is Category.ENDPOINT


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('const route="dashboard/settings";', "dashboard/settings"),
        ('const modulePath="./config";', "./config"),
        ('const route="/catalog/account/settings";', "/catalog/account/settings"),
    ],
    ids=["relative-settings", "relative-config", "nested-settings-route"],
)
def test_route_like_config_names_are_not_promoted_to_config_endpoints(
    source: str,
    value: str,
) -> None:
    findings = _analyze(source)

    assert not [
        finding
        for finding in findings
        if finding.category is Category.FLAG and finding.extracted_value == value
    ]
    assert not [
        finding
        for finding in findings
        if finding.rule_id == "endpoint-detector" and finding.extracted_value == value
    ]


def test_static_composed_config_suffix_is_not_a_standalone_endpoint() -> None:
    findings = _analyze(
        'const prefix="/frozen/snapshot/v2";const route=prefix+"/settings";'
    )

    assert not [
        finding
        for finding in findings
        if finding.rule_id == "endpoint-detector"
        and finding.extracted_value == "/settings"
    ]


def test_unresolved_composed_config_suffix_remains_endpoint_evidence() -> None:
    findings = _analyze('const route=runtimePrefix+"/settings";')

    endpoint_owners = [
        finding
        for finding in findings
        if finding.rule_id == "endpoint-detector"
        and finding.extracted_value == "/settings"
    ]
    assert len(endpoint_owners) == 1
    assert endpoint_owners[0].category is Category.ENDPOINT
