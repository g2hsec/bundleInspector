"""Semantic provenance regressions for internal/staging domain detection."""

from __future__ import annotations

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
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


def test_cloud_reference_belongs_to_the_actual_authority_and_bucket():
    cases = {
        "https://demo.s3.amazonaws.com/icon": [("s3_bucket", "demo")],
        "//demo.assets.s3.eu-west-1.amazonaws.com:443/icon": [("s3_bucket", "demo.assets")],
        "s3.us-east-1.amazonaws.com/demo/icon": [("s3_bucket", "demo")],
        "s3://demo/icon": [("s3_bucket", "demo")],
        "gs://demo/icon": [("gcs_bucket", "demo")],
        "https://storage.googleapis.com/demo/icon": [("gcs_bucket", "demo")],
        "https://store.blob.core.windows.net/icons/i": [("azure_blob", "store")],
        "https://demo.s3.amazonaws.com.invalid/icon": [],
        "https://store.blob.core.windows.net.invalid/icon": [],
        "https://demo.s3.amazonaws.com@elsewhere.invalid/icon": [],
        "https://elsewhere.invalid/copy/demo.s3.amazonaws.com/icon": [],
        "https://elsewhere.invalid/?from=storage.googleapis.com/demo": [],
    }
    for value, expected in cases.items():
        results = _detect(f'const ref="{value}";')
        assert [(r.value_type, r.metadata["bucket"]) for r in results if "bucket" in r.metadata] == expected, value


def test_ui_keys_and_shadowed_functions_do_not_establish_a_network_use():
    for source in (
        'const hosts="title"; const options={[hosts]:["dev.service.corpnet"]};',
        'const host="title"; const options={}; options[host]="dev.service.corpnet";',
        'function display(fetch){fetch("dev.service.corpnet");}',
    ):
        assert not [r for r in _detect(source) if r.value_type == "staging_domain"]
    for source in (
        'const options={["hosts"]:["dev.service.corpnet"]};',
        'const hosts="hostname"; const options={[hosts]:"dev.service.corpnet"};',
        'fetch("dev.service.corpnet");',
    ):
        assert [r.extracted_value for r in _detect(source) if r.value_type == "staging_domain"] == [
            "dev.service.corpnet"
        ]


def test_environment_hosts_require_a_network_use_of_that_occurrence():
    source = (
        'const key="test.user.profile";fetch("/ping");\n'
        'const pair=["qa.other.profile",fetch("/ping")];\n'
        'const apiHost=\n"staging.service.corpnet";\n'
        'const opts={origin: "qa.service.corpnet",label:"test.label.profile"};\n'
        'const address="dev.service.corpnet";\nfetch(address);\n'
        'new URL("/ping", "test.service.corpnet");\n'
        'fetch("/ping", {label:"qa.unrelated.profile"});'
    )
    assert {f.extracted_value for f in _detect(source) if f.value_type == "staging_domain"} == {
        "staging.service.corpnet", "qa.service.corpnet", "dev.service.corpnet", "test.service.corpnet",
    }


def test_host_lists_and_compact_field_names_keep_real_domains():
    source = 'const apiurl="test.service.corpnet", hosts=["dev.service.corpnet","qa.service.corpnet"];'
    assert {f.extracted_value for f in _detect(source)} == {
        "test.service.corpnet", "dev.service.corpnet", "qa.service.corpnet",
    }


def test_network_field_uses_the_string_at_the_read_after_straight_line_assignments():
    def hosts(source):
        return {f.extracted_value for f in _detect(source) if f.value_type == "staging_domain"}

    source = (
        'let candidate="test.stale.corpnet";candidate="qa.current.corpnet";'
        'const cfg={hostname:candidate};candidate="dev.next.corpnet";'
    )
    for separator in (";", ";\n"):
        assert hosts(source.replace(";", separator)) == {"qa.current.corpnet"}
    assert hosts('let candidate;candidate="qa.current.corpnet";const cfg={hostname:candidate};') == {
        "qa.current.corpnet"
    }
    assert hosts('let candidate="qa.current.corpnet";const cfg={hostname:candidate};candidate="dev.later.corpnet";') == {
        "qa.current.corpnet"
    }
    # A function made after the last assignment reads what that assignment stored.
    assert hosts(
        'let candidate="test.old.corpnet";candidate="qa.current.corpnet";const f=()=>({hostname:candidate});'
    ) == {"qa.current.corpnet"}
    for uncertain in (
        'let candidate="test.old.corpnet";if(flag)candidate="qa.branch.corpnet";const cfg={hostname:candidate};',
        'let candidate="test.old.corpnet";const f=()=>({hostname:candidate});candidate="qa.current.corpnet";',
        'const candidate="test.old.corpnet";candidate="qa.unreachable.corpnet";const cfg={hostname:candidate};',
        'let candidate="test.old.corpnet";candidate=getValue();const cfg={hostname:candidate};',
    ):
        assert hosts(uncertain) == set(), uncertain


def test_lexical_fallback_uses_the_direct_operand_only():
    source = (
        'const note="🌿"; const apiHost=\n"dev.service.corpnet"; '
        'const key="test.user.profile"; fetch("qa.service.corpnet");'
    )
    ir = build_ir(JSParser()._parse_regex_fallback(source).ast, "domain.js", "hash")
    context = AnalysisContext(file_url="domain.js", file_hash="hash", source_content=source)
    findings = list(DomainDetector().match(ir, context))
    assert {f.extracted_value for f in findings} == {"dev.service.corpnet", "qa.service.corpnet"}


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
