"""Paired FP/FN controls for structurally proven public entropy roles."""

from __future__ import annotations

import json

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.storage.models import Finding
from tests.fixtures.fake_secrets import FAKE_AWS_ACCESS_KEY

_OPAQUE_TOKEN = "aX9bY2cZmN4pQ7rT8sV1wU3xT5yS"


def _secret_findings(source: str) -> list[Finding]:
    findings, _context = _scan(source)
    return findings


def _scan(source: str) -> tuple[list[Finding], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "safe-role.js", "safe-role-hash")
    context = AnalysisContext(
        file_url="safe-role.js",
        file_hash="safe-role-hash",
        source_content=source,
    )
    return list(SecretDetector().match(ir, context)), context


def _potential_values(source: str) -> set[str]:
    return {
        finding.extracted_value
        for finding in _secret_findings(source)
        if finding.value_type == "potential_secret"
    }


def _secret_values(source: str) -> set[str]:
    return {finding.extracted_value for finding in _secret_findings(source)}


@pytest.mark.parametrize("expression", [
    'new CustomEvent(VALUE)',
    'new Event(VALUE)',
    'window.addEventListener(VALUE, listener)',
    'document.removeEventListener(VALUE, listener)',
    'document.getElementById(VALUE)',
    'document.querySelector(VALUE)',
    'document.querySelectorAll(VALUE)',
    'Symbol.for(VALUE)',
])
def test_public_browser_name_suppresses_only_its_own_entropy_occurrence(expression):
    literal = json.dumps(_OPAQUE_TOKEN)
    source = expression.replace("VALUE", literal) + f";\nconst credential = {literal};"
    hits = [f for f in _secret_findings(source) if f.extracted_value == _OPAQUE_TOKEN]
    assert hits and {hit.line for hit in hits} == {2}


@pytest.mark.parametrize("template", [
    'function run(CustomEvent) { return new CustomEvent(VALUE); }',
    'function run(document) { return document.querySelector(VALUE); }',
    'const Symbol = registry; Symbol.for(VALUE);',
    'document.querySelector = custom; document.querySelector(VALUE);',
    'other.addEventListener(VALUE, listener);',
    'window.addEventListener("ready", VALUE);',
    'Symbol[method](VALUE);',
    'try {} catch (document) { document.querySelector(VALUE); }',
    '(function Symbol() { Symbol.for(VALUE); })();',
    'let alias=document; alias.querySelector=custom; document.querySelector(VALUE);',
    'EventTarget.prototype.addEventListener=custom; window.addEventListener(VALUE, listener);',
    'Symbol=custom; window.Symbol.for(VALUE);',
    'Object.defineProperty(Document.prototype, "querySelector", {value:custom}); document.querySelector(VALUE);',
    'function use(){document.querySelector(VALUE)} document.querySelector=custom; use();',
])
def test_unproven_browser_roles_keep_entropy(template):
    assert _OPAQUE_TOKEN in _potential_values(template.replace("VALUE", json.dumps(_OPAQUE_TOKEN)))


def test_public_browser_name_preserves_provider_format():
    source = f'window.addEventListener("{FAKE_AWS_ACCESS_KEY}", listener);'
    assert any(f.value_type == "aws_access_key" for f in _secret_findings(source))


def test_named_element_selector_and_event_detail_have_independent_roles():
    selector = 'meta[name="application-event-category"]'
    source = f'document.querySelectorAll({json.dumps(selector)});\nnew Event("ready", {{detail:{json.dumps(_OPAQUE_TOKEN)}}});'
    findings, context = _scan(source)
    assert context.metadata["secret_suppression_counts"]["safe_browser_api_name"] == 1
    assert {f.extracted_value for f in findings if f.value_type == "potential_secret"} == {_OPAQUE_TOKEN}


@pytest.mark.parametrize(
    ("case_id", "source", "public_values"),
    [
        (
            "css-paint",
            'const theme={fill:"var(--surface-interactive-selected)",'
            'stroke:"url(#checkout-gradient-primary)"};',
            {"var(--surface-interactive-selected)", "url(#checkout-gradient-primary)"},
        ),
        (
            "jsx-icon-attribute",
            'const node=<i data-icon="ChevronCircleLeft24FilledX9"/>;',
            {"ChevronCircleLeft24FilledX9"},
        ),
        (
            "telemetry-label",
            'analytics.track("checkout_payment_authorization_completed_v2");',
            {"checkout_payment_authorization_completed_v2"},
        ),
        (
            "mime-constant",
            'const MIME_TYPES={json:"application/problem+json;charset=utf-8"};',
            {"application/problem+json;charset=utf-8"},
        ),
        (
            "runtime-alphabet",
            'const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";',
            {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"},
        ),
        (
            "regexp-grammar",
            'const matcher=new RegExp("^[A-Za-z0-9_-]{24,64}$");',
            {"^[A-Za-z0-9_-]{24,64}$"},
        ),
        (
            "public-state-catalog",
            'const STATES={ready:"CHECKOUT_REVIEW_READY_V2",'
            'pending:"CHECKOUT_PAYMENT_PENDING_V2"};',
            {"CHECKOUT_REVIEW_READY_V2", "CHECKOUT_PAYMENT_PENDING_V2"},
        ),
        (
            "public-json",
            'const payload="{\\"state\\":\\"CHECKOUT_REVIEW_READY_V2\\",'
            '\\"mime\\":\\"application/json\\"}";',
            {'{"state":"CHECKOUT_REVIEW_READY_V2","mime":"application/json"}'},
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_proven_public_roles_do_not_emit_entropy_findings(
    case_id: str,
    source: str,
    public_values: set[str],
) -> None:
    assert not (_potential_values(source) & public_values), case_id


@pytest.mark.parametrize(
    ("case_id", "source", "secret"),
    [
        (
            "opaque-fill-is-not-paint",
            f'const theme={{fill:"{_OPAQUE_TOKEN}"}};',
            _OPAQUE_TOKEN,
        ),
        (
            "icon-lookalike-without-icon-role",
            'const node=<i data-secret="ChevronCircleLeft24FilledX9"/>;',
            "ChevronCircleLeft24FilledX9",
        ),
        (
            "regexp-without-regex-grammar",
            f'const matcher=new RegExp("{_OPAQUE_TOKEN}");',
            _OPAQUE_TOKEN,
        ),
        (
            "credential-bearing-json",
            f'const payload="{{\\"clientSecret\\":\\"{_OPAQUE_TOKEN}\\"}}";',
            f'{{"clientSecret":"{_OPAQUE_TOKEN}"}}',
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_safe_role_controls_retain_opaque_or_credential_candidates(
    case_id: str,
    source: str,
    secret: str,
) -> None:
    assert secret in _secret_values(source), case_id


def test_provider_inside_json_remains_authoritative() -> None:
    source = f'const payload="{{\\"value\\":\\"{FAKE_AWS_ACCESS_KEY}\\"}}";'
    findings = _secret_findings(source)

    assert any(
        finding.value_type == "aws_access_key" and finding.extracted_value == FAKE_AWS_ACCESS_KEY
        for finding in findings
    )


@pytest.mark.parametrize(
    ("case_id", "value", "safe_source", "control_source", "counter_key"),
    [
        (
            "http-target-path",
            "v2/payment-methods/confirm",
            'post(this._url, "v2/payment-methods/confirm");',
            'cache.get("v2/payment-methods/confirm");',
            "safe_http_target_path",
        ),
        (
            "query-parameter-name",
            f"updatedAtGreaterThan_{_OPAQUE_TOKEN}",
            f'queryParam("updatedAtGreaterThan_{_OPAQUE_TOKEN}", String(value));',
            f'queryParam("publicName", "updatedAtGreaterThan_{_OPAQUE_TOKEN}");',
            "safe_query_parameter_name",
        ),
        (
            "enum-member-value",
            _OPAQUE_TOKEN,
            f'const DocumentFilter={{NOT_DELETED:"{_OPAQUE_TOKEN}"}};',
            f'const credentials={{apiKey:"{_OPAQUE_TOKEN}"}};',
            "safe_enum_or_status_value",
        ),
        (
            "status-comparison-value",
            _OPAQUE_TOKEN,
            f'if (action === "{_OPAQUE_TOKEN}") close();',
            f'if (token === "{_OPAQUE_TOKEN}") authenticate();',
            "safe_enum_or_status_value",
        ),
        (
            "hex-alphabet",
            "0123456789abcdef",
            'const HEX_CHARS="0123456789abcdef".split("");',
            'const checksum="0123456789abcdef";',
            "safe_crypto_alphabet",
        ),
        (
            "babel-instance-field-name",
            f"_{_OPAQUE_TOKEN}",
            f'(0, _defineProperty)(this, "_{_OPAQUE_TOKEN}", void 0);',
            f'(0, _defineProperty)(this, "_{_OPAQUE_TOKEN}", 42);',
            "safe_babel_field_name",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_m01_safe_roles_suppress_only_the_proven_occurrence(
    case_id: str,
    value: str,
    safe_source: str,
    control_source: str,
    counter_key: str,
) -> None:
    safe_findings, context = _scan(safe_source)
    control_findings = _secret_findings(control_source)

    assert value not in {finding.extracted_value for finding in safe_findings}, case_id
    assert value in {finding.extracted_value for finding in control_findings}, case_id

    counters = context.metadata["secret_suppression_counts"]
    assert counters[counter_key] == 1
    assert set(counters) == {
        "safe_http_target_path",
        "safe_query_parameter_name",
        "safe_enum_or_status_value",
        "safe_crypto_alphabet",
        "safe_babel_field_name",
    }
    serialized = json.dumps(counters, sort_keys=True)
    assert value not in serialized
    assert "safe-role.js" not in serialized
    assert "safe-role-hash" not in serialized


def test_m01_credential_slot_wins_over_enum_table_shape() -> None:
    source = f'const Status={{apiKey:"{_OPAQUE_TOKEN}", READY:"review_ready"}};'

    assert _OPAQUE_TOKEN in _secret_values(source)
