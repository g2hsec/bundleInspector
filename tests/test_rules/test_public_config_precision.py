"""Public client configuration must remain useful without being labeled a secret."""

from __future__ import annotations

import base64
import json
import struct
import warnings

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import attach_ast_source_coordinate_metadata
from bundleInspector.parser.tree_sitter_backend import LanguageHint
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.dashboard_viewmodel import _build_infrastructure
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.public_config import (
    PublicConfigDetector,
    residuals_after_spans,
)
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Report, Severity


def _ssh_blob(algorithm: str, *fields: bytes) -> str:
    def ssh_string(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value

    payload = ssh_string(algorithm.encode("ascii"))
    payload += b"".join(ssh_string(field) for field in fields)
    return base64.b64encode(payload).decode("ascii")


SSH_RSA_BLOB = _ssh_blob("ssh-rsa", b"\x01\x00\x01", b"\x00" + b"\x91" * 128)
SSH_ED25519_BLOB = _ssh_blob("ssh-ed25519", b"\x19" * 32)
SSH_ECDSA_BLOB = _ssh_blob(
    "ecdsa-sha2-nistp256",
    b"nistp256",
    b"\x04" + b"\x23" * 64,
)
SSH_SK_ED25519_BLOB = _ssh_blob(
    "sk-ssh-ed25519@openssh.com",
    b"\x37" * 32,
    b"ssh:",
)

GOOGLE_OAUTH_CLIENT = "1234567890-abc123def456.apps.googleusercontent.com"
STRIPE_PUBLIC_ONE = "pk_live_1234567890abcdefghijklmn"
STRIPE_PUBLIC_TWO = "pk_test_ABCDEFGHIJKLMN0123456789"
TWILIO_VALID_ACCOUNT_SID = "AC0123456789abcdef0123456789abcdef"
TWILIO_NONHEX_ACCOUNT_SID = "ACghijklmnopqrstuvwxyzGHIJKLMN0123"
GITHUB_PAT = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
OPAQUE_SECRET = "x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG"

PUBLIC_SOURCE = f"""
const oauthClient = "{GOOGLE_OAUTH_CLIENT}";
const stripePublic = "pk_live_1234567890abcdefghijklmn";
const twilioKeySid = "SK0123456789abcdef0123456789abcdef";
const twilioAccountSid = "AC0123456789abcdef0123456789abcdef";
const firebaseDb = "project-name.firebaseio.com";
const firebaseStorage = "project-name.firebasestorage.app";
const browserKey = "NRJS-0123456789abcdef012";
const sentryDsn = "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/12345";
const authDomain = "tenant-name.auth0.com";
const publicKey = "ssh-rsa {SSH_RSA_BLOB}";
const serviceAccountDocument = {{"type": "service_account", "project_id": "demo"}};
"""


def _analyze(source: str, config: RuleConfig | None = None):
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "config.js", "hash")
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content=source,
    )
    engine = RuleEngine(config)
    engine.register_defaults()
    return engine.analyze(ir, context)


def test_public_provider_values_are_config_not_secrets() -> None:
    findings = _analyze(PUBLIC_SOURCE)
    config_findings = [finding for finding in findings if finding.category == Category.CONFIG]

    assert {finding.value_type for finding in config_findings} == {
        "auth0_domain",
        "firebase_database_url",
        "firebase_storage_url",
        "google_oauth_client",
        "google_service_account",
        "newrelic_browser_key",
        "sentry_dsn",
        "ssh_public_key",
        "stripe_publishable_key",
        "twilio_account_sid",
        "twilio_api_key_sid",
    }
    assert not [finding for finding in findings if finding.category == Category.SECRET]
    assert all(finding.severity == Severity.INFO for finding in config_findings)
    assert all(finding.masked_value is None for finding in config_findings)
    assert all(finding.metadata["credential_capability"] is False for finding in config_findings)
    assert all(
        "do not rotate" in finding.description.lower()
        for finding in config_findings
        if finding.value_type != "google_service_account"
    )
    service_marker = next(
        finding
        for finding in config_findings
        if finding.value_type == "google_service_account"
    )
    assert "marker alone is not a secret" in service_marker.description


def test_genuine_secrets_remain_secret_with_original_values() -> None:
    findings = _analyze(
        'const stripeSecret = "sk_live_1234567890abcdefghijklmn";\n'
        'const privateKey = "-----BEGIN PRIVATE KEY-----";'
    )

    secrets = [finding for finding in findings if finding.category == Category.SECRET]
    secret_types = {finding.value_type for finding in secrets}
    assert {"stripe_secret_key", "private_key"} <= secret_types
    assert {
        (finding.value_type, finding.extracted_value)
        for finding in secrets
        if finding.value_type in {"stripe_secret_key", "private_key"}
    } == {
        ("stripe_secret_key", "sk_live_1234567890abcdefghijklmn"),
        ("private_key", "-----BEGIN PRIVATE KEY-----"),
    }
    # masked_value is only a legacy alias of the original value; no masked form exists.
    assert all(finding.masked_value in (None, finding.extracted_value) for finding in secrets)


def test_service_account_marker_requires_an_ast_object_property() -> None:
    negatives = _analyze(
        '// {"type": "service_account"}\n'
        'const prose = \'{"type": "service_account"}\';'
    )
    positives = _analyze(
        'const first = {type: "service_account"};\n'
        'const second = {["type"]: "service_account"};'
    )

    assert not [
        finding
        for finding in negatives
        if finding.value_type == "google_service_account"
    ]
    service_markers = [
        finding
        for finding in positives
        if finding.value_type == "google_service_account"
    ]
    assert len(service_markers) == 2
    assert all(finding.evidence.ast_node_type == "Property" for finding in service_markers)


def test_public_identifiers_require_token_and_host_boundaries() -> None:
    findings = _analyze(
        'const fakeAuth0 = "tenant.auth0.com.evil";\n'
        'const fakeFirebase = "project.firebaseio.com.evil";\n'
        'const fakeOauth = "1-Abcdefghijklmnopqrstuvwxyz012345.apps.googleusercontent.com.evil";\n'
        'const fakeStripe = "prefixpk_live_1234567890abcdefghijklmn";\n'
        'const realAuth0 = "https://tenant.auth0.com/callback";'
    )
    config_values = {
        finding.extracted_value
        for finding in findings
        if finding.category == Category.CONFIG
    }

    assert config_values == {"tenant.auth0.com"}


def test_public_identifier_does_not_hide_a_colocated_opaque_secret() -> None:
    findings = _analyze(
        'const payload = "pk_live_1234567890abcdefghijklmn'
        '|x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG";'
    )

    assert any(
        finding.category == Category.CONFIG
        and finding.value_type == "stripe_publishable_key"
        for finding in findings
    )
    residual = next(
        finding
        for finding in findings
        if finding.category == Category.SECRET
        and finding.value_type == "potential_secret"
    )
    assert residual.extracted_value == "x9Qp7Lm2Vn8Kc4Rt6Yw3Za5Hs1Bd0EfG"


def test_public_identifier_in_secret_named_assignment_is_not_a_secret() -> None:
    findings = _analyze(
        'const apiToken = "pk_test_1234567890abcdefghijklmn";'
    )

    assert any(finding.category == Category.CONFIG for finding in findings)
    assert not [finding for finding in findings if finding.category == Category.SECRET]


def test_config_category_enablement_is_independent_from_secret_category() -> None:
    secret_only = _analyze(PUBLIC_SOURCE, RuleConfig(enabled_categories=["secret"]))
    config_only = _analyze(PUBLIC_SOURCE, RuleConfig(enabled_categories=["config"]))

    assert secret_only == []
    assert config_only
    assert all(finding.category == Category.CONFIG for finding in config_only)


def test_public_config_projects_to_infrastructure_and_distinct_sarif_rule() -> None:
    finding = next(
        finding
        for finding in _analyze('const stripePublic = "pk_test_1234567890abcdefghijklmn";')
        if finding.category == Category.CONFIG
    )
    report = Report(findings=[finding])

    infrastructure = _build_infrastructure(report, [])
    assert infrastructure["config"][0]["value_type"] == "stripe_publishable_key"

    sarif = json.loads(SARIFReporter().generate(report))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "JSFINDER008"
    rules = {
        rule["id"]: rule
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]
    }
    assert rules["JSFINDER008"]["defaultConfiguration"]["level"] == "note"


@pytest.mark.parametrize(
    ("source", "expected_type", "expected_value"),
    [
        pytest.param(
            'const authDomain = "tenant-name.eu-2.auth0.com";',
            "auth0_domain",
            "tenant-name.eu-2.auth0.com",
            id="auth0-regional",
        ),
        pytest.param(
            'const databaseURL = "demo-project.europe-west1.firebasedatabase.app";',
            "firebase_database_url",
            "demo-project.europe-west1.firebasedatabase.app",
            id="firebase-database-regional",
        ),
        pytest.param(
            'const databaseURL = "demo-project.asia-southeast1.firebasedatabase.app";',
            "firebase_database_url",
            "demo-project.asia-southeast1.firebasedatabase.app",
            id="firebase-database-asia-region",
        ),
        pytest.param(
            'const storageBucket = "demo-project.firebasestorage.app";',
            "firebase_storage_url",
            "demo-project.firebasestorage.app",
            id="firebase-storage-modern",
        ),
        pytest.param(
            'const secret = "demo-project.appspot.com"; '
            "const firebaseConfig = {storageBucket: secret};",
            "firebase_storage_url",
            "demo-project.appspot.com",
            id="firebase-storage-legacy-with-static-property-provenance",
        ),
        pytest.param(
            'const storageBucket = "gs://demo-project.appspot.com";',
            "firebase_storage_url",
            "demo-project.appspot.com",
            id="firebase-storage-legacy-gs-scheme",
        ),
        pytest.param(
            f'const oauthClient = "{GOOGLE_OAUTH_CLIENT}";',
            "google_oauth_client",
            GOOGLE_OAUTH_CLIENT,
            id="google-oauth-variable-suffix",
        ),
        pytest.param(
            "const sentryDsn = "
            '"https://0123456789abcdef0123456789abcdef@o123.ingest.us.sentry.io/456";',
            "sentry_dsn",
            "https://0123456789abcdef0123456789abcdef@o123.ingest.us.sentry.io/456",
            id="sentry-us-region",
        ),
        pytest.param(
            "const sentryDsn = "
            '"https://0123456789abcdef0123456789abcdef@o123.ingest.de.sentry.io/456";',
            "sentry_dsn",
            "https://0123456789abcdef0123456789abcdef@o123.ingest.de.sentry.io/456",
            id="sentry-de-region",
        ),
        pytest.param(
            f'const accountSid = "{TWILIO_VALID_ACCOUNT_SID}";',
            "twilio_account_sid",
            TWILIO_VALID_ACCOUNT_SID,
            id="twilio-account-hex",
        ),
        pytest.param(
            f'const publicKey = "ecdsa-sha2-nistp256 {SSH_ECDSA_BLOB}";',
            "ssh_public_key",
            f"ecdsa-sha2-nistp256 {SSH_ECDSA_BLOB}",
            id="ssh-ecdsa-p256",
        ),
        pytest.param(
            f'const publicKey = "sk-ssh-ed25519@openssh.com {SSH_SK_ED25519_BLOB}";',
            "ssh_public_key",
            f"sk-ssh-ed25519@openssh.com {SSH_SK_ED25519_BLOB}",
            id="ssh-security-key-ed25519",
        ),
        pytest.param(
            f'const publicKey = "ssh-ed25519\\t{SSH_ED25519_BLOB}";',
            "ssh_public_key",
            f"ssh-ed25519\t{SSH_ED25519_BLOB}",
            id="ssh-tab-separator",
        ),
    ],
)
def test_official_provider_variants_are_exact_public_configuration(
    source: str,
    expected_type: str,
    expected_value: str,
) -> None:
    findings = _analyze(source)
    config_values = [
        (finding.value_type, finding.extracted_value)
        for finding in findings
        if finding.category == Category.CONFIG
    ]

    assert config_values == [(expected_type, expected_value)]
    assert not [finding for finding in findings if finding.category == Category.SECRET]


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("evil.tenant-name.auth0.com", id="auth0-extra-left-label"),
        pytest.param("tenant_bad.auth0.com", id="auth0-underscore"),
        pytest.param("tenant-name.eu-3.auth0.com", id="auth0-unknown-locality"),
        pytest.param("evil.demo-project.firebaseio.com", id="firebase-extra-left-label"),
        pytest.param("demo_project.firebaseio.com", id="firebase-underscore"),
        pytest.param(
            "demo-project.firebasestorage.googleapis.com",
            id="firebase-unsupported-storage-host",
        ),
        pytest.param("demo-project.appspot.com", id="appspot-without-storage-provenance"),
        pytest.param(f"evil.{GOOGLE_OAUTH_CLIENT}", id="google-oauth-extra-left-label"),
        pytest.param(
            "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/456junk",
            id="sentry-project-tail",
        ),
        pytest.param(
            "https://0123456789abcdef0123456789abcdef@--bad..ingest.sentry.io/456",
            id="sentry-malformed-host",
        ),
        pytest.param(
            "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/456.evil",
            id="sentry-extra-right-label",
        ),
        pytest.param(TWILIO_NONHEX_ACCOUNT_SID, id="twilio-account-nonhex"),
        pytest.param("ssh-rsa AAAAB", id="ssh-truncated-blob"),
        pytest.param(
            f"ssh-rsa {SSH_ED25519_BLOB}",
            id="ssh-declared-and-embedded-algorithm-mismatch",
        ),
    ],
)
def test_public_provider_lookalikes_fail_closed_at_exact_boundaries(value: str) -> None:
    findings = _analyze(f"const candidate = {json.dumps(value)};")

    assert not [finding for finding in findings if finding.category == Category.CONFIG]


def test_static_string_composition_preserves_value_and_expression_provenance() -> None:
    source = (
        'const regionalAuth0 = "tenant-name" + ".eu.auth0.com";\n'
        'const project = "demo-project";\n'
        'const region = ".europe-west1.firebasedatabase.app";\n'
        "const databaseURL = project + region;\n"
        'const tenant = "tenant-name";\n'
        "const templatedAuth0 = `${tenant}.us-3.auth0.com`;\n"
        'const config = {storageBucket: "demo-project" + ".firebasestorage.app"};\n'
        'const clientSecret = "1234567890-" + '
        '"abc123def456.apps.googleusercontent.com";'
    )
    expected = {
        "tenant-name.eu.auth0.com": ("auth0_domain", 1, 22, "BinaryExpression"),
        "demo-project.europe-west1.firebasedatabase.app": (
            "firebase_database_url",
            4,
            20,
            "BinaryExpression",
        ),
        "tenant-name.us-3.auth0.com": ("auth0_domain", 6, 23, "TemplateLiteral"),
        "demo-project.firebasestorage.app": (
            "firebase_storage_url",
            7,
            31,
            "BinaryExpression",
        ),
        GOOGLE_OAUTH_CLIENT: ("google_oauth_client", 8, 21, "BinaryExpression"),
    }

    findings = _analyze(source)
    config_findings = [
        finding for finding in findings if finding.category == Category.CONFIG
    ]
    actual = {
        finding.extracted_value: (
            finding.value_type,
            finding.evidence.line,
            finding.evidence.column,
            finding.evidence.ast_node_type,
        )
        for finding in config_findings
    }

    assert len(config_findings) == len(expected)
    assert actual == expected
    assert not [finding for finding in findings if finding.category == Category.SECRET]


@pytest.mark.parametrize("language_hint", [None, "typescript"])
def test_static_provenance_respects_parser_offsets_after_supplementary_character(
    language_hint: LanguageHint | None,
) -> None:
    source = (
        f'const emoji = "{chr(0x1F600)}"; const clientSecret = '
        '"1234567890-abc123def456" + ".apps.googleusercontent.com";'
    )
    parsed = parse_js(source, language_hint=language_hint)
    assert parsed.success
    ir = build_ir(parsed.ast, "config.js", "hash")
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content=source,
    )
    engine = RuleEngine()
    engine.register_defaults()

    findings = engine.analyze(ir, context)
    config_finding = next(
        finding
        for finding in findings
        if finding.category == Category.CONFIG
        and finding.value_type == "google_oauth_client"
    )
    provenance = config_finding.metadata["static_string_provenance"]

    assert provenance["source_start"] == source.index('"1234567890')
    assert provenance["source_end"] == source.rindex('"') + 1
    assert not [finding for finding in findings if finding.category == Category.SECRET]


def test_static_provenance_normalizes_acorn_utf16_ranges_to_source_offsets() -> None:
    source = (
        f'const emoji = "{chr(0x1F600)}"; const clientSecret = '
        '"1234567890-abc123def456" + ".apps.googleusercontent.com";'
    )
    parsed = parse_js(source)
    assert parsed.success
    assert isinstance(parsed.ast, dict)

    def utf16_offset(offset: int) -> int:
        return len(source[:offset].encode("utf-16-le")) // 2

    stack: list[object] = [parsed.ast]
    while stack:
        current = stack.pop()
        if not isinstance(current, dict):
            continue
        node_range = current.get("range")
        if isinstance(node_range, list) and len(node_range) == 2:
            current["range"] = [utf16_offset(node_range[0]), utf16_offset(node_range[1])]
        location = current.get("loc")
        if isinstance(location, dict):
            for edge in ("start", "end"):
                point = location.get(edge)
                if isinstance(point, dict) and point.get("line") == 1:
                    point["column"] = utf16_offset(point["column"])
        for key, value in current.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                stack.append(value)
            elif isinstance(value, list):
                stack.extend(value)
    attach_ast_source_coordinate_metadata(parsed.ast, source, "utf16_code_unit")

    ir = build_ir(parsed.ast, "config.js", "hash")
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content=source,
    )
    findings = list(PublicConfigDetector().match(ir, context))
    config_finding = next(
        finding for finding in findings if finding.value_type == "google_oauth_client"
    )
    provenance = config_finding.metadata["static_string_provenance"]

    assert provenance["source_start"] == source.index('"1234567890')
    assert provenance["source_end"] == source.rindex('"') + 1
    assert config_finding.column == utf16_offset(source.index('"1234567890'))


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            'let tenant = "tenant-name"; tenant = runtimeTenant; '
            'const domain = tenant + ".auth0.com";',
            id="reassigned-binding",
        ),
        pytest.param(
            'const tenant = "tenant-name"; '
            'function configure(tenant) { return tenant + ".auth0.com"; }',
            id="shadowed-parameter",
        ),
        pytest.param(
            'const domain = `${window.tenant}.auth0.com`;',
            id="dynamic-template-expression",
        ),
    ],
)
def test_dynamic_or_ambiguous_string_composition_is_not_folded(source: str) -> None:
    findings = _analyze(source)

    assert not [finding for finding in findings if finding.category == Category.CONFIG]


@pytest.mark.parametrize(
    ("left_separator", "right_separator"),
    [
        pytest.param(":", "", id="colon"),
        pytest.param("[", "]", id="brackets"),
        pytest.param("=", "", id="assignment"),
    ],
)
def test_public_identifier_removal_retains_exact_opaque_residual_and_offset(
    left_separator: str,
    right_separator: str,
) -> None:
    value = f"{STRIPE_PUBLIC_ONE}{left_separator}{OPAQUE_SECRET}{right_separator}"
    findings = _analyze(f"const payload = {json.dumps(value)};")
    public_finding = next(
        finding
        for finding in findings
        if finding.category == Category.CONFIG
        and finding.extracted_value == STRIPE_PUBLIC_ONE
    )
    secret_findings = [
        finding for finding in findings if finding.category == Category.SECRET
    ]

    assert [finding.extracted_value for finding in secret_findings] == [OPAQUE_SECRET]
    assert secret_findings[0].evidence.line == public_finding.evidence.line
    assert secret_findings[0].evidence.column == (
        public_finding.evidence.column
        + len(STRIPE_PUBLIC_ONE)
        + len(left_separator)
    )


def test_secret_residual_partition_does_not_materialize_short_token_storm() -> None:
    value = f"{STRIPE_PUBLIC_ONE}:" + ("x:" * 10_000) + OPAQUE_SECRET

    residuals = residuals_after_spans(
        value,
        [(0, len(STRIPE_PUBLIC_ONE))],
        minimum_length=8,
    )

    assert residuals == ((OPAQUE_SECRET, value.index(OPAQUE_SECRET)),)


def test_secret_residual_candidate_cap_is_bounded_and_explicitly_incomplete() -> None:
    detector = SecretDetector()
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content="",
    )
    value = f"{STRIPE_PUBLIC_ONE}|" + "|".join(
        [OPAQUE_SECRET] * (detector._MAX_RESIDUAL_CANDIDATES + 1)
    )

    residuals = detector._secret_residuals(
        value,
        [(0, len(STRIPE_PUBLIC_ONE))],
        context,
    )

    assert len(residuals) == detector._MAX_RESIDUAL_CANDIDATES
    assert context.metadata["analysis_incomplete"] == [
        {
            "component": "secret_detector",
            "rule_id": "secret-detector",
            "phase": "residual_partition",
            "reason": "residual_candidate_cap",
            "partial_results": True,
            "limit": detector._MAX_RESIDUAL_CANDIDATES,
        }
    ]


@pytest.mark.parametrize(
    ("left_separator", "right_separator"),
    [
        pytest.param(":", "", id="colon"),
        pytest.param("[", "]", id="brackets"),
        pytest.param("=", "", id="assignment"),
    ],
)
def test_public_only_values_with_punctuation_separators_are_not_secrets(
    left_separator: str,
    right_separator: str,
) -> None:
    value = (
        f"{STRIPE_PUBLIC_ONE}{left_separator}{STRIPE_PUBLIC_TWO}{right_separator}"
    )
    findings = _analyze(f"const secret = {json.dumps(value)};")

    assert {
        finding.extracted_value
        for finding in findings
        if finding.category == Category.CONFIG
    } == {STRIPE_PUBLIC_ONE, STRIPE_PUBLIC_TWO}
    assert not [finding for finding in findings if finding.category == Category.SECRET]


def test_provider_secret_does_not_suppress_colocated_opaque_secret() -> None:
    findings = _analyze(
        f'const payload = "{GITHUB_PAT}|{OPAQUE_SECRET}";'
    )
    secret_findings = [
        finding for finding in findings if finding.category == Category.SECRET
    ]

    assert {finding.extracted_value for finding in secret_findings} == {
        GITHUB_PAT,
        OPAQUE_SECRET,
    }
    assert any(
        finding.value_type == "github_pat"
        and finding.extracted_value == GITHUB_PAT
        for finding in secret_findings
    )


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(f"example|{GITHUB_PAT}", id="example-prefix"),
        pytest.param(f"placeholder|{GITHUB_PAT}", id="placeholder-prefix"),
        pytest.param(f"xxx|{GITHUB_PAT}", id="xxx-prefix"),
        pytest.param(f"your-key|{GITHUB_PAT}", id="your-key-prefix"),
        pytest.param(
            f"https://example.com/download/{GITHUB_PAT}",
            id="ordinary-url-path",
        ),
        pytest.param(
            f"https://example.com/download#{GITHUB_PAT}",
            id="ordinary-url-fragment",
        ),
        pytest.param(f"data:text/plain,{GITHUB_PAT}", id="data-uri"),
        pytest.param(f"/assets/{GITHUB_PAT}/file.js", id="file-path"),
    ],
)
def test_provider_secret_scan_precedes_whole_literal_exclusions(value: str) -> None:
    findings = _analyze(f"const payload = {json.dumps(value)};")

    assert any(
        finding.category == Category.SECRET
        and finding.value_type == "github_pat"
        and finding.extracted_value == GITHUB_PAT
        for finding in findings
    )


def test_source_assignment_provider_is_preserved_when_literal_ir_is_unavailable() -> None:
    source = f'const api_key = "{GITHUB_PAT}";'
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "config.js", "hash")
    ir.string_literals = []
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content=source,
    )
    findings = list(SecretDetector().match(ir, context))
    provider_findings = [
        finding
        for finding in findings
        if finding.category == Category.SECRET
        and finding.value_type == "github_pat"
    ]

    assert [finding.extracted_value for finding in provider_findings] == [GITHUB_PAT]
    assert provider_findings[0].metadata["source_assignment_match"] is True


def test_source_assignment_residual_keeps_nonzero_exact_offset_without_literal_ir() -> None:
    value = f"{STRIPE_PUBLIC_ONE}|{OPAQUE_SECRET}"
    source = f"const password = {json.dumps(value)};"
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "config.js", "hash")
    ir.string_literals = []
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content=source,
    )

    finding = next(
        candidate
        for candidate in SecretDetector().match(ir, context)
        if candidate.category == Category.SECRET
        and candidate.extracted_value == OPAQUE_SECRET
    )
    offset = value.index(OPAQUE_SECRET)

    assert offset > 0
    assert finding.metadata["residual_offset"] == offset
    assert finding.metadata["source_assignment_match"] is True
    assert finding.metadata["resolved_match_start"] == offset
    assert finding.metadata["resolved_match_end"] == offset + len(OPAQUE_SECRET)


def test_provider_candidate_cap_is_bounded_and_explicitly_incomplete() -> None:
    detector = SecretDetector()
    context = AnalysisContext(
        file_url="config.js",
        file_hash="hash",
        source_content="",
    )
    value = "|".join([GITHUB_PAT] * (detector._MAX_PROVIDER_CANDIDATES + 1))

    candidates = list(detector._provider_candidates(value, context=context))

    assert len(candidates) == detector._MAX_PROVIDER_CANDIDATES
    assert context.metadata["analysis_incomplete"] == [
        {
            "component": "secret_detector",
            "rule_id": "secret-detector",
            "phase": "provider_match",
            "reason": "provider_candidate_cap",
            "partial_results": True,
            "limit": detector._MAX_PROVIDER_CANDIDATES,
        }
    ]


def test_nonhex_twilio_account_sid_is_secret_classified_with_original_value() -> None:
    findings = _analyze(
        f'const secret = "{TWILIO_NONHEX_ACCOUNT_SID}";'
    )
    secret_findings = [
        finding for finding in findings if finding.category == Category.SECRET
    ]

    assert not [finding for finding in findings if finding.category == Category.CONFIG]
    assert {finding.extracted_value for finding in secret_findings} == {
        TWILIO_NONHEX_ACCOUNT_SID
    }
    # masked_value is only a legacy alias of the original value; no masked form exists.
    assert all(
        finding.masked_value in (None, finding.extracted_value)
        for finding in secret_findings
    )


@pytest.mark.parametrize(
    "reporter_type",
    [
        pytest.param(JSONReporter, id="json"),
        pytest.param(DashboardReporter, id="dashboard"),
        pytest.param(SARIFReporter, id="sarif"),
    ],
)
def test_nonhex_twilio_account_sid_is_reported_unchanged_with_legacy_mask_option(
    reporter_type: type[JSONReporter | DashboardReporter | SARIFReporter],
) -> None:
    findings = _analyze(
        f'const secret = "{TWILIO_NONHEX_ACCOUNT_SID}";'
    )
    report = Report(findings=findings)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        reporter = reporter_type(mask_secrets=True)
    rendered = reporter.generate(report)

    assert reporter.mask_secrets is False
    assert rendered == reporter_type(mask_secrets=False).generate(report)
    assert TWILIO_NONHEX_ACCOUNT_SID in rendered
    # The ignored option is reported (OUT-01 text), never silently dropped.
    from bundleInspector.core.report_finalizer import legacy_masking_warning

    assert [
        str(item.message) for item in caught if str(item.message).startswith("Legacy masking")
    ] == [legacy_masking_warning((f"{reporter_type.__name__}(mask_secrets=True)",))]


def test_firebase_storage_subtype_projects_to_dashboard_bucket_inventory() -> None:
    template = next(
        finding
        for finding in _analyze(
            f'const stripePublic = "{STRIPE_PUBLIC_ONE}";'
        )
        if finding.category == Category.CONFIG
    )
    storage_finding = template.model_copy(
        update={
            "value_type": "firebase_storage_url",
            "extracted_value": "demo-project.firebasestorage.app",
        }
    )

    infrastructure = _build_infrastructure(Report(findings=[storage_finding]), [])

    assert [entry["value_type"] for entry in infrastructure["buckets"]] == [
        "firebase_storage_url"
    ]
    assert [entry["value_type"] for entry in infrastructure["config"]] == [
        "firebase_storage_url"
    ]
