"""Production-spelling acceptance cases for reviewer R3 items R3-04, R3-07 and R3-03 (LaunchDarkly).

Each test name carries the review item it encodes (``wp/REVIEW-R3_REPORT.md``). The fixtures in
``tests/fixtures/production_spellings_r3s`` are webpack 5 chunks and minified ESM modules spelled the
way production bundlers emit them (mangled module bindings, ``n.d`` exports, ``!1``, ``(0,x.y)``
interop calls). They live outside ``tests/fixtures/production_shapes`` because that tree is pinned by
the shared GOV-01 acceptance lists. Every credential-shaped value is a FAKE random body.

The harness mirrors the shared production-shape suite (full ``RuleEngine`` with the context filter),
with the analysed location as a parameter: R3-04 is about the location, not the content.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from bundleInspector.config import Config, RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Finding, Severity
from scripts import verify_distribution_contents as distribution_verifier

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_r3s"
STOREFRONT = "storefront_config.chunk.js"
API_CLIENT = "api_client_credentials.chunk.js"
FLAGS_MANGLED = "feature_flags_mangled.chunk.js"
FLAGS_ALIASED = "feature_flags_aliased.js"
FIXTURE_NAMES = (STOREFRONT, API_CLIENT, FLAGS_MANGLED, FLAGS_ALIASED)

STRIPE_SECRET = "sk_live_" + "zSf1kMJPKXskKVZX3CtdMefc"
GITHUB_PAT = "ghp_" + "dm5ujiwLp4rNNPHSyMbqrlWi3vrM6jI6nLri"
LD_CLIENT_SIDE_ID = "cff694abbb01b5635d426997"


def _analyze(name: str, location: str | None = None, *, min_confidence: str = "low") -> list[Finding]:
    source = (FIXTURES / name).read_text(encoding="utf-8")
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.success and parsed.ast is not None and not parsed.partial, parsed.errors[:2]
    file_url = location or name
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, file_url, digest)
    context = AnalysisContext(
        file_url=file_url, file_hash=digest, source_content=source, is_first_party=True,
    )
    rules = Config().rules if min_confidence == "low" else RuleConfig(min_confidence=min_confidence)
    engine = RuleEngine(rules)
    engine.register_defaults()
    return list(engine.analyze(ir, context))


def _secret(findings: list[Finding], value: str) -> Finding:
    (finding,) = [
        f for f in findings if f.category is Category.SECRET and f.extracted_value == value
    ]
    return finding


# ----------------------------------------------------------------------------------------- R3-04


@pytest.mark.parametrize(
    "location",
    [
        "https://app.test.acme-shop.com/static/js/77.4f3a9c.chunk.js",
        "https://shop.example.com/static/js/77.4f3a9c.chunk.js",
        "https://cdn.acme-shop.com/static/js/77.4f3a9c.chunk.js?build=v3.test.1",
        "https://cdn.acme-shop.com/static/js/77.4f3a9c.chunk.js#fixtures/x",
    ],
)
@pytest.mark.parametrize("min_confidence", ["low", "medium", "high"])
def test_r304_host_scheme_and_query_are_never_test_context(location: str, min_confidence: str) -> None:
    findings = _analyze(STOREFRONT, location, min_confidence=min_confidence)

    for value in (STRIPE_SECRET, GITHUB_PAT):
        finding = _secret(findings, value)
        assert (finding.severity, finding.confidence) == (Severity.CRITICAL, Confidence.HIGH)
        assert "test-context" not in finding.tags


@pytest.mark.parametrize(
    ("location", "marker"),
    [
        ("https://cdn.acme-shop.com/test/static/js/77.4f3a9c.chunk.js", "/test/"),
        ("https://www.acme-shop.com/assets/fixtures/77.4f3a9c.chunk.js", "/fixtures/"),
        ("https://www.acme-shop.com/spec/77.4f3a9c.chunk.js", "/spec/"),
        ("file:///C:/work/storefront/src/__tests__/storefront.test.js", "/__tests__/"),
    ],
)
@pytest.mark.parametrize("min_confidence", ["low", "medium", "high"])
def test_r304_test_path_demotes_provider_secrets_by_severity_and_never_drops_them(
    location: str, marker: str, min_confidence: str,
) -> None:
    findings = _analyze(STOREFRONT, location, min_confidence=min_confidence)

    for value in (STRIPE_SECRET, GITHUB_PAT):
        finding = _secret(findings, value)
        assert finding.confidence is Confidence.HIGH
        assert finding.severity is Severity.HIGH
        assert finding.metadata["pre_demotion_severity"] == "critical"
        assert "test-context" in finding.tags
        assert marker in finding.metadata["test_context_reason"]


def test_r304_generic_secret_in_a_test_path_is_demoted_with_an_auditable_reason() -> None:
    findings = _analyze(STOREFRONT, "https://cdn.acme-shop.com/test/static/js/77.4f3a9c.chunk.js")

    password = _secret(findings, "Vq7#mR2xLp9wZt")
    assert password.confidence is Confidence.LOW
    assert "test-context" in password.tags
    assert "'/test/'" in password.metadata["test_context_reason"]


def test_r304_production_path_control_is_unchanged() -> None:
    findings = _analyze(STOREFRONT, "https://www.acme-shop.com/static/js/77.4f3a9c.chunk.js")

    assert {
        (f.value_type, f.severity, f.confidence)
        for f in findings
        if f.category is Category.SECRET
    } == {
        ("stripe_secret_key", Severity.CRITICAL, Confidence.HIGH),
        ("github_pat", Severity.CRITICAL, Confidence.HIGH),
        ("generic_secret", Severity.MEDIUM, Confidence.HIGH),
    }


# ----------------------------------------------------------------------------------------- R3-07


def test_r307_bearer_template_and_concatenation_are_auth_headers() -> None:
    findings = _analyze(API_CLIENT)

    for value in ("4747652274a1e5395a8ce3be0895d1ca", "8e6e783563f06d22aaffa4573292f91e"):
        finding = _secret(findings, value)
        assert (finding.value_type, finding.severity, finding.confidence) == (
            "auth_header", Severity.MEDIUM, Confidence.MEDIUM,
        )
        assert finding.metadata["matched_text"] == f"Bearer {value}"


def test_r307_quoted_header_key_with_template_value_is_an_api_key() -> None:
    finding = _secret(_analyze(API_CLIENT), "59f34cac5658cd749e17a32a6a3af3e7")

    assert (finding.value_type, finding.severity, finding.confidence) == (
        "api_key", Severity.HIGH, Confidence.HIGH,
    )


@pytest.mark.parametrize(
    ("value", "value_type", "operator"),
    [
        ("XS8I7ICIHEcBmBppXzRx1p5GZu0iwsfo", "api_key", "||"),
        ("x0Y4YcqbHsVtwyjq1QqFd0f2mUAg01vI", "access_token", "??"),
        ("5v8qYEHyK8rAC0MIKyDZBTNiea6hGawF", "api_key", "?:"),
        ("QRrIhHl50I4AD5vLZUyp1xl7ihhgILuD", "api_key", "?:"),
    ],
)
def test_r307_fallback_and_conditional_alternatives_are_slot_values(
    value: str, value_type: str, operator: str,
) -> None:
    finding = _secret(_analyze(API_CLIENT), value)

    assert finding.value_type == value_type
    assert (finding.severity, finding.confidence) == (Severity.HIGH, Confidence.HIGH)
    assert finding.metadata["slot_value_alternative"] == operator
    assert "likely_fp" not in finding.metadata


def test_r307_placeholders_labels_and_runtime_bearer_values_stay_quiet() -> None:
    findings = _analyze(API_CLIENT)
    values = {f.extracted_value for f in findings if f.category is Category.SECRET}

    assert "Quarterly revenue dashboard" not in values
    assert "YOUR_API_KEY_HERE" not in values
    assert not any(value.startswith("Bearer") for value in values)
    assert len(values) == 7


# ----------------------------------------------------------------------------------- R3-03 (LD)


def test_r303_mangled_initialize_client_reads_are_launchdarkly_flags() -> None:
    findings = _analyze(FLAGS_MANGLED)
    flags = {
        f.extracted_value: f for f in findings if f.value_type == "flag_sdk"
    }

    assert set(flags) == {"enable-admin-export", "billing-v2"}
    assert flags["enable-admin-export"].metadata["sdk"] == "launchdarkly"
    assert flags["enable-admin-export"].metadata["sdk_provenance"] == "initialize_shape_client"


def test_r303_client_side_id_is_a_public_launchdarkly_identifier_not_a_secret() -> None:
    findings = _analyze(FLAGS_MANGLED)

    ids = [f for f in findings if f.value_type == "launchdarkly_client_side_id"]
    assert [(f.extracted_value, f.category, f.severity, f.confidence) for f in ids] == [
        (LD_CLIENT_SIDE_ID, Category.FLAG, Severity.LOW, Confidence.HIGH),
    ]
    assert "public-identifier" in ids[0].tags
    # The LD-shaped occurrence is not a secret; the same string in non-LD calls of the other
    # module keeps whatever the secret lanes decide for it there (never a client-side ID).
    first_ld_call = ids[0].evidence.column
    assert not any(
        f.category is Category.SECRET
        and f.extracted_value == LD_CLIENT_SIDE_ID
        and f.evidence.column == first_ld_call
        for f in findings
    )


def test_r303_non_launchdarkly_initialize_calls_are_not_attributed() -> None:
    findings = _analyze(FLAGS_MANGLED)

    assert "not-a-launchdarkly-flag" not in {f.extracted_value for f in findings}
    assert len([f for f in findings if f.value_type == "launchdarkly_client_side_id"]) == 1


def test_r303_aliased_launchdarkly_hooks_are_flag_reads() -> None:
    findings = _analyze(FLAGS_ALIASED)
    flags = {f.extracted_value: f for f in findings if f.value_type == "flag_sdk"}

    assert set(flags) == {"newBilling", "adminConsole", "beta-reports"}
    assert all(f.metadata.get("sdk") == "launchdarkly" for f in flags.values())
    assert flags["beta-reports"].metadata["sdk_provenance"] == "react_hook_client"


def test_r303_non_vendor_and_shadowed_aliases_are_not_flag_reads() -> None:
    values = {f.extracted_value for f in _analyze(FLAGS_ALIASED)}

    assert "draftMode" not in values
    assert "shadowedFlag" not in values


def test_r303_provider_option_client_side_id_is_classified() -> None:
    ids = [
        f for f in _analyze(FLAGS_ALIASED) if f.value_type == "launchdarkly_client_side_id"
    ]

    assert [(f.extracted_value, f.metadata["sdk_provenance"]) for f in ids] == [
        (LD_CLIENT_SIDE_ID, "client_side_id_option"),
    ]


# ---------------------------------------------------------------------------- fixture governance
# The GOV-01 checks of the shared production-shape suite, applied to this directory.

# Every credential-shaped or identifier value in the fixtures: random bodies generated for this module
# (seed 20261201), never taken from a real system.
_DECLARED_FAKE_VALUES = frozenset(
    {
        STRIPE_SECRET,
        GITHUB_PAT,
        "pk_live_" + "51QzX7mK2vN8rT4wY6uP0sL3d",
        "Vq7#mR2xLp9wZt",
        "4747652274a1e5395a8ce3be0895d1ca",
        "59f34cac5658cd749e17a32a6a3af3e7",
        "8e6e783563f06d22aaffa4573292f91e",
        "XS8I7ICIHEcBmBppXzRx1p5GZu0iwsfo",
        "x0Y4YcqbHsVtwyjq1QqFd0f2mUAg01vI",
        "5v8qYEHyK8rAC0MIKyDZBTNiea6hGawF",
        "QRrIhHl50I4AD5vLZUyp1xl7ihhgILuD",
        LD_CLIENT_SIDE_ID,
    }
)


def test_r3s_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(FIXTURE_NAMES)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_r3s_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for name in FIXTURE_NAMES:
        source = (FIXTURES / name).read_text(encoding="utf-8")
        parsed = (
            parse_js(source, language_hint=language_hint_from_path(name)) if hinted else parse_js(source)
        )
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((name, parsed.errors[:2]))
    assert not failures


def test_r3s_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
    repository_root = FIXTURES.parents[2]
    for path in sorted(item for item in FIXTURES.rglob("*") if item.is_file()):
        relative = path.relative_to(repository_root).as_posix()
        distribution_verifier._validate_archive_path(relative, "fixture")
        distribution_verifier._validate_payload_path(relative, "fixture")


def test_r3s_fixtures_carry_only_declared_fake_values() -> None:
    sources = "".join((FIXTURES / name).read_text(encoding="utf-8") for name in FIXTURE_NAMES)
    reported = {
        f.extracted_value
        for name in FIXTURE_NAMES
        for f in _analyze(name)
        if f.category in {Category.SECRET, Category.CONFIG}
        or f.value_type == "launchdarkly_client_side_id"
    }

    # Every credential-shaped value the detectors see is one of the declared synthetic values ...
    assert reported <= _DECLARED_FAKE_VALUES
    # ... and every declared value really occurs in a fixture (the list stays exact).
    assert all(value in sources for value in _DECLARED_FAKE_VALUES)
