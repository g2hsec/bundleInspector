"""FIX-C2 item (3): byte-identical content analysed once shows its strongest location (S-4).

Byte-identical files are analysed once under a representative location; the other locations reach
the analysis as aliases (``SOURCE_ALIAS_URLS_METADATA_KEY``). FIX-C made the test/mock context
decision use every alias. FIX-C2 surfaces the result on the finding: the evidence keeps the analysed
location (exact for every copy), additive metadata names the strongest location, the alias count
and a bounded sorted sample, and the description names the strongest location when it is not the
evidence location. Credential-shaped values are synthetic fixtures assembled from fragments.
"""

from __future__ import annotations

import pytest

from bundleInspector.config import Config
from bundleInspector.core.dedup import SOURCE_ALIAS_URLS_METADATA_KEY
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity

_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"
_STRIPE_LIVE = "sk" + "_live_" + "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea"
_SOURCE = (
    f'export const cfg={{accessKeyId:"{_AWS_KEY_ID}",stripe:"{_STRIPE_LIVE}"}};\n'
    'export const load = () => fetch("/api/v1/accounts");\n'
)
_TEST_URL = "file:///repo/__tests__/creds.test.js"
_SRC_URL = "file:///repo/src/config.js"
_KEYS = ("strongest_content_location", "content_alias_urls", "content_alias_count")


def _engine(file_url: str, aliases: object = None) -> list[Finding]:
    parsed = parse_js(_SOURCE)
    assert parsed.success
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, file_url, "fixture-hash")
    context = AnalysisContext(file_url=file_url, file_hash="fixture-hash", source_content=_SOURCE)
    if aliases is not None:
        context.metadata[SOURCE_ALIAS_URLS_METADATA_KEY] = aliases
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


def _secrets(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.category == Category.SECRET]


def test_test_representative_shows_its_source_alias_and_keeps_full_severity() -> None:
    plain = {(f.value_type, f.extracted_value): f.description for f in _engine(_SRC_URL)}
    findings = _engine(_TEST_URL, (_SRC_URL,))

    secrets = _secrets(findings)
    assert {(f.value_type, f.severity, f.confidence) for f in secrets} == {
        ("aws_access_key", Severity.CRITICAL, Confidence.HIGH),
        ("stripe_secret_key", Severity.CRITICAL, Confidence.HIGH),
    }
    assert findings and all(f.evidence.file_url == _TEST_URL for f in findings)
    note = (
        f"Identical content is also at {_SRC_URL} (analysed once as {_TEST_URL}; "
        "1 other location(s))."
    )
    for finding in findings:
        assert finding.metadata["strongest_content_location"] == _SRC_URL
        assert finding.metadata["content_alias_urls"] == [_SRC_URL]
        assert finding.metadata["content_alias_count"] == 1
        original = plain[(finding.value_type, finding.extracted_value)].rstrip()
        separator = "" if not original or original.endswith((".", "!", "?")) else "."
        assert finding.description == f"{original}{separator} {note}".lstrip()


def test_note_joins_an_unterminated_or_empty_description_as_a_sentence() -> None:
    findings = [
        Finding(
            rule_id="custom-rule",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Custom",
            description=description,
            evidence=Evidence(file_url=_TEST_URL, file_hash="h", line=1),
            extracted_value="value",
            value_type="custom",
        )
        for description in ("Found a value", "Found a value. ", "")
    ]

    ContextFilter()._annotate_source_locations(findings, _TEST_URL, (_SRC_URL,))

    note = f"Identical content is also at {_SRC_URL} (analysed once as {_TEST_URL}; 1 other location(s))."
    assert [f.description for f in findings] == [
        f"Found a value. {note}",
        f"Found a value. {note}",
        note,
    ]


def test_every_category_of_the_content_is_annotated() -> None:
    findings = _engine(_TEST_URL, (_SRC_URL,))

    assert {f.category for f in findings} >= {Category.SECRET, Category.ENDPOINT}
    assert all(f.metadata.get("strongest_content_location") == _SRC_URL for f in findings)


def test_source_representative_lists_aliases_without_a_description_note() -> None:
    plain = {(f.value_type, f.extracted_value): f.description for f in _engine(_SRC_URL)}
    findings = _engine(_SRC_URL, (_TEST_URL,))

    assert findings
    for finding in findings:
        assert finding.metadata["strongest_content_location"] == _SRC_URL
        assert finding.metadata["content_alias_urls"] == [_TEST_URL]
        assert finding.metadata["content_alias_count"] == 1
        assert finding.description == plain[(finding.value_type, finding.extracted_value)]


@pytest.mark.parametrize("aliases", [None, (), [], "file:///repo/src/x.js", 7, (None, "", 3)])
def test_absent_or_malformed_aliases_add_nothing(aliases: object) -> None:
    plain = {(f.value_type, f.extracted_value): f for f in _engine(_TEST_URL)}
    findings = _engine(_TEST_URL, aliases)

    assert {(f.value_type, f.extracted_value) for f in findings} == set(plain)
    for finding in findings:
        assert not set(_KEYS) & set(finding.metadata)
        baseline = plain[(finding.value_type, finding.extracted_value)]
        assert finding.description == baseline.description
        assert finding.confidence == baseline.confidence


def test_test_only_content_keeps_its_test_location_and_test_context() -> None:
    aliases = ("file:///repo/fixtures/data.js", "file:///repo/x.spec.js")
    findings = _engine(_TEST_URL, aliases)

    secrets = _secrets(findings)
    # Test context: one severity step down, confidence kept, tag + reason (R3-04, FIX-R3S).
    assert secrets and all(
        f.confidence == Confidence.HIGH
        and f.severity == Severity.HIGH
        and "test-context" in f.tags
        for f in secrets
    )
    for finding in findings:
        assert finding.metadata["strongest_content_location"] == _TEST_URL
        assert finding.metadata["content_alias_urls"] == sorted(aliases)
        assert "Identical content is also at" not in finding.description


def test_choice_and_sample_are_independent_of_alias_order() -> None:
    aliases = [
        "file:///repo/zeta/config.js",
        "file:///repo/alpha/config.js",
        "file:///repo/spec/config.spec.js",
        "file:///repo/alpha/config.js",
    ]
    forward = _engine(_TEST_URL, tuple(aliases))
    backward = _engine(_TEST_URL, tuple(reversed(aliases)))

    def view(findings: list[Finding]) -> list[tuple[object, ...]]:
        return sorted(
            (f.value_type, f.extracted_value, f.description, *(repr(f.metadata[k]) for k in _KEYS))
            for f in findings
        )

    assert view(forward) == view(backward)
    assert forward[0].metadata["strongest_content_location"] == "file:///repo/alpha/config.js"
    assert forward[0].metadata["content_alias_urls"] == [
        "file:///repo/alpha/config.js",
        "file:///repo/spec/config.spec.js",
        "file:///repo/zeta/config.js",
    ]
    assert forward[0].metadata["content_alias_count"] == 3


def test_alias_sample_is_bounded_and_the_count_is_exact() -> None:
    aliases = tuple(f"file:///repo/pkg{index:02d}/config.js" for index in range(20))
    findings = _engine(_TEST_URL, aliases)

    for finding in findings:
        assert finding.metadata["content_alias_urls"] == list(aliases[:8])
        assert finding.metadata["content_alias_count"] == 20
        assert finding.metadata["strongest_content_location"] == aliases[0]
        assert "20 other location(s)" in finding.description


def test_annotation_is_idempotent() -> None:
    findings = _secrets(_engine(_TEST_URL, (_SRC_URL,)))
    descriptions = [f.description for f in findings]

    again = ContextFilter().filter_findings(
        findings,
        file_url=_TEST_URL,
        analysis_metadata={SOURCE_ALIAS_URLS_METADATA_KEY: (_SRC_URL,)},
    )

    assert [f.description for f in again] == descriptions
    assert all(f.description.count("Identical content is also at") == 1 for f in again)
