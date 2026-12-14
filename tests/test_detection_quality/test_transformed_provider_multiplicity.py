"""Secret matches inside one decoded source retain multiplicity without disclosure."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding

_AWS = "AKIAABCDEFGHIJKLMNOP"
_GITHUB = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"


def _encoded(value: str) -> str:
    return base64.b64encode(value.encode("latin-1")).decode("ascii")


def _analyze(source: str) -> list[Finding]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context)


def _provider_findings(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type in {"aws_access_key", "github_pat"}
    ]


def _entropy_findings(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type == "potential_secret"
        and "static-transform-atob" in finding.tags
    ]


def test_repeated_provider_matches_preserve_plaintext_multiplicity() -> None:
    decoded = f"{_AWS}:{_AWS}"
    encoded = _encoded(decoded)
    plaintext = _provider_findings(_analyze(f'const credential="{decoded}";'))
    transformed = _provider_findings(_analyze(f'const credential=atob("{encoded}");'))

    assert [finding.value_type for finding in plaintext] == [
        "aws_access_key",
        "aws_access_key",
    ]
    assert [finding.value_type for finding in transformed] == [
        "aws_access_key",
        "aws_access_key",
    ]
    assert [finding.extracted_value for finding in transformed] == [encoded, encoded]
    assert [
        (
            finding.metadata["transformed_match_start"],
            finding.metadata["transformed_match_end"],
        )
        for finding in transformed
    ] == [(0, len(_AWS)), (len(_AWS) + 1, len(decoded))]


def test_mixed_provider_matches_preserve_type_and_span_identity() -> None:
    decoded = f"{_AWS}:{_GITHUB}"
    encoded = _encoded(decoded)
    transformed = _provider_findings(_analyze(f'const credential=atob("{encoded}");'))

    assert [finding.value_type for finding in transformed] == [
        "aws_access_key",
        "github_pat",
    ]
    assert [finding.extracted_value for finding in transformed] == [encoded, encoded]
    expected_spans = [(0, len(_AWS)), (len(_AWS) + 1, len(decoded))]
    assert [
        (
            finding.metadata["transformed_match_start"],
            finding.metadata["transformed_match_end"],
        )
        for finding in transformed
    ] == expected_spans
    assert [finding.metadata["decoded_match_sha256"] for finding in transformed] == [
        hashlib.sha256(_AWS.encode("latin-1")).hexdigest(),
        hashlib.sha256(_GITHUB.encode("latin-1")).hexdigest(),
    ]
    assert [finding.metadata["decoded_match_length"] for finding in transformed] == [
        len(_AWS),
        len(_GITHUB),
    ]

    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in transformed],
        sort_keys=True,
    )
    # Each credential is reported in its own finding's `decoded_credential`; the payload that
    # joined them is not republished.
    assert decoded not in serialized
    assert [finding.metadata["decoded_credential"] for finding in transformed] == [_AWS, _GITHUB]
    assert _AWS in serialized and _GITHUB in serialized


def test_context_filter_identity_is_bounded_and_transform_specific() -> None:
    decoded = f"{_AWS}:{_GITHUB}"
    encoded = _encoded(decoded)
    transformed = _provider_findings(_analyze(f'const credential=atob("{encoded}");'))

    keys = [ContextFilter._secret_occurrence_key(finding) for finding in transformed]
    assert len(keys) == 2
    assert len(set(keys)) == 2
    assert all(len(key) == 9 for key in keys)

    forged = transformed[0].model_copy(deep=True)
    forged.metadata["transformed_match_start"] = True
    assert len(ContextFilter._secret_occurrence_key(forged)) == 5

    plaintext = _provider_findings(_analyze(f'const credential="{_AWS}";'))[0]
    assert len(ContextFilter._secret_occurrence_key(plaintext)) == 5


@pytest.mark.parametrize(
    "fields",
    [
        ("access_token", "client_secret"),
        ("client_secret", "access_token"),
    ],
)
def test_generic_query_secrets_preserve_transformed_span_identity(
    fields: tuple[str, str],
) -> None:
    values = {
        "access_token": "Ab3dEf5hIj7lMn9pQr2tUv4x",
        "client_secret": "Zy8xWv6uTs4rQp2nMl9kJh7g",
    }
    decoded = "https://api.example.test/x?" + "&".join(f"{name}={values[name]}" for name in fields)
    encoded = _encoded(decoded)
    transformed = _entropy_findings(_analyze(f'const endpoint=atob("{encoded}"); fetch(endpoint);'))

    assert len(transformed) == 2
    expected_spans = [
        (decoded.index(values[name]), decoded.index(values[name]) + len(values[name]))
        for name in fields
    ]
    assert [
        (
            finding.metadata["transformed_match_start"],
            finding.metadata["transformed_match_end"],
        )
        for finding in transformed
    ] == expected_spans
    assert len({ContextFilter._secret_occurrence_key(finding) for finding in transformed}) == 2
    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in transformed],
        sort_keys=True,
    )
    assert decoded not in serialized
    assert {finding.metadata["decoded_credential"] for finding in transformed} == set(values.values())
    assert all(value in serialized for value in values.values())


def test_provider_and_generic_query_secret_spans_coexist() -> None:
    generic = "Ab3dEf5hIj7lMn9pQr2tUv4x"
    decoded = f"https://api.example.test/x?access_token={generic}&client_secret={_GITHUB}"
    encoded = _encoded(decoded)
    findings = _analyze(f'const endpoint=atob("{encoded}"); fetch(endpoint);')
    secrets = [finding for finding in findings if finding.category is Category.SECRET]

    assert [finding.value_type for finding in secrets] == ["github_pat", "potential_secret"]
    assert [
        (
            finding.metadata["transformed_match_start"],
            finding.metadata["transformed_match_end"],
        )
        for finding in secrets
    ] == [
        (decoded.index(_GITHUB), decoded.index(_GITHUB) + len(_GITHUB)),
        (decoded.index(generic), decoded.index(generic) + len(generic)),
    ]


def test_transformed_entropy_occurrence_key_rejects_malformed_or_unbounded_metadata() -> None:
    secret = "Ab3dEf5hIj7lMn9pQr2tUv4x"
    decoded = f"https://api.example.test/x?access_token={secret}"
    encoded = _encoded(decoded)
    finding = _entropy_findings(_analyze(f'const endpoint=atob("{encoded}"); fetch(endpoint);'))[0]

    assert len(ContextFilter._secret_occurrence_key(finding)) == 9
    malformed: list[Finding] = []
    for field, value in (
        ("transformed_match_start", True),
        ("transformed_match_end", finding.metadata["decoded_value_length"] + 1),
        ("decoded_value_length", 16_385),
        ("decoded_match_length", 1),
        ("decoded_match_sha256", "not-a-sha256"),
        ("matched_pattern_type", ""),
        ("matched_pattern_type", None),
    ):
        candidate = finding.model_copy(deep=True)
        candidate.metadata[field] = value
        malformed.append(candidate)

    keys = [ContextFilter._secret_occurrence_key(candidate) for candidate in malformed]
    assert all(len(key) == 5 for key in keys)
    assert len(set(keys)) == 1
