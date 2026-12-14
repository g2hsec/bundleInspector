"""Generic entropy detection for statically transformed secret material."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Finding

_DECODED_SECRET = "aX9bY2cZmN4pQ7rT8sV1wU3x00000"
_ENCODED_SECRET = base64.b64encode(_DECODED_SECRET.encode("latin-1")).decode("ascii")
_DECODED_FLAG = "feature_flag_checkout_000"
_ENCODED_FLAG = base64.b64encode(_DECODED_FLAG.encode("latin-1")).decode("ascii")
_AWS_DECODED = "AKIAABCDEFGHIJKLMNOP"
_AWS_ENCODED = "QUtJQUFCQ0RFRkdISUpLTE1OT1A="
_API_DECODED = "/api/admin-export"
_API_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="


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


def _potential_secrets(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in findings
        if finding.category is Category.SECRET and finding.value_type == "potential_secret"
    ]


def _values(findings: list[Finding], value_type: str) -> list[str]:
    return [finding.extracted_value for finding in findings if finding.value_type == value_type]


def test_transformed_entropy_matches_plaintext_scoring_without_disclosure() -> None:
    plaintext = _potential_secrets(_analyze(f'const credentialMaterial="{_DECODED_SECRET}";'))
    transformed = _potential_secrets(
        _analyze(f'const credentialMaterial=atob("{_ENCODED_SECRET}");')
    )

    assert len(plaintext) == 1
    assert len(transformed) == 1
    plain = plaintext[0]
    encoded = transformed[0]
    assert encoded.extracted_value == _ENCODED_SECRET
    assert encoded.severity is plain.severity
    assert encoded.confidence is plain.confidence
    assert encoded.title == plain.title
    for metric in (
        "entropy",
        "normalized_entropy",
        "bigram_entropy",
        "char_class_diversity",
    ):
        assert encoded.metadata[metric] == pytest.approx(plain.metadata[metric])

    decoded_digest = hashlib.sha256(_DECODED_SECRET.encode("latin-1")).hexdigest()
    assert {"secret", "entropy", "encoded-source", "static-transform-atob"} <= set(encoded.tags)
    assert encoded.metadata["static_transform"] == "atob"
    assert encoded.metadata["decoded_value_length"] == len(_DECODED_SECRET)
    assert encoded.metadata["decoded_value_sha256"] == decoded_digest
    assert encoded.metadata["resolved_match_start"] == 0
    assert encoded.metadata["resolved_match_end"] == len(_ENCODED_SECRET)
    assert encoded.metadata["transformed_match_start"] == 0
    assert encoded.metadata["transformed_match_end"] == len(_DECODED_SECRET)

    assert encoded.metadata["decoded_credential"] == _DECODED_SECRET
    serialized = json.dumps(encoded.model_dump(mode="json"), sort_keys=True)
    # The credential is reported in `decoded_credential`; the decoding internals are not.
    assert _DECODED_SECRET in serialized
    assert "analysis_value" not in serialized
    assert '"decoded_value":' not in serialized


def test_transformed_entropy_has_no_encoded_literal_duplicate() -> None:
    findings = _analyze(f'const credentialMaterial=atob("{_ENCODED_SECRET}");')
    candidates = _potential_secrets(findings)

    assert len(candidates) == 1
    assert candidates[0].extracted_value == _ENCODED_SECRET
    assert not any(
        finding.category is Category.SECRET and finding.extracted_value == _DECODED_SECRET
        for finding in findings
    )


def test_decoded_feature_flag_is_not_promoted_to_entropy_secret() -> None:
    findings = _analyze(f'const flagKey=atob("{_ENCODED_FLAG}");')

    assert not any(
        finding.category is Category.SECRET and finding.value_type == "potential_secret"
        for finding in findings
    )
    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in findings],
        sort_keys=True,
    )
    assert _DECODED_FLAG not in serialized


def test_all_operational_feature_flags_have_no_secret_subtype() -> None:
    source = (
        Path(__file__).parents[1] / "corpus" / "manual" / "flag_literal_positive.js"
    ).read_text(encoding="utf-8")
    findings = _analyze(source)

    assert len(_values(findings, "feature_flag")) == 25
    assert [finding for finding in findings if finding.category is Category.SECRET] == []


@pytest.mark.parametrize(
    "initializer",
    [
        "atob",
        "window.atob",
    ],
)
def test_intrinsic_alias_preserves_provider_secret_and_api_parity(
    initializer: str,
) -> None:
    baseline = _analyze(f'const credential=atob("{_AWS_ENCODED}");fetch(atob("{_API_ENCODED}"));')
    aliased = _analyze(
        f"const decode={initializer};"
        f'const credential=decode("{_AWS_ENCODED}");'
        f'fetch(decode("{_API_ENCODED}"));'
    )

    baseline_aws = next(finding for finding in baseline if finding.value_type == "aws_access_key")
    aliased_aws = next(finding for finding in aliased if finding.value_type == "aws_access_key")
    assert aliased_aws.extracted_value == _AWS_ENCODED
    assert aliased_aws.severity is baseline_aws.severity
    assert aliased_aws.confidence is baseline_aws.confidence
    assert aliased_aws.metadata["static_transform"] == "atob"
    assert _values(aliased, "api_endpoint") == _values(
        baseline,
        "api_endpoint",
    )
    assert _API_DECODED in _values(aliased, "api_endpoint")
    potential_values = _values(aliased, "potential_secret")
    assert _AWS_ENCODED not in potential_values
    assert _API_ENCODED not in potential_values
    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in aliased],
        sort_keys=True,
    )
    assert _AWS_DECODED in serialized
    assert aliased_aws.metadata["decoded_credential"] == _AWS_DECODED


@pytest.mark.parametrize("initializer", ["atob", "window.atob"])
def test_intrinsic_alias_preserves_transformed_entropy_and_flag_suppression(
    initializer: str,
) -> None:
    findings = _analyze(
        f"const decode={initializer};"
        f'const credentialMaterial=decode("{_ENCODED_SECRET}");'
        f'const flagKey=decode("{_ENCODED_FLAG}");'
    )

    transformed = _potential_secrets(findings)
    assert len(transformed) == 1
    assert transformed[0].extracted_value == _ENCODED_SECRET
    assert transformed[0].metadata["static_transform"] == "atob"
    serialized = json.dumps(
        [finding.model_dump(mode="json") for finding in findings],
        sort_keys=True,
    )
    assert transformed[0].metadata["decoded_credential"] == _DECODED_SECRET
    assert _DECODED_SECRET in serialized
    # A feature flag is not a credential: it is neither typed as a secret nor disclosed.
    assert _DECODED_FLAG not in serialized
