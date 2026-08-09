"""Multiple transformed provider findings retain source authority without disclosure."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import JSAsset, Report
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
    validate_source_redaction_authority,
)

_AWS = "AKIAABCDEFGHIJKLMNOP"
_GITHUB = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
_DECODED = f"{_AWS}:{_GITHUB}"
_URL = "https://example.test/assets/app.js"
_KEY = b"m" * 32


def _raw_report(
    decoded: str,
    expected_types: list[str],
) -> tuple[Report, str]:
    encoded = base64.b64encode(decoded.encode("latin-1")).decode("ascii")
    source_text = f'const credential=atob("{encoded}");'
    source = source_text.encode("utf-8")
    content_hash = hashlib.sha256(source).hexdigest()
    parsed = parse_js(source_text)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _URL, content_hash)
    context = AnalysisContext(
        file_url=_URL,
        file_hash=content_hash,
        source_content=source_text,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = [
        finding
        for finding in engine.analyze(ir, context)
        if finding.value_type in {"aws_access_key", "github_pat"}
        and finding.metadata.get("static_transform") == "atob"
    ]
    assert [finding.value_type for finding in findings] == expected_types
    assert [finding.extracted_value for finding in findings] == [encoded, encoded]
    assert len({finding.id for finding in findings}) == 2

    report = Report(
        id="transformed-provider-authority-report",
        job_id="transformed-provider-authority-job",
        assets=[
            JSAsset(
                id="transformed-provider-authority-asset",
                url=_URL,
                content_hash=content_hash,
                normalized_hash=content_hash,
                content=source,
                size=len(source),
                parse_success=True,
            )
        ],
        findings=findings,
    )
    report.compute_summary()
    return report, encoded


@pytest.mark.parametrize(
    ("decoded", "expected_types"),
    [
        (_DECODED, ["aws_access_key", "github_pat"]),
        (f"{_AWS}:{_AWS}", ["aws_access_key", "aws_access_key"]),
    ],
)
def test_transformed_provider_multiplicity_authority_and_sanitizer_are_private(
    decoded: str,
    expected_types: list[str],
) -> None:
    raw, encoded = _raw_report(decoded, expected_types)
    authority = build_source_redaction_authority(raw, _KEY)
    committed = sanitize_report_copy(raw)
    committed.source_redaction_authority = authority

    assert len(committed.findings) == 2
    assert validate_source_redaction_authority(committed, _KEY)
    authority_blob = json.dumps(
        authority.model_dump(mode="json"),
        allow_nan=False,
        sort_keys=True,
    )
    committed_blob = json.dumps(
        committed.model_dump(mode="json"),
        allow_nan=False,
        sort_keys=True,
    )
    for material in (decoded, _AWS, _GITHUB, encoded):
        assert material not in authority_blob
        assert material not in committed_blob
