"""End-to-end source-redaction authority for statically decoded secrets."""

from __future__ import annotations

import hashlib
import json

import pytest

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    JSAsset,
    Report,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
    validate_source_redaction_authority,
)

_AWS_DECODED = "AKIAABCDEFGHIJKLMNOP"
_AWS_ENCODED = "QUtJQUFCQ0RFRkdISUpLTE1OT1A="
_ASSET_URL = "https://example.test/assets/app.js"
_KEY = b"e" * 32


def _report_for_source(source_text: str) -> Report:
    source = source_text.encode("utf-8")
    content_hash = hashlib.sha256(source).hexdigest()
    parsed = parse_js(source_text)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _ASSET_URL, content_hash)
    context = AnalysisContext(
        file_url=_ASSET_URL,
        file_hash=content_hash,
        source_content=source_text,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    assert [
        finding
        for finding in findings
        if finding.value_type == "aws_access_key"
        and finding.extracted_value == _AWS_ENCODED
    ]
    report = Report(
        id="encoded-secret-authority-report",
        job_id="encoded-secret-authority-job",
        assets=[
            JSAsset(
                id="encoded-secret-authority-asset",
                url=_ASSET_URL,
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
    return report


@pytest.mark.parametrize(
    ("source", "authority_type"),
    [
        (
            f'const credential=atob("{_AWS_ENCODED}");',
            SourceRedactionAuthority,
        ),
        (
            (
                f'const left="{_AWS_ENCODED[:14]}";'
                f'const right="{_AWS_ENCODED[14:]}";'
                "const credential=atob(left+right);"
            ),
            SourceRedactionAuthorityV2,
        ),
    ],
)
def test_encoded_secret_authority_validates_without_persisting_source_or_plaintext(
    source: str,
    authority_type: type[SourceRedactionAuthority] | type[SourceRedactionAuthorityV2],
) -> None:
    raw_report = _report_for_source(source)
    authority = build_source_redaction_authority(raw_report, _KEY)

    assert type(authority) is authority_type
    committed = sanitize_report_copy(raw_report)
    committed.source_redaction_authority = authority
    assert validate_source_redaction_authority(committed, _KEY)

    serialized = json.dumps(
        committed.model_dump(mode="json"),
        allow_nan=False,
        sort_keys=True,
    )
    assert _AWS_DECODED not in serialized
    assert _AWS_ENCODED not in serialized
