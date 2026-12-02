"""Semantic suppression evidence must stay ephemeral and provider-safe."""

from __future__ import annotations

import base64
import hashlib
import json

from bundleInspector.config import Config
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, JSAsset, Report
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
)

_ENDPOINT = "/api/admin-export"
_ENCODED_ENDPOINT = base64.b64encode(_ENDPOINT.encode("ascii")).decode("ascii")
_FLAG_KEY = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
_ENCODED_AWS_KEY = base64.b64encode(_AWS_KEY.encode("ascii")).decode("ascii")
_URL = "https://example.test/assets/semantic-evidence.js"
_AUTHORITY_KEY = b"s" * 32
_PRIVATE_FIELD_NAMES = (
    "semantic_evidence",
    "subject_sha256",
    "producer_range",
    "consumer_range",
)


def _raw_report() -> tuple[Report, AnalysisContext]:
    # SDK execution can replace global functions. Pin the intrinsic so this
    # fixture continues to exercise privacy for an authenticated decoded secret.
    source_text = (
        "const nativeAtob=atob;\n"
        "function decode(value){return atob(value)}\n"
        f'fetch(decode("{_ENCODED_ENDPOINT}"));\n'
        'import * as LDClient from "launchdarkly-js-client-sdk";\n'
        'const client=LDClient.initialize("client-id");\n'
        f'client.variation("{_FLAG_KEY}",false);\n'
        f'const credential=nativeAtob("{_ENCODED_AWS_KEY}");'
    )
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
    findings = engine.analyze(ir, context)

    assert not any(
        finding.category is Category.SECRET and finding.value_type == "potential_secret"
        for finding in findings
    )
    providers = [
        finding
        for finding in findings
        if finding.category is Category.SECRET and finding.value_type == "aws_access_key"
    ]
    assert len(providers) == 1

    report = Report(
        id="semantic-evidence-authority-report",
        job_id="semantic-evidence-authority-job",
        assets=[
            JSAsset(
                id="semantic-evidence-authority-asset",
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
    return report, context


def test_semantic_occurrence_evidence_is_not_persisted_or_authorized() -> None:
    raw, context = _raw_report()
    authority = build_source_redaction_authority(raw, _AUTHORITY_KEY)
    committed = sanitize_report_copy(raw)
    committed.source_redaction_authority = authority

    assert authority is None
    blobs = (
        json.dumps(context.metadata, allow_nan=False, sort_keys=True),
        json.dumps(committed.model_dump(mode="json"), allow_nan=False, sort_keys=True),
    )
    for blob in blobs:
        for field_name in _PRIVATE_FIELD_NAMES:
            assert field_name not in blob
    assert [f.extracted_value for f in committed.findings] == [f.extracted_value for f in raw.findings]
    assert _ENCODED_AWS_KEY in blobs[-1]
