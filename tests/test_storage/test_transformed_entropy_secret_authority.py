"""Source authority for transformed entropy findings must remain source-only."""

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

_DECODED = "aX9bY2cZmN4pQ7rT8sV1wU3x00000"
_ENCODED = base64.b64encode(_DECODED.encode("latin-1")).decode("ascii")
_URL = "https://example.test/assets/app.js"
_KEY = b"t" * 32


def _raw_report(
    source_text: str,
    *,
    expected_decoded: str = _DECODED,
    expected_encoded: str = _ENCODED,
) -> Report:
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
    transformed = [
        finding
        for finding in findings
        if finding.value_type == "potential_secret"
        and finding.metadata.get("static_transform") == "atob"
    ]
    assert len(transformed) == 1
    assert transformed[0].extracted_value == expected_encoded
    assert expected_decoded not in transformed[0].model_dump_json()

    report = Report(
        id="transformed-entropy-authority-report",
        job_id="transformed-entropy-authority-job",
        assets=[
            JSAsset(
                id="transformed-entropy-authority-asset",
                url=_URL,
                content_hash=content_hash,
                normalized_hash=content_hash,
                content=source,
                size=len(source),
                parse_success=True,
            )
        ],
        findings=transformed,
    )
    report.compute_summary()
    return report


@pytest.mark.parametrize(
    ("source", "authority_type"),
    [
        (
            f'const credentialMaterial=atob("{_ENCODED}");',
            SourceRedactionAuthority,
        ),
        (
            (f'const decode=window.atob;const credentialMaterial=decode("{_ENCODED}");'),
            SourceRedactionAuthority,
        ),
        (
            (
                f'const left="{_ENCODED[:20]}";'
                f'const right="{_ENCODED[20:]}";'
                "const credentialMaterial=atob(left+right);"
            ),
            SourceRedactionAuthorityV2,
        ),
    ],
)
def test_transformed_entropy_authority_validates_without_decoded_material(
    source: str,
    authority_type: type[SourceRedactionAuthority] | type[SourceRedactionAuthorityV2],
) -> None:
    raw = _raw_report(source)
    authority = build_source_redaction_authority(raw, _KEY)

    assert type(authority) is authority_type
    authority_blob = json.dumps(
        authority.model_dump(mode="json"),
        allow_nan=False,
        sort_keys=True,
    )
    assert _DECODED not in authority_blob
    assert _ENCODED not in authority_blob

    committed = sanitize_report_copy(raw)
    committed.source_redaction_authority = authority
    assert validate_source_redaction_authority(committed, _KEY)
    committed_blob = json.dumps(
        committed.model_dump(mode="json"),
        allow_nan=False,
        sort_keys=True,
    )
    assert _DECODED not in committed_blob
    assert _ENCODED not in committed_blob


def test_transformed_query_credential_authority_persists_no_raw_material() -> None:
    token = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
    decoded = f"/api/export?access_token={token}"
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    raw = _raw_report(
        f'fetch(atob("{encoded}"));',
        expected_decoded=decoded,
        expected_encoded=encoded,
    )
    authority = build_source_redaction_authority(raw, _KEY)
    committed = sanitize_report_copy(raw)
    committed.source_redaction_authority = authority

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
    for blob in (authority_blob, committed_blob):
        assert decoded not in blob
        assert token not in blob
        assert encoded not in blob
