"""Source authority for transformed entropy findings must remain source-only."""

from __future__ import annotations

import base64
import hashlib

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
    # The decoded payload can be wider than the credential inside it -- a query string, say --
    # and `decoded_credential` reports only the credential. They coincide when the whole
    # payload is the credential, which is why this defaults to `expected_decoded`.
    expected_credential: str | None = None,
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
    # The literal stays the reported value and the anchor; the credential is reported beside it.
    assert transformed[0].extracted_value == expected_encoded
    credential = expected_decoded if expected_credential is None else expected_credential
    assert transformed[0].metadata["decoded_credential"] == credential
    assert credential in transformed[0].model_dump_json()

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
def test_transformed_entropy_originals_survive_projection(
    source: str,
    authority_type: type[SourceRedactionAuthority] | type[SourceRedactionAuthorityV2],
) -> None:
    raw = _raw_report(source)
    assert build_source_redaction_authority(raw, _KEY) is None
    committed = sanitize_report_copy(raw)
    assert committed.source_redaction_authority is None
    assert [f.extracted_value for f in committed.findings] == [f.extracted_value for f in raw.findings]
    assert [f.evidence.snippet for f in committed.findings] == [f.evidence.snippet for f in raw.findings]
    assert [f.value_type for f in committed.findings] == [f.value_type for f in raw.findings]
    assert all(f.masked_value is None for f in committed.findings)
    assert committed is not raw


def test_transformed_query_credential_persists_original_material() -> None:
    token = "QWxwaGE5eFZhcmlhbnQ3S2V5MjlQ"
    decoded = f"/api/export?access_token={token}"
    encoded = base64.b64encode(decoded.encode("ascii")).decode("ascii")
    raw = _raw_report(
        f'fetch(atob("{encoded}"));',
        expected_decoded=decoded,
        expected_encoded=encoded,
        expected_credential=token,
    )
    assert build_source_redaction_authority(raw, _KEY) is None
    committed = sanitize_report_copy(raw)
    assert committed.source_redaction_authority is None
    assert [f.extracted_value for f in committed.findings] == [f.extracted_value for f in raw.findings]
    serialized = committed.model_dump_json()
    assert committed.findings[0].evidence.snippet == raw.findings[0].evidence.snippet
    assert encoded in serialized
