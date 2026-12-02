"""RED contract for authenticated JavaScript decode recipes in source authority v2."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from typing import Any, cast

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage import models as storage_models
from bundleInspector.storage import source_redaction_authority as authority_module
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)

_JOB_ID = "source-authority-v2-job"
_REPORT_ID = "source-authority-v2-report"
_PRINCIPAL_ID = "source-authority-v2-owner"
_ASSET_URL = "https://example.test/assets/source-authority-v2.js"
_AWS_SECRET = "AKIAABCDEFGHIJKLMNOP"
_LEGACY_SECRET = "A1b2C3d4E5f6G7h8"
_KEY = b"v" * 32

_V2Authority = type[Any]
_RecoveredContext = type[Any]
_RecoverContext = Callable[
    [Report, bytes, Callable[[str, int], Awaitable[bytes | None]]],
    Awaitable[Any],
]


def _require_v2_api() -> tuple[_V2Authority, _RecoveredContext, _RecoverContext]:
    authority_type = getattr(storage_models, "SourceRedactionAuthorityV2", None)
    context_type = getattr(authority_module, "RecoveredSourceRedactionContext", None)
    recover = getattr(authority_module, "recover_source_redaction_context", None)
    missing = [
        name
        for name, value in (
            ("SourceRedactionAuthorityV2", authority_type),
            ("RecoveredSourceRedactionContext", context_type),
            ("recover_source_redaction_context", recover),
        )
        if value is None
    ]
    assert not missing, f"source authority v2 API is unavailable: {', '.join(missing)}"
    assert isinstance(authority_type, type)
    assert isinstance(context_type, type)
    assert callable(recover)
    return authority_type, context_type, cast(_RecoverContext, recover)


def _actual_secret_report(
    source_text: str,
    *,
    report_id: str = _REPORT_ID,
    expected_secret: str = _AWS_SECRET,
) -> tuple[bytes, str, Report, Finding]:
    source = source_text.encode("utf-8")
    normalized_hash = hashlib.sha256(source).hexdigest()
    parsed = parse_js(source_text)
    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _ASSET_URL, normalized_hash)
    context = AnalysisContext(
        file_url=_ASSET_URL,
        file_hash=normalized_hash,
        source_content=source_text,
    )
    engine = RuleEngine()
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    finding = next(
        item
        for item in findings
        if item.category is Category.SECRET
        and item.value_type == "aws_access_key"
        and item.extracted_value == expected_secret
    )
    asset = JSAsset(
        id=f"{report_id}-asset",
        url=_ASSET_URL,
        content_hash=normalized_hash,
        normalized_hash=normalized_hash,
        content=source,
        size=len(source),
        parse_success=True,
    )
    report = Report(
        id=report_id,
        job_id=_JOB_ID,
        assets=[asset],
        findings=[finding],
    )
    report.compute_summary()
    return source, normalized_hash, report, finding


def _escaped_report() -> tuple[bytes, str, Report, Finding]:
    return _actual_secret_report(
        'const note = "한글";\n'
        r'const key = "\x41KIAABCDEFGHIJKLMNOP";'
        "\n"
    )


def _multiplicity_report() -> tuple[bytes, str, Report, Finding]:
    return _actual_secret_report(
        r'const unit="\x41BCD"; '
        r'const key="AKIA"+unit+unit+"EFGHIJKL";',
        report_id="source-authority-v2-multiplicity",
        expected_secret="AKIAABCDABCDEFGHIJKL",
    )


def _template_report() -> tuple[bytes, str, Report, Finding]:
    return _actual_secret_report(
        r"const key = `\x41KIAABCDEFGHIJKLMNOP`;",
        report_id="source-authority-v2-template",
    )


def _legacy_report() -> tuple[bytes, str, Report]:
    source = f"const token = '{_LEGACY_SECRET}';\n".encode()
    content_hash = hashlib.sha256(source).hexdigest()
    asset = JSAsset(
        id="source-authority-v1-asset",
        url="https://example.test/assets/source-authority-v1.js",
        content_hash=content_hash,
        normalized_hash=content_hash,
        content=source,
        size=len(source),
        parse_success=True,
    )
    raw_column = source.decode().index(_LEGACY_SECRET)
    finding = Finding(
        id="source-authority-v1-finding",
        rule_id="secret.authority.v1",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="legacy literal secret",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=raw_column - 1,
        ),
        extracted_value=_LEGACY_SECRET,
        masked_value="[MASKED]",
        metadata={
            "static_composed": False,
            "resolved_match_start": 0,
            "resolved_match_end": len(_LEGACY_SECRET),
        },
    )
    report = Report(
        id="source-authority-v1-report",
        job_id="source-authority-v1-job",
        assets=[asset],
        findings=[finding],
    )
    return source, content_hash, report


async def _recover_v2(
    report: Report,
    key: bytes,
    source: bytes,
    content_hash: str,
) -> Any:
    _authority_type, context_type, recover = _require_v2_api()

    async def exact_reader(candidate_hash: str, expected_size: int) -> bytes | None:
        assert candidate_hash == content_hash
        assert expected_size == len(source)
        return source

    recovered = await recover(report, key, exact_reader)
    assert type(recovered) is context_type
    return recovered
















def _flip_hex(value: str) -> str:
    assert value
    return ("0" if value[0] != "0" else "1") + value[1:]


def _mutate_v2_payload(payload: dict[str, Any], mutation: str) -> None:
    recipes = cast(list[dict[str, Any]], payload["recipes"])
    recipe = recipes[0]
    segments = cast(list[dict[str, Any]], recipe["segments"])
    if mutation == "decode_mode":
        current = segments[0]["decode_mode"]
        segments[0]["decode_mode"] = (
            "js_template_escape_v1"
            if current != "js_template_escape_v1"
            else "js_string_escape_v1"
        )
    elif mutation == "order":
        recipe["segments"] = list(reversed(segments))
    elif mutation == "multiplicity":
        seen: dict[tuple[int, int], int] = {}
        duplicate_index: int | None = None
        for index, segment in enumerate(segments):
            key = (segment["byte_start"], segment["byte_end"])
            if key in seen:
                duplicate_index = index
                break
            seen[key] = index
        assert duplicate_index is not None
        segments.pop(duplicate_index)
    elif mutation == "content_hash":
        recipe["content_hash"] = (
            "b" * 64 if recipe["content_hash"] != "b" * 64 else "c" * 64
        )
    elif mutation == "content_size":
        recipe["content_size"] += 1
    elif mutation == "pattern_authentication":
        recipe["pattern_authentication"] = _flip_hex(
            recipe["pattern_authentication"]
        )
    elif mutation == "recipe_authentication":
        recipe["authentication"] = _flip_hex(recipe["authentication"])
    elif mutation == "authority_authentication":
        payload["authentication"] = _flip_hex(payload["authentication"])
    else:
        raise AssertionError(f"unknown mutation: {mutation}")




