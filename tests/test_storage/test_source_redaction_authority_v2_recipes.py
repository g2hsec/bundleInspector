"""RED contract for authenticated JavaScript decode recipes in source authority v2."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable
from copy import deepcopy
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import ValidationError

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import decode_js_string_literal
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage import models as storage_models
from bundleInspector.storage import source_redaction_authority as authority_module
from bundleInspector.storage.finding_store import (
    FindingStore,
    load_existing_report_head_key,
)
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
    SourceRedactionAuthority,
)
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
    prepare_source_redaction_authority,
    recover_source_redaction_index,
    sign_prepared_source_redaction_authority,
    source_redaction_authority_structure,
    validate_source_redaction_authority,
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


@pytest.mark.asyncio
async def test_actual_escaped_finding_persists_raw_free_v2_and_recovers_context(
    tmp_path: Path,
) -> None:
    authority_type, context_type, recover = _require_v2_api()
    source, content_hash, report, finding = _escaped_report()
    repository = JobRepository(tmp_path)
    repository.register_owner(_JOB_ID, _PRINCIPAL_ID)
    job_path = tmp_path / _JOB_ID
    store = FindingStore(job_path)

    report_path = await store.store_report(report)
    payload = report_path.read_bytes()
    decoded = json.loads(payload)

    assert _AWS_SECRET.encode() not in payload
    assert hashlib.sha256(_AWS_SECRET.encode()).hexdigest().encode() not in payload
    authority_payload = decoded["source_redaction_authority"]
    assert authority_payload["version"] == 2
    assert authority_payload["decode_profile"] == "js-cooked-provenance/v1"
    assert authority_payload["recipes"][0]["finding_id"] == finding.id
    assert {
        segment["decode_mode"]
        for segment in authority_payload["recipes"][0]["segments"]
    } == {"utf8_identity_v1", "js_string_escape_v1"}
    assert _AWS_SECRET not in json.dumps(
        authority_payload,
        ensure_ascii=True,
        sort_keys=True,
    )

    restarted = await FindingStore(job_path).get_report(_REPORT_ID)
    assert restarted is not None
    assert type(restarted.source_redaction_authority) is authority_type
    key = load_existing_report_head_key(job_path)
    assert key is not None
    assert validate_source_redaction_authority(restarted, key)
    await FindingStore(job_path).store_report(restarted)
    restarted = await FindingStore(job_path).get_report(_REPORT_ID)
    assert restarted is not None
    assert type(restarted.source_redaction_authority) is authority_type
    assert validate_source_redaction_authority(restarted, key)
    assert _AWS_SECRET.encode() not in report_path.read_bytes()

    async def exact_reader(candidate_hash: str, expected_size: int) -> bytes | None:
        assert candidate_hash == content_hash
        assert expected_size == len(source)
        return source

    recovered = await recover(restarted, key, exact_reader)
    assert type(recovered) is context_type
    assert recovered.replacements.contains(_AWS_SECRET)
    assert _AWS_SECRET not in recovered.replacements.replace(
        f"prefix:{_AWS_SECRET}:suffix"
    )

    spelling = rb"\x41KIAABCDEFGHIJKLMNOP"
    expected_start = source.index(spelling)
    assert dict(recovered.protected_intervals_by_content_hash) == {
        content_hash: ((expected_start, expected_start + len(spelling)),)
    }


@pytest.mark.asyncio
async def test_existing_v1_authority_validation_and_recovery_are_unchanged() -> None:
    source, content_hash, raw_report = _legacy_report()
    authority = build_source_redaction_authority(raw_report, _KEY)
    assert type(authority) is SourceRedactionAuthority
    assert authority.version == 1
    committed = sanitize_report_copy(raw_report)
    committed.source_redaction_authority = authority
    assert validate_source_redaction_authority(committed, _KEY)

    async def exact_reader(candidate_hash: str, expected_size: int) -> bytes | None:
        assert candidate_hash == content_hash
        assert expected_size == len(source)
        return source

    recovered = await recover_source_redaction_index(
        committed,
        _KEY,
        exact_reader,
    )
    assert recovered is not None
    assert _LEGACY_SECRET not in recovered.replace(
        f"prefix:{_LEGACY_SECRET}:suffix"
    )

    recover_context = getattr(
        authority_module,
        "recover_source_redaction_context",
        None,
    )
    context_type = getattr(
        authority_module,
        "RecoveredSourceRedactionContext",
        None,
    )
    if callable(recover_context) and isinstance(context_type, type):
        context = await recover_context(committed, _KEY, exact_reader)
        assert type(context) is context_type
        assert dict(context.protected_intervals_by_content_hash) == {}
        assert context.replacements.replace(_LEGACY_SECRET) != _LEGACY_SECRET


@pytest.mark.asyncio
async def test_v2_context_covers_every_authenticated_normalized_asset() -> None:
    source, content_hash, raw_report, _finding = _escaped_report()
    safe_source = b"const publicValue = 'safe';\n"
    safe_hash = hashlib.sha256(safe_source).hexdigest()
    raw_report.assets.append(
        JSAsset(
            id="source-authority-v2-safe-asset",
            url="https://example.test/assets/safe.js",
            content_hash=safe_hash,
            normalized_hash=safe_hash,
            content=safe_source,
            size=len(safe_source),
            parse_success=True,
        )
    )
    authority = build_source_redaction_authority(raw_report, _KEY)
    assert authority is not None
    committed = sanitize_report_copy(raw_report)
    committed.source_redaction_authority = authority
    reader_calls: list[str] = []

    async def exact_reader(candidate_hash: str, expected_size: int) -> bytes | None:
        reader_calls.append(candidate_hash)
        assert candidate_hash == content_hash
        assert expected_size == len(source)
        return source

    recovered = await authority_module.recover_source_redaction_context(
        committed,
        _KEY,
        exact_reader,
    )
    assert recovered is not None
    assert reader_calls == [content_hash]
    assert set(recovered.protected_intervals_by_content_hash) == {
        content_hash,
        safe_hash,
    }
    assert recovered.protected_intervals_by_content_hash[safe_hash] == ()
    assert (
        "f" * 64
        not in recovered.protected_intervals_by_content_hash
    )


@pytest.mark.asyncio
async def test_v2_context_preserves_every_same_line_static_concat_occurrence() -> None:
    authority_type, _context_type, _recover = _require_v2_api()
    source_text = (
        r'const a="\x41KIA"+"ABCDEFGHIJKLMNOP"; '
        r'const b="\x41KIA"+"ABCDEFGHIJKLMNOP";'
    )
    source = source_text.encode("utf-8")
    content_hash = hashlib.sha256(source).hexdigest()
    parsed = parse_js(source_text)
    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, _ASSET_URL, content_hash)
    engine = RuleEngine()
    engine.register_defaults()
    findings = [
        finding
        for finding in engine.analyze(
            ir,
            AnalysisContext(
                file_url=_ASSET_URL,
                file_hash=content_hash,
                source_content=source_text,
            ),
        )
        if finding.category is Category.SECRET
        and finding.value_type == "aws_access_key"
        and finding.extracted_value == _AWS_SECRET
    ]
    assert len(findings) == 2

    report = Report(
        id="source-authority-v2-repeated-occurrences",
        job_id=_JOB_ID,
        assets=[
            JSAsset(
                id="source-authority-v2-repeated-occurrences-asset",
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
    authority = build_source_redaction_authority(report, _KEY)
    assert type(authority) is authority_type
    assert {recipe.finding_id for recipe in authority.recipes} == {
        finding.id for finding in findings
    }

    committed = sanitize_report_copy(report)
    committed.source_redaction_authority = authority
    recovered = await _recover_v2(committed, _KEY, source, content_hash)
    intervals = recovered.protected_intervals_by_content_hash[content_hash]
    assert intervals == ((9, 16), (19, 35), (47, 54), (57, 73))

    from bundleInspector.mcp_server.privileged.redact import (
        redact_source_slice_bytes_result,
    )

    rendered = redact_source_slice_bytes_result(
        source,
        0,
        len(source),
        recovered.replacements,
        max_utf8_bytes=1024,
        protected_intervals=intervals,
    ).text
    assert _AWS_SECRET not in rendered
    assert r"\x41KIA" not in rendered
    assert rendered.count("***redacted***") == 4


def test_v2_recipe_preserves_semantic_order_and_repeated_source_multiplicity() -> None:
    authority_type, _context_type, _recover = _require_v2_api()
    source, content_hash, raw_report, finding = _multiplicity_report()
    authority = build_source_redaction_authority(raw_report, _KEY)
    assert type(authority) is authority_type
    assert authority.decode_profile == "js-cooked-provenance/v1"
    assert len(authority.recipes) == 1
    recipe = authority.recipes[0]
    assert recipe.finding_id == finding.id
    assert recipe.content_hash == content_hash
    assert recipe.content_size == len(source)

    akia = source.index(b"AKIA")
    escape = source.index(rb"\x41")
    identity = source.index(b"BCD", escape)
    suffix = source.index(b"EFGHIJKL")
    assert [
        (
            segment.value_start,
            segment.value_end,
            segment.byte_start,
            segment.byte_end,
            segment.decode_mode,
        )
        for segment in recipe.segments
    ] == [
        (0, 4, akia, akia + 4, "utf8_identity_v1"),
        (4, 5, escape, escape + 4, "js_string_escape_v1"),
        (5, 8, identity, identity + 3, "utf8_identity_v1"),
        (8, 9, escape, escape + 4, "js_string_escape_v1"),
        (9, 12, identity, identity + 3, "utf8_identity_v1"),
        (12, 20, suffix, suffix + 8, "utf8_identity_v1"),
    ]


@pytest.mark.asyncio
async def test_v2_template_escape_uses_shared_template_decoder() -> None:
    source, content_hash, raw_report, _finding = _template_report()
    authority = build_source_redaction_authority(raw_report, _KEY)
    assert authority is not None
    assert {
        segment.decode_mode
        for segment in authority.recipes[0].segments
    } == {"utf8_identity_v1", "js_template_escape_v1"}
    committed = sanitize_report_copy(raw_report)
    committed.source_redaction_authority = authority
    recovered = await _recover_v2(
        committed,
        _KEY,
        source,
        content_hash,
    )
    assert recovered.replacements.contains(_AWS_SECRET)


def test_raw_free_structure_matches_prepared_and_persisted_v1_and_v2() -> None:
    _source_v1, _hash_v1, raw_v1 = _legacy_report()
    prepared_v1 = prepare_source_redaction_authority(raw_v1)
    authority_v1 = sign_prepared_source_redaction_authority(prepared_v1, _KEY)
    assert prepared_v1 is not None
    assert type(authority_v1) is SourceRedactionAuthority
    v1_structure = source_redaction_authority_structure(prepared_v1)
    assert v1_structure == source_redaction_authority_structure(authority_v1)

    _source_v2, _hash_v2, raw_v2, _finding = _escaped_report()
    prepared_v2 = prepare_source_redaction_authority(raw_v2)
    authority_v2 = sign_prepared_source_redaction_authority(prepared_v2, _KEY)
    assert prepared_v2 is not None
    assert authority_v2 is not None
    v2_structure = source_redaction_authority_structure(prepared_v2)
    assert v2_structure == source_redaction_authority_structure(authority_v2)

    serialized = json.dumps(
        {"v1": v1_structure, "v2": v2_structure},
        ensure_ascii=True,
        sort_keys=True,
    )
    assert _LEGACY_SECRET not in serialized
    assert _AWS_SECRET not in serialized
    assert authority_v1.authentication not in serialized
    assert authority_v2.authentication not in serialized
    assert authority_v2.recipes[0].pattern_authentication not in serialized
    assert authority_v2.recipes[0].authentication not in serialized
    assert source_redaction_authority_structure(object()) is None

    committed_v1 = sanitize_report_copy(raw_v1)
    committed_v1.source_redaction_authority = authority_v1
    reused_v1 = prepare_source_redaction_authority(committed_v1)
    assert reused_v1 is not None
    assert source_redaction_authority_structure(reused_v1) == v1_structure

    committed_v2 = sanitize_report_copy(raw_v2)
    committed_v2.source_redaction_authority = authority_v2
    reused_v2 = prepare_source_redaction_authority(committed_v2)
    assert reused_v2 is not None
    assert source_redaction_authority_structure(reused_v2) == v2_structure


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


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    [
        "decode_mode",
        "order",
        "multiplicity",
        "content_hash",
        "content_size",
        "pattern_authentication",
        "recipe_authentication",
        "authority_authentication",
    ],
)
async def test_v2_recipe_or_authentication_tampering_fails_before_artifact_read(
    mutation: str,
) -> None:
    authority_type, _context_type, recover = _require_v2_api()
    source, _content_hash, raw_report, _finding = _multiplicity_report()
    authority = build_source_redaction_authority(raw_report, _KEY)
    assert type(authority) is authority_type
    payload = deepcopy(authority.model_dump(mode="json"))
    _mutate_v2_payload(payload, mutation)

    try:
        tampered = authority_type.model_validate(payload)
    except ValidationError:
        return

    committed = sanitize_report_copy(raw_report)
    committed.source_redaction_authority = tampered
    reader_calls = 0

    async def forbidden_reader(_content_hash: str, _expected_size: int) -> bytes | None:
        nonlocal reader_calls
        reader_calls += 1
        return source

    assert not validate_source_redaction_authority(committed, _KEY)
    assert await recover(committed, _KEY, forbidden_reader) is None
    assert reader_calls == 0


@pytest.mark.asyncio
async def test_every_one_byte_cut_of_authenticated_escape_recipe_is_non_reconstructable() -> None:
    _authority_type, _context_type, _recover = _require_v2_api()
    source, content_hash, raw_report, _finding = _escaped_report()
    authority = build_source_redaction_authority(raw_report, _KEY)
    assert authority is not None
    committed = sanitize_report_copy(raw_report)
    committed.source_redaction_authority = authority
    recovered = await _recover_v2(committed, _KEY, source, content_hash)
    intervals = recovered.protected_intervals_by_content_hash[content_hash]

    from bundleInspector.mcp_server.privileged.redact import (
        redact_source_slice_bytes_result,
    )

    spelling = rb"\x41KIAABCDEFGHIJKLMNOP"
    start = source.index(spelling)
    end = start + len(spelling)
    rendered: list[str] = []
    for offset in range(start, end):
        result = redact_source_slice_bytes_result(
            source,
            offset,
            offset + 1,
            recovered.replacements,
            max_utf8_bytes=64,
            protected_intervals=intervals,
        )
        original_scalar = source[offset : offset + 1].decode("ascii")
        assert result.text != original_scalar
        rendered.append(result.text)

    decoded = decode_js_string_literal(f'"{"".join(rendered)}"')
    assert decoded.value != _AWS_SECRET
    assert _AWS_SECRET not in decoded.value
