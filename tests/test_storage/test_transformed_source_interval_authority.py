"""Authenticated source-protection intervals for transformed non-Secret findings."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import PassiveMCPService
from bundleInspector.reporter.redaction import sanitize_finding_copy, sanitize_report_copy
from bundleInspector.storage.finding_store import FindingStore, load_existing_report_head_key
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    FindingSourceProtectionInterval,
    JSAsset,
    Report,
    Severity,
    SourceProtectedInterval,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    RecoveredSourceRedactionContext,
    build_source_redaction_authority,
    recover_source_redaction_context,
    validate_source_redaction_authority,
)

_KEY = b"T" * 32
_JOB_ID = "transformed-source-interval-job"
_REPORT_ID = "transformed-source-interval-report"
_URL = "https://example.test/assets/transformed-source.js"
_PROTECTED = "UVdYWVo="
_SECRET = "A1b2C3d4E5f6G7h8"


def _interval_report(
    *,
    file_hash_override: str | None = None,
    end_delta: int = 0,
    include_secret: bool = False,
) -> tuple[bytes, str, Report]:
    source_text = f'const prefix = "😀"; const encoded = "{_PROTECTED}";\n'
    if include_secret:
        source_text += f'const unrelated = "{_SECRET}";\n'
    source = source_text.encode("utf-8")
    content_hash = hashlib.sha256(source).hexdigest()
    start = source_text.index(_PROTECTED)
    end = start + len(_PROTECTED) + end_delta
    evidence = Evidence(file_url=_URL, file_hash=content_hash, line=1, column=start)
    finding = Finding(
        id="transformed-endpoint",
        rule_id="endpoint.static-atob",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="decoded endpoint",
        evidence=evidence,
        extracted_value="/accepted",
        source_protection_intervals=(
            FindingSourceProtectionInterval(
                file_hash=file_hash_override or content_hash,
                codepoint_start=start,
                codepoint_end=end,
            ),
            FindingSourceProtectionInterval(
                file_hash=file_hash_override or content_hash,
                codepoint_start=start + 1,
                codepoint_end=end,
            ),
        ),
    )
    asset = JSAsset(
        id="transformed-source-asset",
        url=_URL,
        content_hash=content_hash,
        normalized_hash=content_hash,
        content=source,
        size=len(source),
        parse_success=True,
    )
    findings = [finding]
    if include_secret:
        secret_column = source_text.splitlines()[1].index(_SECRET)
        findings.append(
            Finding(
                id="unrelated-secret",
                rule_id="secret.literal",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                title="unrelated literal secret",
                evidence=Evidence(
                    file_url=_URL,
                    file_hash=content_hash,
                    line=2,
                    column=secret_column - 1,
                ),
                extracted_value=_SECRET,
                masked_value="[MASKED]",
                metadata={
                    "static_composed": False,
                    "resolved_match_start": 0,
                    "resolved_match_end": len(_SECRET),
                },
            )
        )
    report = Report(
        id=_REPORT_ID,
        job_id=_JOB_ID,
        assets=[asset],
        findings=findings,
    )
    report.compute_summary()
    return source, content_hash, report


async def _recover(
    report: Report,
    source: bytes,
    content_hash: str,
) -> RecoveredSourceRedactionContext | None:
    async def reader(candidate_hash: str, expected_size: int) -> bytes | None:
        if candidate_hash != content_hash or expected_size != len(source):
            return None
        return source

    return await recover_source_redaction_context(report, _KEY, reader)


def test_finding_handoff_survives_sanitizers_but_never_serializes() -> None:
    _source, _content_hash, report = _interval_report()
    finding = report.findings[0]

    sanitized_finding = sanitize_finding_copy(finding)
    sanitized_report = sanitize_report_copy(report)

    assert sanitized_finding.source_protection_intervals == finding.source_protection_intervals
    assert (
        sanitized_report.findings[0].source_protection_intervals
        == finding.source_protection_intervals
    )
    assert "source_protection_intervals" not in finding.model_dump(mode="json")
    assert "source_protection_intervals" not in sanitized_finding.model_dump(mode="json")
    assert "source_protection_intervals" not in report.model_dump(mode="json")["findings"][0]


@pytest.mark.asyncio
async def test_interval_only_authority_converts_codepoints_and_merges_overlap() -> None:
    source, content_hash, report = _interval_report()
    codepoint_start = report.findings[0].source_protection_intervals[0].codepoint_start
    expected_start = len(source.decode("utf-8")[:codepoint_start].encode("utf-8"))
    expected_end = expected_start + len(_PROTECTED.encode("utf-8"))

    authority = build_source_redaction_authority(report, _KEY)
    assert type(authority) is SourceRedactionAuthorityV2
    assert authority.recipes == ()
    assert authority.raw_pattern_count == 0
    assert authority.protected_intervals == (
        SourceProtectedInterval(
            content_hash=content_hash,
            content_size=len(source),
            byte_start=expected_start,
            byte_end=expected_end,
        ),
        SourceProtectedInterval(
            content_hash=content_hash,
            content_size=len(source),
            byte_start=expected_start + 1,
            byte_end=expected_end,
        ),
    )

    committed = sanitize_report_copy(report)
    committed.source_redaction_authority = authority
    assert validate_source_redaction_authority(committed, _KEY)
    recovered = await _recover(committed, source, content_hash)
    assert type(recovered) is RecoveredSourceRedactionContext
    assert recovered.replacements.pairs == ()
    assert recovered.protected_intervals_by_content_hash[content_hash] == (
        (expected_start, expected_end),
    )


@pytest.mark.asyncio
async def test_transformed_interval_is_unioned_with_an_unrelated_secret_recipe() -> None:
    source, content_hash, report = _interval_report(include_secret=True)
    authority = build_source_redaction_authority(report, _KEY)
    assert type(authority) is SourceRedactionAuthorityV2
    assert len(authority.recipes) == 1
    assert len(authority.protected_intervals) == 2
    authority_json = json.dumps(authority.model_dump(mode="json"), ensure_ascii=True)
    assert _SECRET not in authority_json
    assert _PROTECTED not in authority_json

    committed = sanitize_report_copy(report)
    committed.source_redaction_authority = authority
    assert validate_source_redaction_authority(committed, _KEY)
    recovered = await _recover(committed, source, content_hash)
    assert type(recovered) is RecoveredSourceRedactionContext
    assert recovered.replacements.contains(_SECRET)
    protected_start = len(source[: source.index(_PROTECTED.encode("ascii"))])
    assert any(
        start <= protected_start < end
        for start, end in recovered.protected_intervals_by_content_hash[content_hash]
    )


@pytest.mark.asyncio
async def test_store_restart_recovers_interval_only_authority_for_privileged_mcp(
    tmp_path: Path,
) -> None:
    source, content_hash, report = _interval_report()
    store = FindingStore(tmp_path / _JOB_ID)
    stored_path = await store.store_report(report)
    persisted_text = stored_path.read_text(encoding="utf-8")
    persisted_payload = json.loads(persisted_text)

    assert "source_protection_intervals" not in persisted_text
    assert _PROTECTED not in persisted_text
    authority_payload = persisted_payload["source_redaction_authority"]
    assert authority_payload["recipes"] == []
    assert len(authority_payload["protected_intervals"]) == 2

    reloaded = await store.get_report(_REPORT_ID)
    assert reloaded is not None
    assert reloaded.findings[0].source_protection_intervals == ()
    assert type(reloaded.source_redaction_authority) is SourceRedactionAuthorityV2
    report_head_key = load_existing_report_head_key(tmp_path / _JOB_ID)
    assert report_head_key is not None
    assert validate_source_redaction_authority(reloaded, report_head_key)

    class Resolver:
        async def resolve_authenticated_slice_hash(
            self,
            raw_key: str,
            normalized_hash: str,
            expected_size: int,
        ) -> str | None:
            return normalized_hash

        async def get_source_bytes_for_job(
            self,
            raw_key: str,
            candidate_hash: str,
            expected_size: int,
        ) -> bytes | None:
            if (
                raw_key == _JOB_ID
                and candidate_hash == content_hash
                and expected_size == len(source)
            ):
                return source
            return None

        async def recover_source_redaction_index(
            self,
            raw_key: str,
            candidate_report: Report,
        ) -> object:
            context = await self.recover_source_redaction_context(raw_key, candidate_report)
            return context.replacements if context is not None else None

        async def recover_source_redaction_context(
            self,
            raw_key: str,
            candidate_report: Report,
        ) -> RecoveredSourceRedactionContext | None:
            async def reader(candidate_hash: str, expected_size: int) -> bytes | None:
                return await self.get_source_bytes_for_job(
                    raw_key,
                    candidate_hash,
                    expected_size,
                )

            return await recover_source_redaction_context(
                candidate_report,
                report_head_key,
                reader,
            )

    service = object.__new__(PassiveMCPService)
    service._slice_resolver = Resolver()
    service._generation_loader = object()
    service._projector = PrivilegedAnalysisProjector(b"P" * 32)
    recovered = await service._source_redaction_context(_JOB_ID, reloaded)
    assert type(recovered) is RecoveredSourceRedactionContext
    assert recovered.protected_intervals_by_content_hash[content_hash]


@pytest.mark.asyncio
async def test_interval_authority_fails_closed_on_identity_bounds_tamper_and_content_mismatch() -> (
    None
):
    source, content_hash, report = _interval_report()
    authority = build_source_redaction_authority(report, _KEY)
    assert type(authority) is SourceRedactionAuthorityV2
    committed = sanitize_report_copy(report)
    committed.source_redaction_authority = authority

    wrong_hash_report = _interval_report(file_hash_override="f" * 64)[2]
    assert build_source_redaction_authority(wrong_hash_report, _KEY) is None
    out_of_range_report = _interval_report(end_delta=len(source))[2]
    assert build_source_redaction_authority(out_of_range_report, _KEY) is None

    original = authority.protected_intervals[0]
    tampered = authority.model_copy(
        update={
            "protected_intervals": (
                original.model_copy(update={"byte_start": original.byte_start + 1}),
                *authority.protected_intervals[1:],
            )
        }
    )
    committed.source_redaction_authority = tampered
    assert not validate_source_redaction_authority(committed, _KEY)
    assert await _recover(committed, source, content_hash) is None

    wrong_size = authority.model_copy(
        update={
            "protected_intervals": (
                original.model_copy(update={"content_size": original.content_size + 1}),
                *authority.protected_intervals[1:],
            )
        }
    )
    committed.source_redaction_authority = wrong_size
    assert not validate_source_redaction_authority(committed, _KEY)

    over_cap = authority.model_copy(
        update={"protected_intervals": authority.protected_intervals * 8_193}
    )
    committed.source_redaction_authority = over_cap
    assert not validate_source_redaction_authority(committed, _KEY)

    committed.source_redaction_authority = authority

    async def wrong_reader(candidate_hash: str, expected_size: int) -> bytes | None:
        return b"x" * expected_size

    assert await recover_source_redaction_context(committed, _KEY, wrong_reader) is None
