"""Generation-bound immutable snapshot caching for privileged finding queries."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from unittest.mock import Mock

import pytest

from bundleInspector.core.report_context import dashboard_analysis_ref
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.contract.analysis import (
    AnalysisKind,
    FindingQuery,
    FindingSortKey,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedAnalysisProjector,
    PrivilegedCursorError,
)
from bundleInspector.mcp_server.privileged.runtime import BoundJobReportLoader
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    AuditEvent,
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
    RecordingAuditSink,
    RevisionConflict,
)
from bundleInspector.mcp_server.privileged.startup_config import StartupAnalysisConfig
from bundleInspector.mcp_server.snapshot_cache import SnapshotCacheLimits
from bundleInspector.storage.finding_store import (
    FindingStore,
    latest_report_head_path,
    report_commit_head_path,
    report_head_key_path,
)
from bundleInspector.storage.job_repository import JobRepository, ReportStorageGeneration
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)

_KEY = b"q" * 32
_RAW_KEY = "raw-analysis-cache-canary"
_PRINCIPAL = "principal-cache-canary"
_POLICY = "policy-cache-canary"


def _report(raw_key: str, *, count: int = 6, revision: str = "a") -> Report:
    findings = [
        Finding(
            id=f"finding-{revision}-{index:05d}",
            rule_id="endpoint-detector",
            category=Category.ENDPOINT,
            severity=Severity.HIGH if index % 2 else Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=f"Endpoint {revision} {index:05d}",
            evidence=Evidence(
                file_url="https://example.com/app.js",
                file_hash="a" * 64,
                line=index + 1,
            ),
            extracted_value=f"/api/{revision}/{index}",
            tags=["even" if index % 2 == 0 else "odd"],
            risk_score=(index % 100) / 100,
            risk_tier=RiskTier.P1,
        )
        for index in range(count)
    ]
    report = Report(id=f"report-{raw_key}", job_id=raw_key, findings=findings)
    report.compute_summary()
    return report


def _generation(label: str, report: Report) -> ReportStorageGeneration:
    return ReportStorageGeneration(
        token=hashlib.sha256(label.encode("ascii")).hexdigest(),
        size_bytes=len(report.model_dump_json().encode("utf-8")),
    )


class _GenerationLoader:
    def __init__(
        self,
        reports: dict[str, Report],
        *,
        principals: frozenset[str] = frozenset({_PRINCIPAL}),
    ) -> None:
        self.reports = reports
        self.principals = principals
        self.generations = {
            raw_key: _generation(f"initial:{raw_key}", report)
            for raw_key, report in reports.items()
        }
        self.get_calls = 0
        self.snapshot_calls = 0
        self.generation_calls = 0
        self._mutation_call: int | None = None
        self._mutation: tuple[str, Report, ReportStorageGeneration] | None = None

    def mutate(
        self,
        raw_key: str,
        report: Report,
        *,
        label: str,
        on_generation_call: int | None = None,
    ) -> None:
        generation = _generation(label, report)
        if on_generation_call is None:
            self.reports[raw_key] = report
            self.generations[raw_key] = generation
            return
        self._mutation_call = on_generation_call
        self._mutation = (raw_key, report, generation)

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        self.get_calls += 1
        return self.reports.get(raw_key) if principal_id in self.principals else None

    async def get_report_snapshot(
        self, raw_key: str, principal_id: str
    ) -> tuple[Report, ReportStorageGeneration] | None:
        self.snapshot_calls += 1
        if principal_id not in self.principals:
            return None
        report = self.reports.get(raw_key)
        generation = self.generations.get(raw_key)
        if report is None or generation is None:
            return None
        return report, generation

    async def get_report_generation(
        self, raw_key: str, principal_id: str
    ) -> ReportStorageGeneration | None:
        self.generation_calls += 1
        if self.generation_calls == self._mutation_call and self._mutation is not None:
            mutation_raw_key, report, generation = self._mutation
            self.reports[mutation_raw_key] = report
            self.generations[mutation_raw_key] = generation
            self._mutation = None
        return self.generations.get(raw_key) if principal_id in self.principals else None


class _LegacyLoader:
    def __init__(self, report: Report) -> None:
        self.report = report
        self.calls = 0

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        self.calls += 1
        if raw_key == self.report.job_id and principal_id == _PRINCIPAL:
            return self.report
        return None


class _ContinuouslyMutatingLoader(_GenerationLoader):
    async def get_report_generation(
        self, raw_key: str, principal_id: str
    ) -> ReportStorageGeneration | None:
        generation = await super().get_report_generation(raw_key, principal_id)
        if self.generation_calls in {3, 6} and generation is not None:
            report = _report(
                raw_key,
                count=4 + self.generation_calls,
                revision=f"race-{self.generation_calls}",
            )
            generation = _generation(f"race:{self.generation_calls}", report)
            self.reports[raw_key] = report
            self.generations[raw_key] = generation
        return generation


class _PausingGenerationLoader(_GenerationLoader):
    def __init__(self, reports: dict[str, Report]) -> None:
        super().__init__(reports)
        self.pause_entered = asyncio.Event()
        self.pause_release = asyncio.Event()
        self._calls_before_pause: int | None = None

    def pause_after(self, calls: int) -> None:
        self._calls_before_pause = calls

    async def get_report_generation(
        self, raw_key: str, principal_id: str
    ) -> ReportStorageGeneration | None:
        if self._calls_before_pause is not None:
            if self._calls_before_pause == 0:
                self._calls_before_pause = None
                self.pause_entered.set()
                await self.pause_release.wait()
            else:
                self._calls_before_pause -= 1
        return await super().get_report_generation(raw_key, principal_id)


class _FailingReadAudit:
    def __init__(self) -> None:
        self.calls = 0

    def record(self, event: AuditEvent) -> None:
        self.calls += 1
        if event.outcome == "read":
            raise OSError("audit unavailable")


def _instrument_projector(
    signing_key: bytes = _KEY,
) -> tuple[PrivilegedAnalysisProjector, Mock, Mock]:
    projector = PrivilegedAnalysisProjector(signing_key)
    prepare = Mock(wraps=projector.prepare_finding_query)
    decode = Mock(wraps=projector._finding_summary_from_prepared)
    projector.prepare_finding_query = prepare
    projector._finding_summary_from_prepared = decode
    return projector, prepare, decode


def _service(
    loader: object,
    projector: PrivilegedAnalysisProjector,
    *,
    raw_key: str = _RAW_KEY,
    principal: str = _PRINCIPAL,
    policy: str = _POLICY,
    cache_limits: SnapshotCacheLimits | None = None,
    audit: RecordingAuditSink | None = None,
) -> PassiveMCPService:
    return PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id=principal,
            tier=GrantTier.PASSIVE,
            analysis_ids=(raw_key,),
            permitted_tools=("query_findings",),
            expiry_epoch_seconds=10_000,
            nonce="snapshot-cache",
            policy_revision=policy,
        ),
        projector=projector,
        loader=loader,
        bindings=(
            PassiveAnalysisBinding(raw_key=raw_key, analysis_kind=AnalysisKind.REMOTE),
        ),
        clock=lambda: 1_000,
        audit=audit,
        snapshot_cache_limits=cache_limits,
    )


async def test_generation_loader_drains_10k_with_one_prepare_and_bounded_decode() -> None:
    report = _report(_RAW_KEY, count=10_000)
    loader = _GenerationLoader({_RAW_KEY: report})
    projector, prepare, decode = _instrument_projector()
    matches = Mock(wraps=projector._matches)
    sort_key = Mock(wraps=projector._sort_key)
    payload = Mock(wraps=projector._finding_summary_payload)
    projector._matches = matches
    projector._sort_key = sort_key
    projector._finding_summary_payload = payload
    audit = RecordingAuditSink()
    service = _service(loader, projector, audit=audit)
    analysis_id = projector.analysis_id(_RAW_KEY)

    observed: list[str] = []
    cursor: str | None = None
    page_count = 0
    while True:
        before = decode.call_count
        page = await service.query_findings(
            analysis_id,
            query=FindingQuery(sort=FindingSortKey.FINDING_ID),
            limit=100,
            cursor=cursor,
        )
        assert decode.call_count - before == page.returned <= 100
        page_count += 1
        observed.extend(item.finding_id for item in page.findings)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert len(observed) == len(set(observed)) == 10_000
    assert prepare.call_count == loader.snapshot_calls == 1
    assert loader.get_calls == 0
    assert matches.call_count == sort_key.call_count == payload.call_count == 10_000
    assert decode.call_count == 10_000
    # The byte budget can fit fewer than the signed item limit as the summary
    # schema grows. Every returned row is still decoded exactly once.
    assert len(audit.events) == page_count >= 100
    assert all(event.outcome == "read" for event in audit.events)


async def test_generation_cache_serializes_concurrent_cold_preparation() -> None:
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY, count=200)})
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector)
    analysis_id = projector.analysis_id(_RAW_KEY)

    pages = await asyncio.gather(
        *(service.query_findings(analysis_id, limit=25) for _ in range(12))
    )

    assert all(page.returned == 25 and page.total == 200 for page in pages)
    assert prepare.call_count == loader.snapshot_calls == 1


@pytest.mark.parametrize(
    ("mutation_probe", "expected_prepares"),
    ((2, 1), (3, 2), (4, 2)),
)
async def test_generation_change_during_prepare_or_release_rebuilds_once(
    mutation_probe: int,
    expected_prepares: int,
) -> None:
    initial = _report(_RAW_KEY, count=4, revision="a")
    changed = _report(_RAW_KEY, count=7, revision="b")
    loader = _GenerationLoader({_RAW_KEY: initial})
    loader.mutate(
        _RAW_KEY,
        changed,
        label=f"changed-at-{mutation_probe}",
        on_generation_call=mutation_probe,
    )
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector)

    page = await service.query_findings(projector.analysis_id(_RAW_KEY), limit=10)

    assert page.total == 7
    assert prepare.call_count == loader.snapshot_calls == expected_prepares


async def test_repeated_generation_race_exhausts_one_retry_without_read_audit() -> None:
    audit = RecordingAuditSink()
    loader = _ContinuouslyMutatingLoader({_RAW_KEY: _report(_RAW_KEY, count=4)})
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector, audit=audit)

    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await service.query_findings(projector.analysis_id(_RAW_KEY), limit=2)

    assert prepare.call_count == loader.snapshot_calls == 2
    assert service._finding_snapshot_cache.entry_count == 0
    assert [event.outcome for event in audit.events] == ["denied"]


@pytest.mark.parametrize(
    "corrupt_generation",
    (
        ReportStorageGeneration(token="A" * 64, size_bytes=1),
        ReportStorageGeneration(token=7, size_bytes=1),
        ReportStorageGeneration(token="0" * 64, size_bytes=True),
    ),
)
async def test_malformed_generation_is_indistinguishable_unavailable(
    corrupt_generation: ReportStorageGeneration,
) -> None:
    audit = RecordingAuditSink()
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY)})
    loader.generations[_RAW_KEY] = corrupt_generation
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector, audit=audit)

    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await service.query_findings(projector.analysis_id(_RAW_KEY), limit=2)

    assert prepare.call_count == loader.snapshot_calls == 0
    assert service._finding_snapshot_cache.entry_count == 0
    assert [event.outcome for event in audit.events] == ["denied"]


async def test_stale_request_cannot_evict_newer_context_entry() -> None:
    loader = _PausingGenerationLoader({_RAW_KEY: _report(_RAW_KEY, count=4, revision="a")})
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector)
    analysis_id = projector.analysis_id(_RAW_KEY)
    initial = await service.query_findings(analysis_id, limit=2)
    assert initial.total == 4

    loader.pause_after(1)
    stale_request = asyncio.create_task(service.query_findings(analysis_id, limit=2))
    await loader.pause_entered.wait()
    loader.mutate(
        _RAW_KEY,
        _report(_RAW_KEY, count=7, revision="b"),
        label="newer-concurrent-generation",
    )
    newer = await service.query_findings(analysis_id, limit=2)
    newer_keys = set(service._finding_snapshot_cache._entries)
    assert newer.total == 7 and len(newer_keys) == 1

    loader.pause_release.set()
    retried = await stale_request

    assert retried.total == 7
    assert set(service._finding_snapshot_cache._entries) == newer_keys
    assert service._finding_snapshot_cache.entry_count == 1
    assert prepare.call_count == loader.snapshot_calls == 2


async def test_mutation_evicts_old_snapshot_and_rejects_semantically_stale_cursor() -> None:
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY, count=4, revision="a")})
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector)
    analysis_id = projector.analysis_id(_RAW_KEY)
    first = await service.query_findings(analysis_id, limit=2)
    assert first.next_cursor is not None
    old_cache_keys = set(service._finding_snapshot_cache._entries)

    loader.mutate(
        _RAW_KEY,
        _report(_RAW_KEY, count=5, revision="b"),
        label="semantic-mutation",
    )
    with pytest.raises(PrivilegedCursorError):
        await service.query_findings(
            analysis_id,
            limit=2,
            cursor=first.next_cursor,
        )

    new_cache_keys = set(service._finding_snapshot_cache._entries)
    assert old_cache_keys.isdisjoint(new_cache_keys)
    assert service._finding_snapshot_cache.entry_count == 1
    assert prepare.call_count == loader.snapshot_calls == 2


async def test_cold_restart_rebuilds_once_and_continues_signed_cursor() -> None:
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY, count=7)})
    first_projector, first_prepare, _first_decode = _instrument_projector()
    first_service = _service(loader, first_projector)
    first = await first_service.query_findings(
        first_projector.analysis_id(_RAW_KEY),
        limit=3,
    )
    assert first.next_cursor is not None

    restarted_projector, restarted_prepare, _restarted_decode = _instrument_projector()
    restarted = _service(loader, restarted_projector)
    second = await restarted.query_findings(
        restarted_projector.analysis_id(_RAW_KEY),
        limit=3,
        cursor=first.next_cursor,
    )

    assert first_prepare.call_count == restarted_prepare.call_count == 1
    assert loader.snapshot_calls == 2
    assert second.returned == 3 and second.total == 7
    assert set(first.findings).isdisjoint(second.findings)


async def test_cache_isolates_filters_principals_and_retains_no_raw_commitment_values() -> None:
    principals = frozenset({_PRINCIPAL, "second-principal-cache-canary"})
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY)}, principals=principals)
    first_projector, _prepare, _decode = _instrument_projector()
    first = _service(loader, first_projector)
    analysis_id = first_projector.analysis_id(_RAW_KEY)
    await first.query_findings(analysis_id, limit=2)
    await first.query_findings(analysis_id, query=FindingQuery(), limit=2)
    assert loader.snapshot_calls == 1
    query_canary = "QUERY_LITERAL_CACHE_CANARY"
    await first.query_findings(
        analysis_id,
        query=FindingQuery(literal=query_canary),
        limit=2,
    )
    await first.query_findings(
        analysis_id,
        query=FindingQuery(sort=FindingSortKey.FINDING_ID),
        limit=2,
    )

    second_projector, _second_prepare, _second_decode = _instrument_projector()
    second = _service(
        loader,
        second_projector,
        principal="second-principal-cache-canary",
    )
    await second.query_findings(second_projector.analysis_id(_RAW_KEY), limit=2)

    third_projector, _third_prepare, _third_decode = _instrument_projector(b"x" * 32)
    third = _service(loader, third_projector)
    await third.query_findings(third_projector.analysis_id(_RAW_KEY), limit=2)

    first_keys = set(first._finding_snapshot_cache._entries)
    second_keys = set(second._finding_snapshot_cache._entries)
    third_keys = set(third._finding_snapshot_cache._entries)
    assert len(first_keys) == 3 and len(second_keys) == len(third_keys) == 1
    assert first_keys.isdisjoint(second_keys)
    assert first_keys.isdisjoint(third_keys)
    assert second_keys.isdisjoint(third_keys)
    assert all(
        len(key) == 64 and key == key.lower() and set(key) <= set("0123456789abcdef")
        for key in (*first_keys, *second_keys)
    )
    retained = repr(
        (
            first._finding_snapshot_cache._entries,
            first._finding_snapshot_keys,
            second._finding_snapshot_cache._entries,
            second._finding_snapshot_keys,
            third._finding_snapshot_cache._entries,
            third._finding_snapshot_keys,
        )
    )
    for raw_value in (
        _RAW_KEY,
        _PRINCIPAL,
        "second-principal-cache-canary",
        _POLICY,
        query_canary,
    ):
        assert raw_value not in retained


async def test_eviction_and_oversized_snapshot_fail_closed_without_uncached_fallback() -> None:
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY, count=6)})
    projector, prepare, _decode = _instrument_projector()
    service = _service(
        loader,
        projector,
        cache_limits=SnapshotCacheLimits(max_entries=1, max_items=10, max_bytes=1_000_000),
    )
    analysis_id = projector.analysis_id(_RAW_KEY)
    await service.query_findings(analysis_id, limit=2)
    await service.query_findings(
        analysis_id,
        query=FindingQuery(tag="even"),
        limit=2,
    )
    await service.query_findings(analysis_id, limit=2)
    assert service._finding_snapshot_cache.entry_count == 1
    assert prepare.call_count == loader.snapshot_calls == 3

    oversized_loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY, count=3)})
    oversized_projector, oversized_prepare, _oversized_decode = _instrument_projector()
    oversized = _service(
        oversized_loader,
        oversized_projector,
        cache_limits=SnapshotCacheLimits(max_entries=2, max_items=2, max_bytes=1_000_000),
    )
    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await oversized.query_findings(oversized_projector.analysis_id(_RAW_KEY), limit=2)
    assert oversized_prepare.call_count == oversized_loader.snapshot_calls == 1
    assert oversized_loader.get_calls == 0
    assert oversized._finding_snapshot_cache.entry_count == 0


async def test_legacy_loader_remains_uncached() -> None:
    report = _report(_RAW_KEY)
    loader = _LegacyLoader(report)
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector)
    analysis_id = projector.analysis_id(_RAW_KEY)
    first = await service.query_findings(analysis_id, limit=2)
    assert first.next_cursor is not None
    await service.query_findings(analysis_id, limit=2, cursor=first.next_cursor)

    assert loader.calls == prepare.call_count == 2
    assert service._finding_snapshot_cache.entry_count == 0


async def test_cached_expected_revision_and_audit_commit_still_fail_closed() -> None:
    audit = RecordingAuditSink()
    loader = _GenerationLoader({_RAW_KEY: _report(_RAW_KEY)})
    projector, prepare, _decode = _instrument_projector()
    service = _service(loader, projector, audit=audit)
    analysis_id = projector.analysis_id(_RAW_KEY)
    first = await service.query_findings(analysis_id, limit=2)

    with pytest.raises(RevisionConflict, match="analysis revision is stale"):
        await service.query_findings(
            analysis_id,
            limit=2,
            expected_analysis_revision="0" * 64,
        )
    accepted = await service.query_findings(
        analysis_id,
        limit=2,
        expected_analysis_revision=first.analysis_ref.analysis_revision,
    )

    assert accepted == first
    assert prepare.call_count == loader.snapshot_calls == 1
    assert [event.outcome for event in audit.events] == ["read", "denied", "read"]

    cold_audit = RecordingAuditSink()
    cold_projector, cold_prepare, _cold_decode = _instrument_projector()
    cold = _service(loader, cold_projector, audit=cold_audit)
    snapshots_before = loader.snapshot_calls
    with pytest.raises(RevisionConflict, match="analysis revision is stale"):
        await cold.query_findings(
            cold_projector.analysis_id(_RAW_KEY),
            limit=2,
            expected_analysis_revision="0" * 64,
        )
    assert cold_prepare.call_count == 0
    assert loader.snapshot_calls == snapshots_before + 1
    assert cold._finding_snapshot_cache.entry_count == 0
    assert [event.outcome for event in cold_audit.events] == ["denied"]

    failing_audit = _FailingReadAudit()
    failing = _service(loader, projector, audit=failing_audit)
    with pytest.raises(AuditError, match="audit record could not be committed"):
        await failing.query_findings(analysis_id, limit=2)
    assert failing._finding_snapshot_cache.entry_count == 1
    with pytest.raises(AuditError, match="audit record could not be committed"):
        await failing.query_findings(analysis_id, limit=2)
    assert failing_audit.calls == 2


async def test_bound_loader_rebuilds_identical_commit_but_rejects_semantic_overwrite(
    tmp_path: Path,
) -> None:
    raw_key = "bound-cache-job"
    principal = "alice"
    report = _report(raw_key, count=5)
    finalize_report(report)
    report.compute_summary()
    repository = JobRepository(tmp_path)
    repository.register_owner(raw_key, principal)
    await FindingStore(tmp_path / raw_key).store_report(report)
    projector, prepare, _decode = _instrument_projector()
    ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=raw_key,
    )
    join_ref = dashboard_analysis_ref(report)
    assert join_ref is not None
    startup_binding = StartupAnalysisConfig(
        raw_key=raw_key,
        report_id=report.id,
        analysis_kind=AnalysisKind.LOCAL,
        dashboard_analysis_ref=join_ref,
        expected_analysis_revision=ref.analysis_revision,
    )
    loader = BoundJobReportLoader(repository, (startup_binding,), projector=projector)
    loaded = await repository.get_report(raw_key, principal, report.id)
    assert loaded is not None
    assert dashboard_analysis_ref(loaded) == join_ref
    assert (
        projector.analysis_ref(
            loaded,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=raw_key,
        ).analysis_revision
        == ref.analysis_revision
    )
    assert await loader.get_report(raw_key, principal) is not None
    audit = RecordingAuditSink()
    service = PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id=principal,
            tier=GrantTier.PASSIVE,
            analysis_ids=(raw_key,),
            permitted_tools=("query_findings",),
            expiry_epoch_seconds=10_000,
            nonce="bound-cache",
            policy_revision="bound-policy",
        ),
        projector=projector,
        loader=loader,
        bindings=(
            PassiveAnalysisBinding(
                raw_key=raw_key,
                analysis_kind=AnalysisKind.LOCAL,
                require_finalization_marker=True,
                dashboard_analysis_ref=join_ref,
                expected_analysis_revision=ref.analysis_revision,
            ),
        ),
        clock=lambda: 1_000,
        audit=audit,
    )

    first = await service.query_findings(projector.analysis_id(raw_key), limit=2)
    assert first.next_cursor is not None
    await FindingStore(tmp_path / raw_key).store_report(report.model_copy(deep=True))
    second = await service.query_findings(
        projector.analysis_id(raw_key),
        limit=2,
        cursor=first.next_cursor,
    )

    assert prepare.call_count == 2
    assert second.returned == 2 and second.total == 5
    assert len(audit.events) == 2
    generation = await loader.get_report_generation(raw_key, principal)
    snapshot = await loader.get_report_snapshot(raw_key, principal)
    assert generation is not None and snapshot is not None
    assert generation == snapshot[1]

    changed = report.model_copy(deep=True)
    changed.findings[0].title = "Semantically changed after signing"
    await FindingStore(tmp_path / raw_key).store_report(changed)
    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await service.query_findings(
            projector.analysis_id(raw_key),
            limit=2,
            cursor=second.next_cursor,
        )
    assert service._finding_snapshot_cache.entry_count == 0
    assert prepare.call_count == 2
    assert [event.outcome for event in audit.events] == ["read", "read", "denied"]


async def test_bound_headless_legacy_report_uses_validated_uncached_fallback(
    tmp_path: Path,
) -> None:
    raw_key = "bound-legacy-cache-job"
    principal = "alice"
    report = _report(raw_key, count=5)
    finalize_report(report)
    report.compute_summary()
    repository = JobRepository(tmp_path)
    repository.register_owner(raw_key, principal)
    job_path = tmp_path / raw_key
    await FindingStore(job_path).store_report(report)
    report_commit_head_path(job_path, report.id).unlink()
    latest_report_head_path(job_path).unlink()
    report_head_key_path(job_path).unlink()
    projector, prepare, _decode = _instrument_projector()
    ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=raw_key,
    )
    join_ref = dashboard_analysis_ref(report)
    assert join_ref is not None
    startup_binding = StartupAnalysisConfig(
        raw_key=raw_key,
        report_id=report.id,
        analysis_kind=AnalysisKind.LOCAL,
        dashboard_analysis_ref=join_ref,
        expected_analysis_revision=ref.analysis_revision,
    )
    loader = BoundJobReportLoader(repository, (startup_binding,), projector=projector)
    loaded = await repository.get_report(raw_key, principal, report.id)
    assert loaded is not None
    assert dashboard_analysis_ref(loaded) == join_ref
    assert (
        projector.analysis_ref(
            loaded,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=raw_key,
        ).analysis_revision
        == ref.analysis_revision
    )
    assert await loader.get_report(raw_key, principal) is not None
    audit = RecordingAuditSink()
    service = PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id=principal,
            tier=GrantTier.PASSIVE,
            analysis_ids=(raw_key,),
            permitted_tools=("query_findings",),
            expiry_epoch_seconds=10_000,
            nonce="bound-legacy-cache",
            policy_revision="bound-legacy-policy",
        ),
        projector=projector,
        loader=loader,
        bindings=(
            PassiveAnalysisBinding(
                raw_key=raw_key,
                analysis_kind=AnalysisKind.LOCAL,
                require_finalization_marker=True,
                dashboard_analysis_ref=join_ref,
                expected_analysis_revision=ref.analysis_revision,
            ),
        ),
        clock=lambda: 1_000,
        audit=audit,
    )

    first = await service.query_findings(projector.analysis_id(raw_key), limit=2)
    assert first.next_cursor is not None
    second = await service.query_findings(
        projector.analysis_id(raw_key),
        limit=2,
        cursor=first.next_cursor,
    )

    assert second.returned == 2 and second.total == 5
    assert await loader.get_report_generation(raw_key, principal) is None
    assert await loader.get_report(raw_key, principal) is not None
    assert prepare.call_count == 2
    assert service._finding_snapshot_cache.entry_count == 0
    assert [event.outcome for event in audit.events] == ["read", "read"]


async def test_authenticated_payload_corruption_preserves_warm_cache_but_cold_fails(
    tmp_path: Path,
) -> None:
    raw_key = "payload-corruption-cache-job"
    principal = "alice"
    report = _report(raw_key, count=5)
    finalize_report(report)
    report.compute_summary()
    repository = JobRepository(tmp_path)
    repository.register_owner(raw_key, principal)
    store = FindingStore(tmp_path / raw_key)
    await store.store_report(report)
    projector, prepare, _decode = _instrument_projector()
    ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=raw_key,
    )
    join_ref = dashboard_analysis_ref(report)
    assert join_ref is not None
    startup_binding = StartupAnalysisConfig(
        raw_key=raw_key,
        report_id=report.id,
        analysis_kind=AnalysisKind.LOCAL,
        dashboard_analysis_ref=join_ref,
        expected_analysis_revision=ref.analysis_revision,
    )
    loader = BoundJobReportLoader(repository, (startup_binding,), projector=projector)
    passive_binding = PassiveAnalysisBinding(
        raw_key=raw_key,
        analysis_kind=AnalysisKind.LOCAL,
        require_finalization_marker=True,
        dashboard_analysis_ref=join_ref,
        expected_analysis_revision=ref.analysis_revision,
    )
    grant = PrivilegedGrant(
        principal_id=principal,
        tier=GrantTier.PASSIVE,
        analysis_ids=(raw_key,),
        permitted_tools=("query_findings",),
        expiry_epoch_seconds=10_000,
        nonce="payload-corruption",
        policy_revision="payload-policy",
    )

    def new_service(audit: RecordingAuditSink) -> PassiveMCPService:
        return PassiveMCPService(
            grant=grant,
            projector=projector,
            loader=loader,
            bindings=(passive_binding,),
            clock=lambda: 1_000,
            audit=audit,
        )

    warm_audit = RecordingAuditSink()
    warm = new_service(warm_audit)
    first = await warm.query_findings(projector.analysis_id(raw_key), limit=2)
    assert first.next_cursor is not None
    key_path = report_head_key_path(tmp_path / raw_key)
    head_key = key_path.read_bytes()
    key_path.unlink()
    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await warm.query_findings(
            projector.analysis_id(raw_key),
            limit=2,
            cursor=first.next_cursor,
        )
    orphan_cold_audit = RecordingAuditSink()
    orphan_cold = new_service(orphan_cold_audit)
    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await orphan_cold.query_findings(
            projector.analysis_id(raw_key),
            limit=2,
            cursor=first.next_cursor,
        )
    assert [event.outcome for event in warm_audit.events] == ["read", "denied"]
    assert [event.outcome for event in orphan_cold_audit.events] == ["denied"]
    key_path.write_bytes(head_key)

    report_path = tmp_path / raw_key / "reports" / f"{report.id}.json"
    payload = report_path.read_bytes()
    report_path.write_bytes(b"!" * len(payload))

    continued = await warm.query_findings(
        projector.analysis_id(raw_key),
        limit=2,
        cursor=first.next_cursor,
    )
    assert continued.returned == 2
    assert prepare.call_count == 1
    assert [event.outcome for event in warm_audit.events] == ["read", "denied", "read"]

    cold_audit = RecordingAuditSink()
    cold = new_service(cold_audit)
    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await cold.query_findings(
            projector.analysis_id(raw_key),
            limit=2,
            cursor=first.next_cursor,
        )
    assert prepare.call_count == 1
    assert [event.outcome for event in cold_audit.events] == ["denied"]

    head_path = report_commit_head_path(tmp_path / raw_key, report.id)
    head_payload = head_path.read_bytes()
    head_path.write_bytes(head_payload[:-1] + bytes([head_payload[-1] ^ 1]))
    with pytest.raises(PassiveResourceUnavailable, match="resource unavailable"):
        await warm.query_findings(
            projector.analysis_id(raw_key),
            limit=2,
            cursor=first.next_cursor,
        )
    assert [event.outcome for event in warm_audit.events] == [
        "read",
        "denied",
        "read",
        "denied",
    ]
