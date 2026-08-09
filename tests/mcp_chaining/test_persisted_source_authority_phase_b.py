"""RED matrix for persisted-source authority at the privileged disclosure boundary."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from bundleInspector.core.report_finalizer import (
    FINALIZATION_CONFIG_KEY,
    finalize_report,
    is_canonical_report,
)
from bundleInspector.mcp_server.contract.analysis import (
    AnalysisKind,
    AnalysisRef,
    FindingComponent,
    FindingContextLink,
)
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.artifact_provider import JobArtifactGateway
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.redact import redact_source_slice_bytes_result
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
)
from bundleInspector.mcp_server.privileged.source_slice import (
    SliceCandidate,
    SourceSliceEngine,
    SourceSliceError,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import REDACTED
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage import artifact_store as artifact_store_module
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository, ReportStorageGeneration
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    RiskTier,
    Severity,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
)

_PROJECTOR_KEY = b"P" * 32
_ANCHOR_KEY = b"A" * 32
_RAW_KEY = "phase-b-authority-job"
_OTHER_RAW_KEY = "phase-b-authority-other-job"
_REPORT_ID = "phase-b-authority-report"
_PRINCIPAL = "phase-b-authority-principal"
_POLICY_REVISION = "phase-b-authority-policy"
_ASSET_URL = "https://example.test/assets/authority.js"
_OPAQUE_SECRET = "s3cr3t-opaque-value-123"
_TOOLS = (
    "get_finding_context",
    "plan_source_disclosure",
    "get_source_slice",
)

_DIRECT_ANALYSIS_REF = AnalysisRef(
    analysis_id="priv-analysis-" + "a" * 24,
    analysis_revision="b" * 64,
    projection_revision="c" * 64,
    analysis_kind=AnalysisKind.LOCAL,
)
_DIRECT_FINDING_REF = "priv-finding-" + "d" * 24
_DIRECT_ASSET_REF = "priv-asset-" + "e" * 24


def _source_link(links: tuple[FindingContextLink, ...]) -> FindingContextLink:
    for link in links:
        if link.component is FindingComponent.SOURCE_SLICE:
            return link
    raise AssertionError("source_slice link is missing")


def _ledger_state(engine: SourceSliceEngine) -> dict[str, object]:
    ledger = engine._ledger
    return copy.deepcopy(
        {
            "engine_plans": engine._plans,
            "engine_canceled": engine._canceled,
            "ledger_plans": ledger._plans,
            "ledger_pending_publications": ledger._pending_publications,
            "ledger_committed": ledger._committed,
            "ledger_canceled_idempotency": ledger._canceled_idempotency,
            "ledger_terminal_plan_ids": ledger._terminal_plan_ids,
            "ledger_total_bytes": ledger._total_bytes,
        }
    )


def _opaque_source(*, marker: str = "AUTHENTIC") -> bytes:
    lines = [f"const ordinary_{index:03d} = '{marker}-{index:03d}';" for index in range(80)]
    lines[14] = f"const ordinaryLiteral = '{_OPAQUE_SECRET}';"
    return ("\n".join(lines) + "\n").encode("utf-8")


def _asset(
    content: bytes,
    *,
    asset_id: str = "authority-asset",
    url: str = _ASSET_URL,
    content_hash: str | None = None,
    normalized_hash: str | None = None,
    size: int | None = None,
) -> JSAsset:
    digest = hashlib.sha256(content).hexdigest()
    return JSAsset(
        id=asset_id,
        url=url,
        content_hash=content_hash or digest,
        normalized_hash=normalized_hash or digest,
        content=content,
        size=len(content) if size is None else size,
        language_hint="javascript",
        parse_success=True,
    )


def _finding(
    asset: JSAsset,
    *,
    finding_id: str = "authority-finding",
    category: Category = Category.SECRET,
    line: int = 15,
) -> Finding:
    if category is Category.SECRET:
        selected = asset.content.decode("utf-8").splitlines()[line - 1]
        value = _OPAQUE_SECRET
        column = selected.index(value) - 1
        metadata: dict[str, object] = {
            "static_composed": False,
            "resolved_match_start": 0,
            "resolved_match_end": len(value),
        }
        severity = Severity.CRITICAL
    else:
        value = "/api/phase-b"
        column = 0
        metadata = {}
        severity = Severity.HIGH
    return Finding(
        id=finding_id,
        rule_id="phase-b.authority",
        category=category,
        severity=severity,
        confidence=Confidence.HIGH,
        title="phase b authority finding",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=line,
            column=column,
        ),
        extracted_value=value,
        masked_value="[MASKED]" if category is Category.SECRET else None,
        risk_score=0.8,
        risk_tier=RiskTier.P1,
        metadata=metadata,
    )


def _report(asset: JSAsset, finding: Finding) -> Report:
    report = Report(
        id=_REPORT_ID,
        job_id=_RAW_KEY,
        assets=[asset],
        findings=[finding],
    )
    report.compute_summary()
    return report


class _ExactReportLoader:
    def __init__(self, repository: JobRepository) -> None:
        self._repository = repository

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return await self._repository.get_report(
            raw_key,
            principal_id,
            report_id=_REPORT_ID,
        )

    async def get_report_snapshot(
        self,
        raw_key: str,
        principal_id: str,
    ) -> object:
        return await self._repository.get_report_snapshot(
            raw_key,
            principal_id,
            report_id=_REPORT_ID,
        )

    async def get_report_generation(
        self,
        raw_key: str,
        principal_id: str,
    ) -> object:
        return await self._repository.get_report_generation(
            raw_key,
            principal_id,
            report_id=_REPORT_ID,
        )


class _MutableLoader:
    def __init__(self, report: Report) -> None:
        self.report = report

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        if raw_key != _RAW_KEY or principal_id != _PRINCIPAL:
            return None
        return self.report.model_copy(deep=True)


class _MutableGenerationLoader(_MutableLoader):
    def __init__(self, report: Report) -> None:
        super().__init__(report)
        self.generation = ReportStorageGeneration(
            token="1" * 64,
            size_bytes=1_000,
        )

    async def get_report_snapshot(
        self,
        raw_key: str,
        principal_id: str,
    ) -> tuple[Report, ReportStorageGeneration] | None:
        report = await self.get_report(raw_key, principal_id)
        return None if report is None else (report, self.generation)

    async def get_report_generation(
        self,
        raw_key: str,
        principal_id: str,
    ) -> ReportStorageGeneration | None:
        if raw_key != _RAW_KEY or principal_id != _PRINCIPAL:
            return None
        return self.generation

    def advance_generation(self) -> None:
        self.generation = ReportStorageGeneration(
            token="2" * 64,
            size_bytes=self.generation.size_bytes,
        )


class _MemoryGateway:
    def __init__(self, content: bytes, original_hash: str, *, raw_key: str = _RAW_KEY) -> None:
        self.content = content
        self.original_hash = original_hash
        self.content_hash = hashlib.sha256(content).hexdigest()
        self.raw_key = raw_key

    async def resolve_slice_hash(self, raw_key: str, original_hash: str) -> str | None:
        if raw_key != self.raw_key or original_hash != self.original_hash:
            return None
        return self.content_hash

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return self.content if content_hash == self.content_hash else None


class _BlockingGateway(_MemoryGateway):
    def __init__(self, content: bytes, original_hash: str) -> None:
        super().__init__(content, original_hash)
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self._block_next = False

    def block_next_read(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self._block_next = True

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        if self._block_next:
            self._block_next = False
            self.entered.set()
            await self.release.wait()
        return await super().get_source_bytes(content_hash)


class _MutableClock:
    def __init__(self, now: int = 1_000) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def _service(
    *,
    loader: object,
    gateway: object,
    clock: _MutableClock | None = None,
    raw_keys: tuple[str, ...] = (_RAW_KEY,),
    require_finalization_marker: bool = False,
) -> tuple[PassiveMCPService, PrivilegedAnalysisProjector, SourceSliceEngine]:
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)
    ledger = SourceDisclosureLedger()
    engine = SourceSliceEngine(
        signing_key=_ANCHOR_KEY,
        principal_id=_PRINCIPAL,
        policy_revision=_POLICY_REVISION,
        provider=gateway,
        ledger=ledger,
    )
    grant = PrivilegedGrant(
        principal_id=_PRINCIPAL,
        tier=GrantTier.PASSIVE,
        analysis_ids=raw_keys,
        permitted_tools=_TOOLS,
        expiry_epoch_seconds=2_000,
        nonce="phase-b-authority-grant",
        policy_revision=_POLICY_REVISION,
    )
    service = PassiveMCPService(
        grant=grant,
        projector=projector,
        loader=loader,
        bindings=tuple(
            PassiveAnalysisBinding(
                raw_key=raw_key,
                analysis_kind=AnalysisKind.LOCAL,
                require_finalization_marker=require_finalization_marker,
            )
            for raw_key in raw_keys
        ),
        clock=clock or _MutableClock(),
        slice_engine=engine,
        slice_resolver=gateway,
    )
    return service, projector, engine


async def _persist_secret_report(
    root: Path,
    *,
    authority_state: str = "valid",
) -> tuple[JobRepository, FindingStore, Report, bytes]:
    repository = JobRepository(root)
    repository.register_owner(_RAW_KEY, _PRINCIPAL)
    job_path = root / _RAW_KEY
    content = _opaque_source()
    artifact_store = ArtifactStore(job_path / "artifacts")
    content_hash, _ = await artifact_store.store_js(content, _ASSET_URL)
    asset = _asset(
        content,
        content_hash=content_hash,
        normalized_hash=content_hash,
    )
    await artifact_store.store_asset_meta(asset)
    finding = _finding(asset)
    if authority_state == "missing":
        del finding.metadata["static_composed"]
    report = _report(asset, finding)
    finding_store = FindingStore(job_path)
    await finding_store.store_report(report)

    if authority_state == "invalid":
        reloaded = await finding_store.get_report(_REPORT_ID)
        assert reloaded is not None
        assert reloaded.source_redaction_authority is not None
        reloaded.source_redaction_authority = reloaded.source_redaction_authority.model_copy(
            update={"authentication": "0" * 64}
        )
        await finding_store.store_report(reloaded)

    persisted = await repository.get_report(
        _RAW_KEY,
        _PRINCIPAL,
        report_id=_REPORT_ID,
    )
    assert persisted is not None
    assert _OPAQUE_SECRET not in persisted.model_dump_json()
    return repository, finding_store, persisted, content


async def _remove_persisted_authority(finding_store: FindingStore) -> None:
    report = await finding_store.get_report(_REPORT_ID)
    assert report is not None
    assert report.source_redaction_authority is not None
    report.source_redaction_authority = report.source_redaction_authority.model_copy(
        update={"authentication": "0" * 64}
    )
    await finding_store.store_report(report)
    unavailable = await finding_store.get_report(_REPORT_ID)
    assert unavailable is not None
    assert unavailable.source_redaction_authority is None


async def _context_anchor(
    service: PassiveMCPService,
    projector: PrivilegedAnalysisProjector,
) -> tuple[str, str, FindingContextLink]:
    analysis_id = projector.analysis_id(_RAW_KEY)
    finding_id = projector.finding_id("authority-finding", _RAW_KEY)
    context = await service.get_finding_context(analysis_id, finding_id)
    return analysis_id, finding_id, _source_link(context.links)


@pytest.mark.parametrize("authority_state", ["missing", "invalid"])
async def test_persisted_masked_secret_without_valid_authority_suppresses_anchor(
    tmp_path: Path,
    authority_state: str,
) -> None:
    repository, _finding_store, persisted, _content = await _persist_secret_report(
        tmp_path,
        authority_state=authority_state,
    )
    assert persisted.source_redaction_authority is None
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, engine = _service(
        loader=_ExactReportLoader(repository),
        gateway=gateway,
    )
    before = _ledger_state(engine)

    _analysis_id, _finding_id, link = await _context_anchor(service, projector)

    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.anchor is None
    assert _ledger_state(engine) == before


async def test_persisted_valid_authority_recovers_opaque_secret_for_slice_redaction(
    tmp_path: Path,
) -> None:
    repository, _finding_store, persisted, _content = await _persist_secret_report(tmp_path)
    assert persisted.source_redaction_authority is not None
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, _engine = _service(
        loader=_ExactReportLoader(repository),
        gateway=gateway,
    )
    analysis_id, _finding_id, link = await _context_anchor(service, projector)
    assert link.anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=link.anchor,
                before=0,
                after=0,
                max_utf8_bytes=256,
            ),
        ),
        idempotency_key="persisted-authority-redaction",
    )
    assert len(plan.items) == 1

    source_slice = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
    )

    assert _OPAQUE_SECRET not in source_slice.text
    assert source_slice.redacted is True


async def test_transformed_endpoint_interval_survives_restart_and_real_mcp_slice(
    tmp_path: Path,
) -> None:
    decoded_endpoint = "/api/admin-export"
    encoded_endpoint = base64.b64encode(decoded_endpoint.encode("ascii")).decode("ascii")
    target_line = (
        "async function run(v){await Promise.resolve();fetch(atob(v))}"
        f'run("{encoded_endpoint}");fetch("/after")'
    )
    source_text = f"{target_line}\n/*{'x' * 1_200}*/"
    content = source_text.encode("utf-8")

    repository = JobRepository(tmp_path)
    repository.register_owner(_RAW_KEY, _PRINCIPAL)
    job_path = tmp_path / _RAW_KEY
    artifact_store = ArtifactStore(job_path / "artifacts")
    content_hash, _ = await artifact_store.store_js(content, _ASSET_URL)
    asset = _asset(
        content,
        content_hash=content_hash,
        normalized_hash=content_hash,
    )
    await artifact_store.store_asset_meta(asset)

    parsed = parse_js(source_text)
    assert parsed.success and parsed.ast is not None
    context = AnalysisContext(
        file_url=_ASSET_URL,
        file_hash=content_hash,
        source_content=source_text,
    )
    ir = build_ir(parsed.ast, _ASSET_URL, content_hash)
    engine = RuleEngine()
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    transformed_endpoint = next(
        finding
        for finding in findings
        if finding.category is Category.ENDPOINT and finding.extracted_value == decoded_endpoint
    )
    assert not any(finding.category is Category.SECRET for finding in findings)
    assert len(transformed_endpoint.source_protection_intervals) == 1
    interval = transformed_endpoint.source_protection_intervals[0]
    assert interval.file_hash == content_hash
    assert source_text[interval.codepoint_start : interval.codepoint_end] == encoded_endpoint
    assert encoded_endpoint not in transformed_endpoint.evidence.snippet
    assert "source_protection_intervals" not in transformed_endpoint.model_dump(mode="json")

    report = Report(
        id=_REPORT_ID,
        job_id=_RAW_KEY,
        assets=[asset],
        findings=findings,
    )
    report.compute_summary()
    target_bytes = len(target_line.encode("utf-8")) + 1
    without_interval = redact_source_slice_bytes_result(
        content,
        0,
        target_bytes,
        PrivilegedAnalysisProjector(_PROJECTOR_KEY).replacements(report),
        max_utf8_bytes=target_bytes,
    )
    assert encoded_endpoint in without_interval.text
    await FindingStore(job_path).store_report(report)
    persisted = await repository.get_report(
        _RAW_KEY,
        _PRINCIPAL,
        report_id=_REPORT_ID,
    )
    assert persisted is not None
    assert type(persisted.source_redaction_authority) is SourceRedactionAuthorityV2
    assert persisted.source_redaction_authority.recipes == ()
    assert persisted.source_redaction_authority.protected_intervals
    assert all(not finding.source_protection_intervals for finding in persisted.findings)

    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, _engine = _service(
        loader=_ExactReportLoader(repository),
        gateway=gateway,
    )
    analysis_id = projector.analysis_id(_RAW_KEY)
    finding_id = projector.finding_id(transformed_endpoint.id, _RAW_KEY)
    served_context = await service.get_finding_context(analysis_id, finding_id)
    link = _source_link(served_context.links)
    assert link.state is AvailabilityState.AVAILABLE
    assert link.anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=link.anchor,
                before=0,
                after=0,
                max_utf8_bytes=target_bytes,
            ),
        ),
        idempotency_key="transformed-endpoint-interval",
    )
    assert len(plan.items) == 1
    source_slice = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
    )

    assert encoded_endpoint not in source_slice.text
    assert decoded_endpoint not in source_slice.text
    assert REDACTED in source_slice.text
    assert source_slice.redacted is True


async def test_authority_removal_rejects_surviving_anchor_before_plan_reservation(
    tmp_path: Path,
) -> None:
    repository, finding_store, _persisted, _content = await _persist_secret_report(tmp_path)
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, engine = _service(
        loader=_ExactReportLoader(repository),
        gateway=gateway,
    )
    analysis_id, _finding_id, link = await _context_anchor(service, projector)
    assert link.anchor is not None
    await _remove_persisted_authority(finding_store)
    before = _ledger_state(engine)
    error: Exception | None = None
    try:
        await service.plan_source_disclosure(
            analysis_id,
            candidates=(DisclosureCandidate(slice_anchor_id=link.anchor),),
            idempotency_key="removed-before-plan",
        )
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, PassiveResourceUnavailable)


async def test_authority_removal_rejects_existing_plan_before_slice_commit(
    tmp_path: Path,
) -> None:
    repository, finding_store, _persisted, _content = await _persist_secret_report(tmp_path)
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, engine = _service(
        loader=_ExactReportLoader(repository),
        gateway=gateway,
    )
    analysis_id, _finding_id, link = await _context_anchor(service, projector)
    assert link.anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=link.anchor, before=0, after=0),),
        idempotency_key="removed-before-get",
    )
    assert len(plan.items) == 1
    await _remove_persisted_authority(finding_store)
    before = _ledger_state(engine)
    error: Exception | None = None
    try:
        await service.get_source_slice(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            item_id=plan.items[0].item_id,
        )
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, PassiveResourceUnavailable)


def _same_url_report(
    *, reverse: bool = False, duplicate_exact: bool = False
) -> tuple[Report, Finding]:
    first = _asset(
        b"first source\n",
        asset_id="asset-first",
        content_hash="1" * 64,
        normalized_hash="3" * 64,
    )
    target = _asset(
        b"target source\n",
        asset_id="asset-target",
        content_hash="2" * 64,
        normalized_hash="4" * 64,
    )
    finding = _finding(target, finding_id="exact-pair-finding", category=Category.ENDPOINT, line=1)
    assets = [first, target]
    if duplicate_exact:
        assets.append(target.model_copy(update={"id": "asset-target-alias"}, deep=True))
    if reverse:
        assets.reverse()
    report = Report(
        id="exact-pair-report",
        job_id=_RAW_KEY,
        assets=assets,
        findings=[finding],
    )
    report.compute_summary()
    return report, finding


def test_asset_subject_uses_unique_url_and_hash_and_is_order_invariant() -> None:
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)
    expected = projector.asset_id("asset-target", _RAW_KEY)
    observed: list[str | None] = []
    revisions: list[str] = []
    for reverse in (False, True):
        report, finding = _same_url_report(reverse=reverse)
        context = projector.finding_context(
            report,
            finding,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=_RAW_KEY,
        )
        observed.append(context.summary.asset_ref)
        revisions.append(context.analysis_ref.analysis_revision)

    assert observed == [expected, expected]
    assert revisions[0] == revisions[1]


def test_duplicate_exact_url_and_hash_is_ambiguous_for_asset_subject() -> None:
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)
    report, finding = _same_url_report(duplicate_exact=True)

    context = projector.finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=_RAW_KEY,
    )

    assert context.summary.asset_ref is None


async def test_duplicate_exact_asset_mapping_suppresses_source_anchor() -> None:
    report, _finding = _same_url_report(duplicate_exact=True)
    loader = _MutableLoader(report)
    gateway = _MemoryGateway(b"target source\n" + b"x" * 1_000, "2" * 64)
    service, projector, engine = _service(loader=loader, gateway=gateway)
    analysis_id = projector.analysis_id(_RAW_KEY)
    finding_id = projector.finding_id("exact-pair-finding", _RAW_KEY)
    before = _ledger_state(engine)

    context = await service.get_finding_context(analysis_id, finding_id)
    link = _source_link(context.links)

    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.anchor is None
    assert _ledger_state(engine) == before


def _filesystem_snapshot(root: Path) -> tuple[tuple[str, str, int], ...]:
    return tuple(
        sorted(
            (
                path.relative_to(root).as_posix(),
                "dir" if path.is_dir() else "file",
                0 if path.is_dir() else path.stat().st_size,
            )
            for path in root.rglob("*")
        )
    )


async def test_missing_job_artifact_lookup_is_existing_only_and_has_zero_mutation(
    tmp_path: Path,
) -> None:
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    before = _filesystem_snapshot(tmp_path)

    assert await gateway.resolve_slice_hash(_RAW_KEY, "a" * 64) is None

    assert _filesystem_snapshot(tmp_path) == before


async def _deny_plan_or_anchor(
    service: PassiveMCPService,
    projector: PrivilegedAnalysisProjector,
    engine: SourceSliceEngine,
    *,
    finding_id: str,
    idempotency_key: str,
) -> None:
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id(finding_id, _RAW_KEY),
    )
    link = _source_link(context.links)
    before = _ledger_state(engine)
    error: Exception | None = None
    if link.anchor is None:
        assert link.state is AvailabilityState.UNAVAILABLE
    else:
        try:
            await service.plan_source_disclosure(
                analysis_id,
                candidates=(DisclosureCandidate(slice_anchor_id=link.anchor),),
                idempotency_key=idempotency_key,
            )
        except Exception as exc:
            error = exc
    assert _ledger_state(engine) == before
    if link.anchor is not None:
        assert isinstance(error, PassiveResourceUnavailable)


async def test_same_hash_in_other_authorized_job_cannot_satisfy_exact_job_source(
    tmp_path: Path,
) -> None:
    content = b"const exactJobOnly = true;\n" + b"x" * 1_000
    digest = hashlib.sha256(content).hexdigest()
    first_store = ArtifactStore(tmp_path / _RAW_KEY / "artifacts")
    missing_asset = _asset(content, content_hash=digest, normalized_hash=digest)
    await first_store.store_asset_meta(missing_asset)
    second_store = ArtifactStore(tmp_path / _OTHER_RAW_KEY / "artifacts")
    stored_hash, _ = await second_store.store_js(content, _ASSET_URL)
    assert stored_hash == digest

    finding = _finding(
        missing_asset,
        finding_id="cross-job-finding",
        category=Category.ENDPOINT,
        line=1,
    )
    report = _report(missing_asset, finding)
    gateway = JobArtifactGateway(
        cache_dir=tmp_path,
        raw_keys=(_RAW_KEY, _OTHER_RAW_KEY),
    )
    service, projector, engine = _service(
        loader=_MutableLoader(report),
        gateway=gateway,
        raw_keys=(_RAW_KEY, _OTHER_RAW_KEY),
    )

    await _deny_plan_or_anchor(
        service,
        projector,
        engine,
        finding_id="cross-job-finding",
        idempotency_key="cross-job-denied",
    )


async def test_authenticated_report_mapping_ignores_plaintext_meta_redirect(
    tmp_path: Path,
) -> None:
    original = b"minified-original"
    authentic = (b"const sourceMarker = 'AUTHENTIC';\n" + b"a" * 80 + b"\n") * 20
    redirected = (b"const sourceMarker = 'REDIRECT';\n" + b"b" * 81 + b"\n") * 20
    repository = JobRepository(tmp_path)
    repository.register_owner(_RAW_KEY, _PRINCIPAL)
    artifact_store = ArtifactStore(tmp_path / _RAW_KEY / "artifacts")
    original_hash, _ = await artifact_store.store_js(original, _ASSET_URL)
    authentic_hash, _ = await artifact_store.store_js(authentic, _ASSET_URL)
    redirected_hash, _ = await artifact_store.store_js(redirected, _ASSET_URL)
    asset = _asset(
        authentic,
        content_hash=original_hash,
        normalized_hash=authentic_hash,
    )
    await artifact_store.store_asset_meta(asset)
    meta_path = tmp_path / _RAW_KEY / "artifacts" / "meta" / f"{original_hash}.json"
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    metadata["normalized_hash"] = redirected_hash
    meta_path.write_text(json.dumps(metadata), encoding="utf-8")

    finding = _finding(
        asset, finding_id="meta-redirect-finding", category=Category.ENDPOINT, line=1
    )
    report = _report(asset, finding)
    await FindingStore(tmp_path / _RAW_KEY).store_report(report)
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, _engine = _service(
        loader=_ExactReportLoader(repository),
        gateway=gateway,
    )
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("meta-redirect-finding", _RAW_KEY),
    )
    link = _source_link(context.links)
    assert link.anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=link.anchor,
                before=0,
                after=0,
                max_utf8_bytes=256,
            ),
        ),
        idempotency_key="meta-redirect",
    )
    source_slice = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
    )

    assert "AUTHENTIC" in source_slice.text
    assert "REDIRECT" not in source_slice.text


async def test_authenticated_asset_size_mismatch_denies_disclosure(
    tmp_path: Path,
) -> None:
    content = b"const expectedSize = true;\n" + b"x" * 1_000
    artifact_store = ArtifactStore(tmp_path / _RAW_KEY / "artifacts")
    digest, _ = await artifact_store.store_js(content, _ASSET_URL)
    asset = _asset(
        content,
        content_hash=digest,
        normalized_hash=digest,
        size=len(content) - 1,
    )
    await artifact_store.store_asset_meta(asset.model_copy(update={"size": len(content)}))
    finding = _finding(asset, finding_id="wrong-size-finding", category=Category.ENDPOINT, line=1)
    report = _report(asset, finding)
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, engine = _service(loader=_MutableLoader(report), gateway=gateway)

    await _deny_plan_or_anchor(
        service,
        projector,
        engine,
        finding_id="wrong-size-finding",
        idempotency_key="wrong-size-denied",
    )


async def test_oversized_sealed_envelope_never_uses_unbounded_artifact_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    content = b"const boundedEnvelope = true;\n" + b"x" * 1_000
    artifact_store = ArtifactStore(tmp_path / _RAW_KEY / "artifacts")
    digest, _ = await artifact_store.store_js(content, _ASSET_URL)
    asset = _asset(content, content_hash=digest, normalized_hash=digest)
    await artifact_store.store_asset_meta(asset)
    finding = _finding(
        asset, finding_id="bounded-envelope-finding", category=Category.ENDPOINT, line=1
    )
    report = _report(asset, finding)
    bounded_reads: list[tuple[Path, int]] = []
    original_bounded_read = artifact_store_module._read_existing_regular_bytes_bounded

    def record_bounded_read(path: Path, *, max_bytes: int) -> bytes:
        bounded_reads.append((path, max_bytes))
        return original_bounded_read(path, max_bytes=max_bytes)

    monkeypatch.setattr(
        artifact_store_module,
        "_read_existing_regular_bytes_bounded",
        record_bounded_read,
    )
    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(_RAW_KEY,))
    service, projector, engine = _service(loader=_MutableLoader(report), gateway=gateway)
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("bounded-envelope-finding", _RAW_KEY),
    )
    link = _source_link(context.links)
    assert link.anchor is not None

    sealed_path = tmp_path / _RAW_KEY / "artifacts" / "js" / f"{digest}.js"
    exact_envelope_size = len(content) + artifact_store_module._SEALED_OVERHEAD
    js_reads_before_corruption = sum(int(path == sealed_path) for path, _max_bytes in bounded_reads)
    sealed_path.write_bytes(sealed_path.read_bytes() + b"x" * (64 * 1024))

    before = _ledger_state(engine)
    error: Exception | None = None
    try:
        await service.plan_source_disclosure(
            analysis_id,
            candidates=(DisclosureCandidate(slice_anchor_id=link.anchor),),
            idempotency_key="bounded-envelope",
        )
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, PassiveResourceUnavailable)
    key_path = tmp_path / _RAW_KEY / "artifacts" / ".artifact-key"
    assert (key_path, 32) in bounded_reads
    js_limits = [max_bytes for path, max_bytes in bounded_reads if path == sealed_path]
    assert len(js_limits) > js_reads_before_corruption
    assert js_limits and set(js_limits) == {exact_envelope_size}


def _raw_authority_report() -> Report:
    content = _opaque_source()
    asset = _asset(content)
    return _report(asset, _finding(asset))


def test_analysis_revision_changes_with_validated_authority_authentication() -> None:
    raw = _raw_authority_report()
    first_authority = build_source_redaction_authority(raw, b"1" * 32)
    second_authority = build_source_redaction_authority(raw, b"2" * 32)
    assert first_authority is not None
    assert second_authority is not None
    unavailable = raw.model_copy(deep=True)
    first = raw.model_copy(deep=True)
    first.source_redaction_authority = first_authority
    second = raw.model_copy(deep=True)
    second.source_redaction_authority = second_authority
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)

    revisions = {
        projector.analysis_ref(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=_RAW_KEY,
        ).analysis_revision
        for report in (unavailable, first, second)
    }

    assert len(revisions) == 3


def test_analysis_revision_uses_only_fixed_authority_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _raw_authority_report()
    authority = build_source_redaction_authority(raw, b"3" * 32)
    assert authority is not None
    available = raw.model_copy(deep=True)
    available.source_redaction_authority = authority
    unavailable = raw.model_copy(deep=True)
    ordinary_asset = _asset(b"const endpoint = '/api';\n")
    not_required = _report(
        ordinary_asset,
        _finding(ordinary_asset, category=Category.ENDPOINT, line=1),
    )
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)
    captured: list[object] = []
    real_mac = projector._mac

    def record_mac(domain: str, record: object) -> str:
        if domain == "analysis-revision.v1":
            captured.append(record)
        return real_mac(domain, record)

    monkeypatch.setattr(projector, "_mac", record_mac)
    expected = (
        {"state": "not_required"},
        {"state": "unavailable"},
        {
            "state": "available",
            "version": authority.version,
            "authentication": authority.authentication,
        },
    )

    for report, expected_projection in zip(
        (not_required, unavailable, available),
        expected,
        strict=True,
    ):
        captured.clear()
        projector.analysis_ref(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=_RAW_KEY,
        )
        assert len(captured) == 1
        revision_record = captured[0]
        assert isinstance(revision_record, dict)
        material = revision_record.get("material")
        assert isinstance(material, dict)
        mapping = material.get("mapping")
        assert isinstance(mapping, list)
        assert [
            projector._revision_value("source_redaction_authority"),
            projector._revision_value(expected_projection),
        ] in mapping


def _race_fixture() -> tuple[
    PassiveMCPService,
    PrivilegedAnalysisProjector,
    SourceSliceEngine,
    _MutableLoader,
    _BlockingGateway,
    _MutableClock,
]:
    content = (b"const raceTarget = '/api/race';\n" + b"x" * 80 + b"\n") * 40
    asset = _asset(content)
    finding = _finding(asset, finding_id="race-finding", category=Category.ENDPOINT, line=1)
    report = _report(asset, finding)
    loader = _MutableLoader(report)
    gateway = _BlockingGateway(content, asset.content_hash)
    clock = _MutableClock()
    service, projector, engine = _service(loader=loader, gateway=gateway, clock=clock)
    return service, projector, engine, loader, gateway, clock


def _post_provider_gate_fixture(
    change: str,
) -> tuple[
    PassiveMCPService,
    PrivilegedAnalysisProjector,
    SourceSliceEngine,
    _MutableLoader,
    _BlockingGateway,
]:
    content = (b"const guardedTarget = '/api/guarded';\n" + b"x" * 80 + b"\n") * 40
    asset = _asset(content)
    finding = _finding(asset, finding_id="guarded-finding", category=Category.ENDPOINT, line=1)
    report = _report(asset, finding)
    finalize_report(report)
    assert is_canonical_report(report)
    loader: _MutableLoader = (
        _MutableGenerationLoader(report) if change == "generation" else _MutableLoader(report)
    )
    gateway = _BlockingGateway(content, asset.content_hash)
    service, projector, engine = _service(
        loader=loader,
        gateway=gateway,
        require_finalization_marker=True,
    )
    return service, projector, engine, loader, gateway


def _change_post_provider_gate_state(change: str, loader: _MutableLoader) -> None:
    if change == "generation":
        assert isinstance(loader, _MutableGenerationLoader)
        loader.advance_generation()
        assert is_canonical_report(loader.report)
        return
    assert change == "finalization_marker"
    loader.report.config.pop(FINALIZATION_CONFIG_KEY, None)
    assert not is_canonical_report(loader.report)


def _change_race_state(
    mode: str,
    loader: _MutableLoader,
    clock: _MutableClock,
) -> None:
    if mode == "report":
        changed = loader.report.model_copy(deep=True)
        changed.findings[0].title = "changed while artifact provider was suspended"
        loader.report = changed
    else:
        clock.now = 2_001


@pytest.mark.parametrize("change", ["finalization_marker", "generation"])
async def test_post_provider_gate_change_rejects_plan_with_full_ledger_state_unchanged(
    change: str,
) -> None:
    service, projector, engine, loader, gateway = _post_provider_gate_fixture(change)
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("guarded-finding", _RAW_KEY),
    )
    anchor = _source_link(context.links).anchor
    assert anchor is not None
    initial_ref = context.analysis_ref
    gateway.block_next_read()
    before = _ledger_state(engine)
    pending = asyncio.create_task(
        service.plan_source_disclosure(
            analysis_id,
            candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
            idempotency_key=f"post-provider-plan-{change}",
        )
    )
    await gateway.entered.wait()
    _change_post_provider_gate_state(change, loader)
    assert (
        projector.analysis_ref(
            loader.report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=_RAW_KEY,
        )
        == initial_ref
    )
    gateway.release.set()

    with pytest.raises(PassiveResourceUnavailable):
        await pending
    assert _ledger_state(engine) == before


@pytest.mark.parametrize("change", ["finalization_marker", "generation"])
async def test_post_provider_gate_change_rejects_get_with_full_ledger_state_unchanged(
    change: str,
) -> None:
    service, projector, engine, loader, gateway = _post_provider_gate_fixture(change)
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("guarded-finding", _RAW_KEY),
    )
    anchor = _source_link(context.links).anchor
    assert anchor is not None
    initial_ref = context.analysis_ref
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
        idempotency_key=f"post-provider-get-{change}",
    )
    gateway.block_next_read()
    before = _ledger_state(engine)
    pending = asyncio.create_task(
        service.get_source_slice(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            item_id=plan.items[0].item_id,
        )
    )
    await gateway.entered.wait()
    _change_post_provider_gate_state(change, loader)
    assert (
        projector.analysis_ref(
            loader.report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=_RAW_KEY,
        )
        == initial_ref
    )
    gateway.release.set()

    with pytest.raises(PassiveResourceUnavailable):
        await pending
    assert _ledger_state(engine) == before


@pytest.mark.parametrize("mode", ["report", "authorization"])
async def test_provider_await_change_rejects_plan_with_full_ledger_state_unchanged(
    mode: str,
) -> None:
    service, projector, engine, loader, gateway, clock = _race_fixture()
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("race-finding", _RAW_KEY),
    )
    anchor = _source_link(context.links).anchor
    assert anchor is not None
    gateway.block_next_read()
    before = _ledger_state(engine)
    pending = asyncio.create_task(
        service.plan_source_disclosure(
            analysis_id,
            candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
            idempotency_key=f"plan-race-{mode}",
        )
    )
    await gateway.entered.wait()
    _change_race_state(mode, loader, clock)
    gateway.release.set()
    error: Exception | None = None
    try:
        await pending
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, PassiveResourceUnavailable)


@pytest.mark.parametrize("mode", ["report", "authorization"])
async def test_provider_await_change_rejects_get_before_commit_with_full_state_unchanged(
    mode: str,
) -> None:
    service, projector, engine, loader, gateway, clock = _race_fixture()
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("race-finding", _RAW_KEY),
    )
    anchor = _source_link(context.links).anchor
    assert anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
        idempotency_key=f"get-race-{mode}",
    )
    gateway.block_next_read()
    before = _ledger_state(engine)
    pending = asyncio.create_task(
        service.get_source_slice(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            item_id=plan.items[0].item_id,
        )
    )
    await gateway.entered.wait()
    _change_race_state(mode, loader, clock)
    gateway.release.set()
    error: Exception | None = None
    try:
        await pending
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, PassiveResourceUnavailable)


async def test_provider_await_unchanged_state_allows_plan_and_get_control() -> None:
    service, projector, engine, _loader, gateway, _clock = _race_fixture()
    analysis_id = projector.analysis_id(_RAW_KEY)
    context = await service.get_finding_context(
        analysis_id,
        projector.finding_id("race-finding", _RAW_KEY),
    )
    anchor = _source_link(context.links).anchor
    assert anchor is not None
    gateway.block_next_read()
    pending_plan = asyncio.create_task(
        service.plan_source_disclosure(
            analysis_id,
            candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
            idempotency_key="stable-await-control",
        )
    )
    await gateway.entered.wait()
    gateway.release.set()
    plan = await pending_plan
    gateway.block_next_read()
    pending_get = asyncio.create_task(
        service.get_source_slice(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            item_id=plan.items[0].item_id,
        )
    )
    await gateway.entered.wait()
    gateway.release.set()
    source_slice = await pending_get

    assert source_slice.text
    assert engine._ledger.committed_bytes(_PRINCIPAL, gateway.content_hash) > 0


class _DirectProvider:
    def __init__(self, content: bytes) -> None:
        self.content = content
        self.content_hash = hashlib.sha256(content).hexdigest()

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return self.content if content_hash == self.content_hash else None


class _SameSizeHashMismatchProvider:
    def __init__(self, expected: bytes, returned: bytes) -> None:
        assert len(expected) == len(returned)
        assert hashlib.sha256(expected).digest() != hashlib.sha256(returned).digest()
        self.content_hash = hashlib.sha256(expected).hexdigest()
        self.returned = returned

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return self.returned if content_hash == self.content_hash else None


def _direct_engine(content: bytes) -> tuple[SourceSliceEngine, _DirectProvider]:
    provider = _DirectProvider(content)
    engine = SourceSliceEngine(
        signing_key=_ANCHOR_KEY,
        principal_id=_PRINCIPAL,
        policy_revision=_POLICY_REVISION,
        provider=provider,
        ledger=SourceDisclosureLedger(),
    )
    return engine, provider


def _direct_candidate(
    engine: SourceSliceEngine,
    provider: _DirectProvider,
    *,
    line: int,
    max_bytes: int,
) -> SliceCandidate:
    anchor = engine.issue_anchor(
        analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
        analysis_revision=_DIRECT_ANALYSIS_REF.analysis_revision,
        projection_revision=_DIRECT_ANALYSIS_REF.projection_revision,
        content_hash=provider.content_hash,
        line=line,
        finding_id=_DIRECT_FINDING_REF,
        asset_ref=_DIRECT_ASSET_REF,
    )
    return SliceCandidate(
        anchor_id=anchor,
        before_lines=0,
        after_lines=0,
        max_bytes=max_bytes,
    )


async def test_same_size_wrong_hash_provider_bytes_deny_plan_before_ledger() -> None:
    expected = b"const good = 1;\n" + b"x" * 1_000
    returned = b"const evil = 1;\n" + b"y" * 1_000
    provider = _SameSizeHashMismatchProvider(expected, returned)
    engine = SourceSliceEngine(
        signing_key=_ANCHOR_KEY,
        principal_id=_PRINCIPAL,
        policy_revision=_POLICY_REVISION,
        provider=provider,
        ledger=SourceDisclosureLedger(),
    )
    anchor = engine.issue_anchor(
        analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
        analysis_revision=_DIRECT_ANALYSIS_REF.analysis_revision,
        projection_revision=_DIRECT_ANALYSIS_REF.projection_revision,
        content_hash=provider.content_hash,
        line=1,
        finding_id=_DIRECT_FINDING_REF,
        asset_ref=_DIRECT_ASSET_REF,
    )
    before = _ledger_state(engine)
    error: Exception | None = None
    try:
        await engine.plan(
            analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
            analysis_ref=_DIRECT_ANALYSIS_REF,
            principal_id=_PRINCIPAL,
            candidates=[
                SliceCandidate(
                    anchor_id=anchor,
                    before_lines=0,
                    after_lines=0,
                    max_bytes=64,
                )
            ],
            idempotency_key="same-size-wrong-hash",
            now=1_000,
        )
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, SourceSliceError)


@pytest.mark.parametrize(
    ("scalar", "max_bytes"),
    [
        ("é", 1),
        ("€", 1),
        ("€", 2),
        ("😀", 1),
        ("😀", 2),
        ("😀", 3),
    ],
)
async def test_cap_smaller_than_first_scalar_denies_before_ledger(
    scalar: str,
    max_bytes: int,
) -> None:
    content = b"prefix\n" + scalar.encode("utf-8") + b"tail\n" + b"x" * 1_000
    engine, provider = _direct_engine(content)
    candidate = _direct_candidate(
        engine,
        provider,
        line=2,
        max_bytes=max_bytes,
    )
    before = _ledger_state(engine)
    error: Exception | None = None
    try:
        await engine.plan(
            analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
            analysis_ref=_DIRECT_ANALYSIS_REF,
            principal_id=_PRINCIPAL,
            candidates=[candidate],
            idempotency_key=f"partial-scalar-{len(scalar.encode('utf-8'))}-{max_bytes}",
            now=1_000,
        )
    except Exception as exc:
        error = exc

    assert _ledger_state(engine) == before
    assert isinstance(error, SourceSliceError)


@pytest.mark.parametrize("scalar", ["é", "€", "😀"])
async def test_exact_first_scalar_width_remains_disclosable_control(scalar: str) -> None:
    encoded = scalar.encode("utf-8")
    content = b"prefix\n" + encoded + b"tail\n" + b"x" * 1_000
    engine, provider = _direct_engine(content)
    candidate = _direct_candidate(
        engine,
        provider,
        line=2,
        max_bytes=len(encoded),
    )
    plan = await engine.plan(
        analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
        analysis_ref=_DIRECT_ANALYSIS_REF,
        principal_id=_PRINCIPAL,
        candidates=[candidate],
        idempotency_key=f"complete-scalar-{len(encoded)}",
        now=1_000,
    )
    source_slice = await engine.get_slice(
        analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
        analysis_ref=_DIRECT_ANALYSIS_REF,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
        replacements=(),
        now=1_001,
    )

    assert source_slice.text == scalar
    assert source_slice.text.encode("utf-8") == encoded
    assert "\ufffd" not in source_slice.text


@pytest.mark.parametrize("terminator", ["\r\n", "\r", "\n", "\u2028", "\u2029"])
async def test_ecmascript_line_terminators_share_exact_normalized_utf8_coordinates(
    terminator: str,
) -> None:
    prefix = "wrong-line-decoy" + terminator
    target = "target-line\n"
    content = (prefix + target).encode("utf-8") + b"x" * 1_000
    expected_start = len(prefix.encode("utf-8"))
    expected_end = expected_start + len(target.encode("utf-8"))
    engine, provider = _direct_engine(content)
    candidate = _direct_candidate(engine, provider, line=2, max_bytes=256)
    plan = await engine.plan(
        analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
        analysis_ref=_DIRECT_ANALYSIS_REF,
        principal_id=_PRINCIPAL,
        candidates=[candidate],
        idempotency_key=f"line-term-{hashlib.sha256(terminator.encode()).hexdigest()[:8]}",
        now=1_000,
    )
    assert len(plan.items) == 1, "the parser-originated second line must resolve to one span"
    source_slice = await engine.get_slice(
        analysis_id=_DIRECT_ANALYSIS_REF.analysis_id,
        analysis_ref=_DIRECT_ANALYSIS_REF,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
        replacements=(),
        now=1_001,
    )

    assert source_slice.text == target
    assert (source_slice.byte_start, source_slice.byte_end) == (expected_start, expected_end)
    assert source_slice.evidence_ref.span == (expected_start, expected_end)
    assert (source_slice.start_line, source_slice.end_line) == (2, 2)
    assert source_slice.disclosure_committed_bytes == len(target.encode("utf-8"))
