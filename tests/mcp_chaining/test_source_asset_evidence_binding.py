"""RED contract for source-slice EvidenceRef asset-subject continuity.

The finding context is the only trusted point where the report-owned finding, asset, and source
anchor coexist.  These tests require that opaque asset subject to survive the AEAD anchor, plan,
and slice path without exposing the raw asset identity or weakening disclosure limits.
"""

from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Mapping

import pytest

from bundleInspector.mcp_server.contract.analysis import (
    AnalysisKind,
    AnalysisRef,
    FindingComponent,
    FindingContext,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_text
from bundleInspector.mcp_server.contract.envelopes import CapabilityTier
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.disclosure import (
    DisclosurePlanResult,
    SourceDisclosureLedger,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
)
from bundleInspector.mcp_server.privileged.source_slice import (
    SliceCandidate,
    SourceSliceEngine,
    SourceSliceError,
)
from bundleInspector.mcp_server.privileged.wire import (
    WireRequestContext,
    success_result,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    RiskTier,
    Severity,
)

_PROJECTOR_KEY = b"P" * 32
_ANCHOR_KEY = b"K" * 32
_RAW_KEY = "source-asset-binding-job"
_PRINCIPAL = "binding-principal"
_POLICY_REVISION = "binding-policy"
_ANALYSIS_ID = "priv-analysis-" + "a" * 24
_ANALYSIS_REVISION = "a" * 64
_PROJECTION_REVISION = "b" * 64
_FINDING_REF_A = "priv-finding-" + "c" * 24
_FINDING_REF_B = "priv-finding-" + "d" * 24
_ASSET_REF_A = "priv-asset-" + "e" * 24
_ASSET_REF_B = "priv-asset-" + "f" * 24
_ORIGINAL_HASH = "1" * 64
_ASSET_URL = "https://app.example/assets/source-binding.js"
_TOOLS = (
    "get_finding_context",
    "plan_source_disclosure",
    "get_source_slice",
)
_MAX_DATA_PAYLOAD_BYTES = 128 * 1024
_MAX_HOST_VISIBLE_RESULT_BYTES = 256 * 1024

# Deterministic BISA3 token issued by the pre-asset-binding engine with nonce 0x01 * 12.
# The future BISA4-only decoder must reject it rather than retaining an indefinitely nullable
# asset-subject downgrade path. The fixture values match ``test_legacy_v3_anchor_is_rejected``.
_LEGACY_V3_ANCHOR = (
    "QklTQTMBAQEBAQEBAQEBAQFAZLe5gZg5iNnQnrnCoZEz-R3I7dQ-hxTgZjvkUEZnGH8wGTla"
    "oFEWMOvtIBhHulbkoXQ44688YjzXKngK55sX5U9tqGbpXzLiOchkziBGXagK00NMDHhZKd0K2"
    "eXV70RAUTn3p7kNT72FSAU904nrKtFUt2nMLZR0Uqua9aOH4_S95olv-2p9KTaQXzcOcugOugx"
    "EH6nf_QfNYOeApN4AtlA8Zs-J3GI7ZB-fUOWIAK25JAtfTIeKDrvjbB-R9XlZ2ifpzRZq27jO"
    "QaxWB5Ywyh2Qh2Nlp3E59xQauWrJG806pxEQ8GHEOME9ewGvBEGAh1ezdQmHp7brRjeMmm6ox"
    "5HPjonIaCU_yX18rwZFU-_yc9VpkIjFjTuXPwyzFOw2ObvumyZhELCTbqcfQFouyxNxMDySbTf"
    "PuaWg1wOyl_E4JGl8mAAH8ueVnu7aSh-W7NWcjDvWURVeq4rboOjadvmN4Xyy6QTXzVT4QhAO"
    "xUHFhg2vHF5_1wtAki7f1d6ioieClwWF3U87HuauFzAL9aUDXNLBCp6WdkkmB2GHfqiKLtPVy"
    "pIoIOWI7KIkm1eIWyw4QXjMlUAz7nA2RT9UcV0-ILEtEJI83GClQYXo1tpn1lILTtGos9Myyv"
    "MnbnJiLzYUkyyw4AIxXiCNyq6_8qSl1Ct0NbnbxuHmUgFb7s-OPirzO26GlJgxlrkjFnaJ"
)


class _MemoryProvider:
    def __init__(self, content: bytes) -> None:
        self.content = content
        self.content_hash = hashlib.sha256(content).hexdigest()

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return self.content if content_hash == self.content_hash else None


class _ReportGateway(_MemoryProvider):
    async def resolve_slice_hash(
        self,
        raw_key: str,
        original_hash: str,
    ) -> str | None:
        if raw_key != _RAW_KEY or original_hash != _ORIGINAL_HASH:
            return None
        return self.content_hash


class _Loader:
    def __init__(self, report: Report) -> None:
        self.report = report

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        if raw_key == _RAW_KEY and principal_id == _PRINCIPAL:
            return self.report
        return None


def _analysis_ref() -> AnalysisRef:
    return AnalysisRef(
        analysis_id=_ANALYSIS_ID,
        analysis_revision=_ANALYSIS_REVISION,
        projection_revision=_PROJECTION_REVISION,
        analysis_kind=AnalysisKind.LOCAL,
    )


def _source_content(*, lines: int = 200, width: int = 128) -> bytes:
    return (b"x" * (width - 1) + b"\n") * lines


def _engine(
    content: bytes,
    *,
    principal_id: str = _PRINCIPAL,
    policy_revision: str = _POLICY_REVISION,
    hard: bool = False,
) -> tuple[SourceSliceEngine, _MemoryProvider]:
    provider = _MemoryProvider(content)
    return (
        SourceSliceEngine(
            signing_key=_ANCHOR_KEY,
            principal_id=principal_id,
            policy_revision=policy_revision,
            provider=provider,
            ledger=SourceDisclosureLedger(hard=hard),
        ),
        provider,
    )


def _report(content: bytes) -> Report:
    normalized_hash = hashlib.sha256(content).hexdigest()
    asset = JSAsset(
        id="raw-source-asset",
        url=_ASSET_URL,
        content_hash=_ORIGINAL_HASH,
        normalized_hash=normalized_hash,
        content=content,
        size=len(content),
        language_hint="javascript",
        parse_success=True,
    )
    finding = Finding(
        id="raw-source-finding",
        rule_id="source-binding-rule",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="source binding endpoint",
        evidence=Evidence(
            file_url=_ASSET_URL,
            file_hash=_ORIGINAL_HASH,
            line=10,
        ),
        extracted_value="/api/source-binding",
        risk_score=0.8,
        risk_tier=RiskTier.P1,
    )
    report = Report(
        id="raw-source-binding-report",
        job_id=_RAW_KEY,
        assets=[asset],
        findings=[finding],
    )
    report.compute_summary()
    return report


def _service(content: bytes) -> tuple[PassiveMCPService, PrivilegedAnalysisProjector]:
    report = _report(content)
    gateway = _ReportGateway(content)
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)
    grant = PrivilegedGrant(
        principal_id=_PRINCIPAL,
        tier=GrantTier.PASSIVE,
        analysis_ids=(_RAW_KEY,),
        permitted_tools=_TOOLS,
        expiry_epoch_seconds=10**12,
        nonce="source-binding-grant",
        policy_revision=_POLICY_REVISION,
    )
    return (
        PassiveMCPService(
            grant=grant,
            projector=projector,
            loader=_Loader(report),
            bindings=(
                PassiveAnalysisBinding(
                    raw_key=_RAW_KEY,
                    analysis_kind=AnalysisKind.LOCAL,
                ),
            ),
            clock=lambda: 1_000,
            slice_engine=SourceSliceEngine(
                signing_key=_ANCHOR_KEY,
                principal_id=_PRINCIPAL,
                policy_revision=_POLICY_REVISION,
                provider=gateway,
                ledger=SourceDisclosureLedger(),
            ),
            slice_resolver=gateway,
        ),
        projector,
    )


def _source_anchor(context: FindingContext) -> str:
    for link in context.links:
        if link.component is FindingComponent.SOURCE_SLICE:
            assert link.anchor is not None
            return link.anchor
    raise AssertionError("source_slice link is missing")


def _asset_candidates_at_lines(
    engine: SourceSliceEngine,
    provider: _MemoryProvider,
    *,
    lines: tuple[int, ...],
) -> list[SliceCandidate]:
    subjects = (
        (_FINDING_REF_A, _ASSET_REF_A),
        (_FINDING_REF_B, _ASSET_REF_B),
    )
    assert len(lines) <= len(subjects)
    return [
        SliceCandidate(
            anchor_id=engine.issue_anchor(
                analysis_id=_ANALYSIS_ID,
                analysis_revision=_ANALYSIS_REVISION,
                projection_revision=_PROJECTION_REVISION,
                content_hash=provider.content_hash,
                line=line,
                finding_id=finding_ref,
                asset_ref=asset_ref,
            ),
            before_lines=0,
            after_lines=0,
            max_bytes=128,
        )
        for line, (finding_ref, asset_ref) in zip(
            lines,
            subjects[: len(lines)],
            strict=True,
        )
    ]


def _mutable_engine_ledger_state(engine: SourceSliceEngine) -> dict[str, object]:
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


def _install_late_asset_mapping_fault(
    monkeypatch: pytest.MonkeyPatch,
    engine: SourceSliceEngine,
    *,
    once: bool,
) -> list[str]:
    remember_plan = engine._remember_plan
    faulted_plan_ids: list[str] = []

    def remember_with_late_asset_mapping_fault(
        result: DisclosurePlanResult,
        *,
        analysis_ref: AnalysisRef,
        analysis_id: str,
        analysis_revision: str,
        projection_revision: str,
        source_revision: str,
        principal_id: str,
        content_hash: str,
        output_limit_by_anchor: Mapping[str, int],
        finding_ref_by_anchor: Mapping[str, str],
        asset_ref_by_anchor: Mapping[str, str | None],
        truncated_anchors: set[str],
    ) -> None:
        effective_asset_refs = dict(asset_ref_by_anchor)
        if not once or not faulted_plan_ids:
            assert len(result.items) == 2
            later_anchor = result.items[1].anchor_refs[-1]
            assert later_anchor not in result.items[0].anchor_refs
            del effective_asset_refs[later_anchor]
            faulted_plan_ids.append(result.plan_id)
        remember_plan(
            result,
            analysis_ref=analysis_ref,
            analysis_id=analysis_id,
            analysis_revision=analysis_revision,
            projection_revision=projection_revision,
            source_revision=source_revision,
            principal_id=principal_id,
            content_hash=content_hash,
            output_limit_by_anchor=output_limit_by_anchor,
            finding_ref_by_anchor=finding_ref_by_anchor,
            asset_ref_by_anchor=effective_asset_refs,
            truncated_anchors=truncated_anchors,
        )

    monkeypatch.setattr(engine, "_remember_plan", remember_with_late_asset_mapping_fault)
    return faulted_plan_ids


async def test_served_source_slice_retains_context_asset_subject_exactly() -> None:
    content = _source_content()
    service, projector = _service(content)
    analysis_id = projector.analysis_id(_RAW_KEY)
    finding_id = projector.finding_id("raw-source-finding", _RAW_KEY)

    context = await service.get_finding_context(analysis_id, finding_id)
    assert context.summary.asset_ref is not None
    assert context.summary.evidence_ref.asset_ref == context.summary.asset_ref
    anchor = _source_anchor(context)
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=anchor,
                before=0,
                after=0,
                max_utf8_bytes=128,
            ),
        ),
        idempotency_key="served-asset-binding",
        expected_analysis_revision=context.analysis_ref.analysis_revision,
    )
    assert len(plan.items) == 1
    source_slice = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
        expected_analysis_revision=context.analysis_ref.analysis_revision,
    )

    assert source_slice.evidence_ref.finding_id == context.summary.finding_id
    assert source_slice.evidence_ref.asset_ref == context.summary.asset_ref
    assert source_slice.evidence_ref.matches_subject(
        finding_id=context.summary.finding_id,
        asset_ref=context.summary.asset_ref,
    )


async def test_direct_engine_without_asset_subject_remains_an_explicit_none_control() -> None:
    content = _source_content(lines=100)
    engine, provider = _engine(content)
    anchor = engine.issue_anchor(
        analysis_id=_ANALYSIS_ID,
        analysis_revision=_ANALYSIS_REVISION,
        projection_revision=_PROJECTION_REVISION,
        content_hash=provider.content_hash,
        line=10,
        finding_id=_FINDING_REF_A,
    )
    plan = await engine.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=[
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=0,
                max_bytes=128,
            )
        ],
        idempotency_key="none-control",
        now=1_000,
    )
    source_slice = await engine.get_slice(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=plan.analysis_ref,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
        replacements=(),
        now=1_001,
    )

    assert source_slice.evidence_ref.finding_id == _FINDING_REF_A
    assert source_slice.evidence_ref.asset_ref is None


async def test_new_late_mapping_failure_is_unpublished_and_same_key_can_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    content = _source_content(lines=200)
    engine, provider = _engine(content, hard=True)
    ledger = engine._ledger
    baseline = await engine.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=_asset_candidates_at_lines(
            engine,
            provider,
            lines=(150,),
        ),
        idempotency_key="atomic-publication-baseline",
        now=1_000,
    )
    assert len(baseline.items) == 1
    candidates = _asset_candidates_at_lines(
        engine,
        provider,
        lines=(10, 60),
    )
    before_state = _mutable_engine_ledger_state(engine)
    before_budget = ledger.budget_state(
        _PRINCIPAL,
        provider.content_hash,
        now=1_001,
    )
    before_outstanding = len(ledger._plans)
    faulted_plan_ids = _install_late_asset_mapping_fault(
        monkeypatch,
        engine,
        once=True,
    )

    with pytest.raises(
        SourceSliceError,
        match="disclosure plan item references an unknown source anchor",
    ):
        await engine.plan(
            analysis_id=_ANALYSIS_ID,
            analysis_ref=_analysis_ref(),
            principal_id=_PRINCIPAL,
            candidates=candidates,
            idempotency_key="atomic-publication-retry",
            now=1_002,
        )

    assert len(faulted_plan_ids) == 1
    failed_plan_id = faulted_plan_ids[0]
    post_failure_state = _mutable_engine_ledger_state(engine)
    post_failure_budget = ledger.budget_state(
        _PRINCIPAL,
        provider.content_hash,
        now=1_002,
    )
    post_failure_engine_plan_ids = set(engine._plans)
    post_failure_ledger_plan_ids = set(ledger._plans)
    post_failure_outstanding = len(ledger._plans)

    retry = await engine.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=candidates,
        idempotency_key="atomic-publication-retry",
        now=1_003,
    )

    assert post_failure_state == before_state
    assert post_failure_budget == before_budget
    assert post_failure_outstanding == before_outstanding
    assert failed_plan_id not in post_failure_engine_plan_ids
    assert failed_plan_id not in post_failure_ledger_plan_ids
    assert len(retry.items) == 2
    assert retry.plan_id in engine._plans
    assert retry.plan_id in ledger._plans


async def test_existing_committed_replay_late_mapping_failure_preserves_deep_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    content = _source_content(lines=200)
    engine, provider = _engine(content)
    ledger = engine._ledger
    candidates = _asset_candidates_at_lines(
        engine,
        provider,
        lines=(10, 60),
    )
    plan = await engine.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=candidates,
        idempotency_key="atomic-existing-replay",
        now=1_000,
    )
    assert len(plan.items) == 2
    await engine.get_slice(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=plan.analysis_ref,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
        replacements=(),
        now=1_001,
    )
    assert plan.items[0].item_id in ledger._plans[plan.plan_id].committed_items
    before_state = _mutable_engine_ledger_state(engine)
    before_budget = ledger.budget_state(
        _PRINCIPAL,
        provider.content_hash,
        now=1_002,
    )
    faulted_plan_ids = _install_late_asset_mapping_fault(
        monkeypatch,
        engine,
        once=True,
    )

    with pytest.raises(
        SourceSliceError,
        match="disclosure plan item references an unknown source anchor",
    ):
        await engine.plan(
            analysis_id=_ANALYSIS_ID,
            analysis_ref=_analysis_ref(),
            principal_id=_PRINCIPAL,
            candidates=candidates,
            idempotency_key="atomic-existing-replay",
            now=1_003,
        )

    assert faulted_plan_ids == [plan.plan_id]
    assert _mutable_engine_ledger_state(engine) == before_state
    assert ledger.budget_state(
        _PRINCIPAL,
        provider.content_hash,
        now=1_003,
    ) == before_budget


@pytest.mark.parametrize("reverse", [False, True])
async def test_merged_item_preserves_first_anchor_finding_asset_subject_alignment(
    reverse: bool,
) -> None:
    content = _source_content(lines=100)
    engine, provider = _engine(content)
    subjects = (
        (_FINDING_REF_A, _ASSET_REF_A),
        (_FINDING_REF_B, _ASSET_REF_B),
    )
    anchors = [
        engine.issue_anchor(
            analysis_id=_ANALYSIS_ID,
            analysis_revision=_ANALYSIS_REVISION,
            projection_revision=_PROJECTION_REVISION,
            content_hash=provider.content_hash,
            line=10,
            finding_id=finding_ref,
            asset_ref=asset_ref,
        )
        for finding_ref, asset_ref in subjects
    ]
    candidates = [
        SliceCandidate(
            anchor_id=anchor,
            before_lines=0,
            after_lines=0,
            max_bytes=128,
        )
        for anchor in anchors
    ]
    if reverse:
        candidates.reverse()
    plan = await engine.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=candidates,
        idempotency_key=f"merged-subject-{reverse}",
        now=1_000,
    )
    assert len(plan.items) == 1
    item = plan.items[0]
    assert len(item.anchor_refs) == 2
    expected_by_anchor = dict(zip(anchors, subjects, strict=True))
    expected_finding, expected_asset = expected_by_anchor[item.anchor_refs[0]]

    first = await engine.get_slice(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=plan.analysis_ref,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=item.item_id,
        replacements=(),
        now=1_001,
    )
    replay = await engine.get_slice(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=plan.analysis_ref,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=item.item_id,
        replacements=(),
        now=1_002,
    )

    assert replay == first
    assert first.anchor_ref == item.anchor_refs[0]
    assert first.evidence_ref.finding_id == expected_finding
    assert first.evidence_ref.asset_ref == expected_asset

    engine._plans[plan.plan_id].asset_refs_by_item[item.item_id] = ()
    with pytest.raises(SourceSliceError):
        await engine.get_slice(
            analysis_id=_ANALYSIS_ID,
            analysis_ref=plan.analysis_ref,
            principal_id=_PRINCIPAL,
            plan_id=plan.plan_id,
            item_id=item.item_id,
            replacements=(),
            now=1_003,
        )


async def test_asset_bound_anchor_rejects_tamper_and_drift_and_survives_restart() -> None:
    content = _source_content(lines=100)
    issuing_engine, provider = _engine(content)
    anchor = issuing_engine.issue_anchor(
        analysis_id=_ANALYSIS_ID,
        analysis_revision=_ANALYSIS_REVISION,
        projection_revision=_PROJECTION_REVISION,
        content_hash=provider.content_hash,
        line=10,
        finding_id=_FINDING_REF_A,
        asset_ref=_ASSET_REF_A,
    )
    packed = base64.urlsafe_b64decode(anchor + "=" * (-len(anchor) % 4))
    assert _ASSET_REF_A.encode("utf-8") not in packed
    assert _ASSET_REF_A not in anchor

    restarted = SourceSliceEngine(
        signing_key=_ANCHOR_KEY,
        principal_id=_PRINCIPAL,
        policy_revision=_POLICY_REVISION,
        provider=provider,
        ledger=SourceDisclosureLedger(),
    )
    candidate = SliceCandidate(
        anchor_id=anchor,
        before_lines=0,
        after_lines=0,
        max_bytes=128,
    )
    plan = await restarted.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=[candidate],
        idempotency_key="restart-asset-binding",
        now=1_000,
    )
    assert await restarted.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=_PRINCIPAL,
        candidates=[candidate],
        idempotency_key="restart-asset-binding",
        now=1_001,
    ) == plan
    source_slice = await restarted.get_slice(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=plan.analysis_ref,
        principal_id=_PRINCIPAL,
        plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
        replacements=(),
        now=1_002,
    )
    assert source_slice.evidence_ref.matches_subject(
        finding_id=_FINDING_REF_A,
        asset_ref=_ASSET_REF_A,
    )

    tampered = anchor[:-1] + ("A" if anchor[-1] != "A" else "B")
    with pytest.raises(SourceSliceError):
        await restarted.plan(
            analysis_id=_ANALYSIS_ID,
            analysis_ref=_analysis_ref(),
            principal_id=_PRINCIPAL,
            candidates=[
                SliceCandidate(
                    anchor_id=tampered,
                    before_lines=0,
                    after_lines=0,
                    max_bytes=128,
                )
            ],
            idempotency_key="tampered-asset-binding",
            now=1_003,
        )

    changed_anchor = restarted.issue_anchor(
        analysis_id=_ANALYSIS_ID,
        analysis_revision=_ANALYSIS_REVISION,
        projection_revision=_PROJECTION_REVISION,
        content_hash=provider.content_hash,
        line=10,
        finding_id=_FINDING_REF_A,
        asset_ref=_ASSET_REF_B,
    )
    with pytest.raises(SourceSliceError):
        await restarted.plan(
            analysis_id=_ANALYSIS_ID,
            analysis_ref=_analysis_ref(),
            principal_id=_PRINCIPAL,
            candidates=[
                SliceCandidate(
                    anchor_id=changed_anchor,
                    before_lines=0,
                    after_lines=0,
                    max_bytes=128,
                )
            ],
            idempotency_key="restart-asset-binding",
            now=1_004,
        )


async def test_legacy_v3_anchor_is_rejected() -> None:
    content = _source_content(lines=80)
    assert hashlib.sha256(content).hexdigest() == (
        "d4f0dba9d34867fd4550c830a9e11fc17a27b4ed4377ab50f8c69ef275f5f086"
    )
    engine, _provider = _engine(content)

    with pytest.raises(SourceSliceError):
        await engine.plan(
            analysis_id=_ANALYSIS_ID,
            analysis_ref=_analysis_ref(),
            principal_id=_PRINCIPAL,
            candidates=[
                SliceCandidate(
                    anchor_id=_LEGACY_V3_ANCHOR,
                    before_lines=0,
                    after_lines=0,
                    max_bytes=128,
                )
            ],
            idempotency_key="reject-bisa3",
            now=1_000,
        )


async def test_maximum_asset_bound_source_plan_and_result_stay_within_wire_caps() -> None:
    content = _source_content(lines=400, width=1_000)
    principal = "q" * 512
    policy = "r" * 512
    engine, provider = _engine(
        content,
        principal_id=principal,
        policy_revision=policy,
    )
    for invalid_asset_ref in ("x" * 161, "priv-asset/unsafe"):
        with pytest.raises(SourceSliceError):
            engine.issue_anchor(
                analysis_id=_ANALYSIS_ID,
                analysis_revision=_ANALYSIS_REVISION,
                projection_revision=_PROJECTION_REVISION,
                content_hash=provider.content_hash,
                line=1,
                finding_id=_FINDING_REF_A,
                asset_ref=invalid_asset_ref,
            )
    anchors = [
        engine.issue_anchor(
            analysis_id=_ANALYSIS_ID,
            analysis_revision=_ANALYSIS_REVISION,
            projection_revision=_PROJECTION_REVISION,
            content_hash=provider.content_hash,
            line=index + 1,
            finding_id="priv-finding-" + f"{index:024d}",
            asset_ref="priv-asset-" + f"{index:014d}" + "x" * 135,
        )
        for index in range(20)
    ]
    plan = await engine.plan(
        analysis_id=_ANALYSIS_ID,
        analysis_ref=_analysis_ref(),
        principal_id=principal,
        candidates=[
            SliceCandidate(
                anchor_id=anchor,
                before_lines=0,
                after_lines=15,
                max_bytes=16_384,
            )
            for anchor in anchors
        ],
        idempotency_key="maximum-asset-bound-plan",
        now=1_000,
    )
    assert [len(item.anchor_refs) for item in plan.items] == [16, 19, 3]
    data_bytes = len(
        canonical_json_text(plan.model_dump(mode="json")).encode("utf-8")
    )
    result = success_result(
        "plan_source_disclosure",
        plan,
        capability_tier=CapabilityTier.PASSIVE,
        analysis_id=_ANALYSIS_ID,
        expected_analysis_revision=_ANALYSIS_REVISION,
        request_context=WireRequestContext(
            candidate_anchor_refs=tuple(anchors),
        ),
    )
    host_visible_bytes = len(
        canonical_json_text(
            result.model_dump(
                mode="json",
                by_alias=True,
                exclude_none=True,
            )
        ).encode("utf-8")
    )

    assert data_bytes <= _MAX_DATA_PAYLOAD_BYTES
    assert host_visible_bytes <= _MAX_HOST_VISIBLE_RESULT_BYTES
