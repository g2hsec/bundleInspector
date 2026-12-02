from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.contract.collaboration import (
    CollaborationJournalContext,
    CompletenessState,
    ExternalObservationInput,
    FeedbackAssessment,
    FeedbackAssessmentInput,
    FeedbackReasonCode,
    ObservationKind,
    ObservationReasonCode,
    ObservationState,
    ProducerMode,
    ValidationHandoff,
)
from bundleInspector.mcp_server.privileged.collaboration_journal import CollaborationJournal
from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationMCPService,
    CollaborationServiceUnavailable,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    AuditEvent,
    RecordingAuditSink,
    RevisionConflict,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    CollaborationAnalysisConfig,
    LocalAssetSelector,
    LocalTargetMappingConfig,
)
from bundleInspector.storage.models import (
    AssetSource,
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    LoadMethod,
    Report,
    Severity,
)

PROJECTION_KEY = b"collaboration-projection-test-key-32b"
BINDING_KEY = b"collaboration-binding-test-key-32byt"
JOURNAL_KEY = b"collaboration-journal-service-key-32byt"
TOOLS = (
    "create_validation_handoff",
    "get_collaboration_manifest",
    "append_validation_evidence",
    "query_validation_evidence",
    "append_feedback_assessment",
    "get_feedback_overlay",
)


class _Loader:
    def __init__(self, reports: dict[str, Report], *, owner: str = "alice") -> None:
        self.reports = reports
        self.owner = owner

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self.reports.get(raw_key) if principal_id == self.owner else None


class _JournalFactory:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def __call__(
        self, context: CollaborationJournalContext
    ) -> CollaborationJournal:
        context_tag = hashlib.sha256(
            (
                f"{context.principal_id}\0{context.analysis_ref.analysis_id}\0"
                f"{context.analysis_ref.analysis_revision}\0{context.policy_revision}"
            ).encode()
        ).hexdigest()
        return CollaborationJournal(
            path=self.root / f"{context_tag}.seal",
            key=JOURNAL_KEY,
            context=context,
        )


class _ToggleAudit(RecordingAuditSink):
    def __init__(self) -> None:
        super().__init__()
        self.fail = False

    def record(self, event: AuditEvent) -> None:
        if self.fail:
            raise RuntimeError("audit unavailable")
        super().record(event)


def _asset(
    *,
    asset_id: str,
    url: str,
    content: bytes,
    source: AssetSource,
) -> JSAsset:
    digest = hashlib.sha256(content).hexdigest()
    return JSAsset(
        id=asset_id,
        url=url,
        content=content,
        content_hash=digest,
        size=len(content),
        source=source,
        load_method=(
            LoadMethod.LOCAL_FILE if source is AssetSource.LOCAL else LoadMethod.SCRIPT_TAG
        ),
        normalized_hash=hashlib.sha256(b"normalized\0" + content).hexdigest(),
        ast_hash=hashlib.sha256(b"ast\0" + content).hexdigest(),
        parse_success=True,
        language_hint="javascript",
    )


def _finding(*, finding_id: str, asset: JSAsset, index: int = 1) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="endpoint-rule",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"Endpoint {index}",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=index,
        ),
        extracted_value=f"/api/{index}",
        value_type="endpoint",
    )


def _report(
    *,
    raw_key: str,
    kind: AnalysisKind,
    duplicate_content_hash: bool = False,
    remote_url: str = "https://app.example.test/assets/app.js?build=release-42",
) -> Report:
    if kind is AnalysisKind.REMOTE:
        asset = _asset(
            asset_id=f"{raw_key}-asset",
            url=remote_url,
            content=b"fetch('/api/one'); fetch('/api/two');",
            source=AssetSource.STATIC,
        )
    else:
        asset = _asset(
            asset_id=f"{raw_key}-asset",
            url="C:/workspace/dist/app.js",
            content=b"fetch('/api/local');",
            source=AssetSource.LOCAL,
        )
    assets = [asset]
    if duplicate_content_hash:
        duplicate = asset.model_copy(
            update={
                "id": f"{raw_key}-duplicate",
                "url": "C:/workspace/dist/copy.js",
            }
        )
        assets.append(duplicate)
    report = Report(
        id=f"{raw_key}-report",
        job_id=raw_key,
        assets=assets,
        findings=(
            [
                _finding(finding_id=f"{raw_key}-finding-1", asset=asset, index=1),
                _finding(finding_id=f"{raw_key}-finding-2", asset=asset, index=2),
            ]
            if kind is AnalysisKind.REMOTE
            else [_finding(finding_id=f"{raw_key}-finding-1", asset=asset)]
        ),
    )
    report.compute_summary()
    finalize_report(report)
    return report


def _local_mapping(
    report: Report,
    *,
    by_content_hash: bool = False,
    observation_mode: ProducerMode = ProducerMode.A1_MANUAL,
) -> LocalTargetMappingConfig:
    asset = report.assets[0]
    selector = (
        LocalAssetSelector(content_hash=asset.content_hash)
        if by_content_hash
        else LocalAssetSelector(raw_asset_id=asset.id)
    )
    return LocalTargetMappingConfig(
        selector=selector,
        target_url="https://staging.example.test/static/app.js?build=local-7",
        canonical_target_ref="staging-app-js",
        observation_mode=observation_mode,
        issued_at=90,
        expires_at=700,
    )


def _binding(
    raw_key: str,
    kind: AnalysisKind,
    *,
    report_id: str,
    allowed_modes: tuple[ProducerMode, ...],
    mappings: tuple[LocalTargetMappingConfig, ...] = (),
) -> CollaborationAnalysisConfig:
    return CollaborationAnalysisConfig(
        raw_key=raw_key,
        report_id=report_id,
        analysis_kind=kind,
        scope_claim_ref=f"scope-{raw_key}",
        scope_claim_revision="scope-rev-1",
        allowed_producer_modes=allowed_modes,
        local_target_mappings=mappings,
    )


def _service(
    tmp_path: Path,
    *,
    report: Report,
    kind: AnalysisKind,
    mappings: tuple[LocalTargetMappingConfig, ...] = (),
    grant: PrivilegedGrant | None = None,
    owner: str = "alice",
    audit: RecordingAuditSink | None = None,
    now: int = 100,
    allowed_modes: tuple[ProducerMode, ...] = (
        ProducerMode.PASSIVE_OBSERVATION,
        ProducerMode.A1_MANUAL,
    ),
    bound_report_id: str | None = None,
) -> CollaborationMCPService:
    raw_key = report.job_id
    grant = grant or PrivilegedGrant(
        principal_id="alice",
        tier=GrantTier.COLLABORATION,
        analysis_ids=(raw_key,),
        permitted_tools=TOOLS,
        expiry_epoch_seconds=1000,
        nonce="collaboration-grant-1",
        policy_revision="policy-rev-1",
    )
    return CollaborationMCPService(
        grant=grant,
        projector=PrivilegedAnalysisProjector(PROJECTION_KEY),
        loader=_Loader({raw_key: report}, owner=owner),
        bindings=(
            _binding(
                raw_key,
                kind,
                report_id=bound_report_id or report.id,
                allowed_modes=allowed_modes,
                mappings=mappings,
            ),
        ),
        journal_factory=_JournalFactory(tmp_path),
        binding_key=BINDING_KEY,
        clock=lambda: now,
        audit=audit,
    )


def _refs(
    report: Report,
    kind: AnalysisKind,
) -> tuple[str, str, tuple[str, ...]]:
    projector = PrivilegedAnalysisProjector(PROJECTION_KEY)
    raw_key = report.job_id
    analysis_ref = projector.analysis_ref(
        report,
        analysis_kind=kind,
        raw_analysis_key=raw_key,
    )
    findings = tuple(projector.finding_id(item.id, raw_key) for item in report.findings)
    return analysis_ref.analysis_id, analysis_ref.analysis_revision, findings


async def _handoff(
    service: CollaborationMCPService,
    report: Report,
    kind: AnalysisKind,
    *,
    finding_refs: tuple[str, ...] | None = None,
) -> ValidationHandoff:
    analysis_id, revision, refs = _refs(report, kind)
    return await service.create_validation_handoff(
        analysis_id,
        finding_refs=finding_refs or refs,
        observation_requirements=(ObservationKind.RESPONSE_METADATA,),
        expected_analysis_revision=revision,
        ttl_seconds=300,
        idempotency_key="handoff-idempotency-key",
    )


def _observation(
    handoff: ValidationHandoff,
    *,
    ref: str,
    subject_index: int = 0,
    producer_mode: ProducerMode = ProducerMode.A1_MANUAL,
) -> ExternalObservationInput:
    return ExternalObservationInput(
        handoff_id=handoff.handoff_id,
        subject=handoff.subjects[subject_index],
        producer_mode=producer_mode,
        observation_kind=ObservationKind.RESPONSE_METADATA,
        observation_state=ObservationState.PRESENT,
        producer_observation_ref=ref,
        observed_at=100,
        request_revision="external-request-rev-1",
        response_revision="external-response-rev-1",
        status_code=200,
        content_length_bytes=128,
        completeness=CompletenessState.COMPLETE,
        reason_codes=(
            (ObservationReasonCode.USER_CONFIRMED_MANUAL_ACTION,)
            if producer_mode is ProducerMode.A1_MANUAL
            else (ObservationReasonCode.CAPTURE_PRESENT,)
        ),
    )


async def test_remote_handoff_is_derived_from_current_asset_and_report_stays_immutable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _report(raw_key="remote-job", kind=AnalysisKind.REMOTE)
    original = report.model_dump(mode="json")
    audit = RecordingAuditSink()
    service = _service(
        tmp_path,
        report=report,
        kind=AnalysisKind.REMOTE,
        audit=audit,
    )

    def forbidden_egress(*args: object, **kwargs: object) -> None:
        raise AssertionError("collaboration service attempted target egress")

    monkeypatch.setattr("socket.create_connection", forbidden_egress)
    monkeypatch.setattr("subprocess.Popen", forbidden_egress)
    handoff = await _handoff(service, report, AnalysisKind.REMOTE)

    assert handoff.allowed_producer_modes == (
        ProducerMode.PASSIVE_OBSERVATION,
        ProducerMode.A1_MANUAL,
    )
    assert len(handoff.subjects) == 2
    binding = handoff.subjects[0].asset_binding
    assert binding.target_mapping is None
    assert binding.target.scheme.value == "https"
    assert binding.target.ascii_host == "app.example.test"
    assert binding.target.effective_port == 443
    assert binding.target.normalized_path == "/assets/app.js"
    assert [item.name for item in binding.target.query] == ["build"]
    assert binding.target.query[0].scoped_value_revision is not None
    payload = handoff.model_dump(mode="json")
    assert "https://app.example.test" not in str(payload)
    assert "release-42" not in str(payload)
    assert report.model_dump(mode="json") == original

    manifest = await service.get_collaboration_manifest(
        handoff.analysis_ref.analysis_id,
        expected_analysis_revision=handoff.analysis_ref.analysis_revision,
    )
    assert manifest.handoffs[0].handoff_id == handoff.handoff_id
    assert manifest.assurance == "caller_asserted_unverified"
    assert manifest.comparison_state == "comparison_unavailable"
    assert manifest.active_integration_state == "unavailable"
    assert [event.tier for event in audit.events] == [
        "collaboration-privileged",
        "collaboration-privileged",
        "collaboration-privileged",
    ]
    assert [event.outcome for event in audit.events] == [
        "write_intent",
        "write",
        "read",
    ]
    assert audit.events[0].input_digest == audit.events[1].input_digest


@pytest.mark.parametrize("by_content_hash", [False, True])
async def test_local_handoff_derives_projection_from_authenticated_intent(
    tmp_path: Path,
    by_content_hash: bool,
) -> None:
    report = _report(raw_key="local-job", kind=AnalysisKind.LOCAL)
    mapping = _local_mapping(report, by_content_hash=by_content_hash)
    service = _service(
        tmp_path,
        report=report,
        kind=AnalysisKind.LOCAL,
        mappings=(mapping,),
    )

    handoff = await _handoff(service, report, AnalysisKind.LOCAL)
    subject = handoff.subjects[0]
    projection = subject.asset_binding.target_mapping

    assert projection is not None
    assert projection.local_analysis_revision == handoff.analysis_ref.analysis_revision
    assert projection.asset_ref == subject.asset_binding.asset_ref
    assert projection.expected_entity_revision == subject.asset_binding.entity_revision
    assert projection.source_revision == subject.asset_binding.source_revision
    assert projection.transform_revision == subject.asset_binding.transform_revision
    assert projection.target == subject.asset_binding.target
    assert projection.observation_mode is ProducerMode.A1_MANUAL
    assert projection.verification_state == "server_verified_signed"
    assert projection.authority == "non_authorizing"
    assert projection.mapping_ref.startswith("collab-mapping-")
    assert projection.canonical_target_ref.startswith("collab-target-")
    assert projection.canonical_target_ref != mapping.canonical_target_ref
    assert projection.target.ascii_host == "staging.example.test"
    assert "C:/workspace" not in str(handoff.model_dump(mode="json"))
    assert handoff.allowed_producer_modes == (ProducerMode.A1_MANUAL,)


async def test_local_mapping_zero_or_ambiguous_selector_fails_closed(tmp_path: Path) -> None:
    report = _report(raw_key="local-job", kind=AnalysisKind.LOCAL)
    no_mapping = _service(tmp_path, report=report, kind=AnalysisKind.LOCAL)
    with pytest.raises(CollaborationServiceUnavailable):
        await _handoff(no_mapping, report, AnalysisKind.LOCAL)

    ambiguous_report = _report(
        raw_key="local-duplicate",
        kind=AnalysisKind.LOCAL,
        duplicate_content_hash=True,
    )
    mapping = _local_mapping(ambiguous_report, by_content_hash=True)
    ambiguous = _service(
        tmp_path / "ambiguous",
        report=ambiguous_report,
        kind=AnalysisKind.LOCAL,
        mappings=(mapping,),
    )
    with pytest.raises(CollaborationServiceUnavailable):
        await _handoff(ambiguous, ambiguous_report, AnalysisKind.LOCAL)


async def test_passive_history_observation_is_supported_without_manual_reason(
    tmp_path: Path,
) -> None:
    report = _report(raw_key="remote-passive", kind=AnalysisKind.REMOTE)
    service = _service(
        tmp_path,
        report=report,
        kind=AnalysisKind.REMOTE,
        allowed_modes=(ProducerMode.PASSIVE_OBSERVATION,),
    )
    analysis_id, analysis_revision, _finding_refs = _refs(report, AnalysisKind.REMOTE)
    handoff = await _handoff(
        service,
        report,
        AnalysisKind.REMOTE,
        finding_refs=(_finding_refs[0],),
    )
    manifest = await service.get_collaboration_manifest(
        analysis_id,
        expected_analysis_revision=analysis_revision,
    )

    result = await service.append_validation_evidence(
        analysis_id,
        observations=(
            _observation(
                handoff,
                ref="burp-history-observation-1",
                producer_mode=ProducerMode.PASSIVE_OBSERVATION,
            ),
        ),
        expected_analysis_revision=analysis_revision,
        expected_parent_evidence_revision=manifest.evidence_head.revision,
        idempotency_key="passive-evidence-key",
    )

    assert handoff.allowed_producer_modes == (ProducerMode.PASSIVE_OBSERVATION,)
    assert result.events[0].producer_mode is ProducerMode.PASSIVE_OBSERVATION
    assert result.events[0].reason_codes == (ObservationReasonCode.CAPTURE_PRESENT,)
    assert result.events[0].assurance == "caller_asserted_unverified"
    assert result.events[0].comparison_state == "comparison_unavailable"


async def test_remote_target_rejects_port_zero_and_scopes_query_commitments(
    tmp_path: Path,
) -> None:
    raw_key = "remote-scoped-query"
    first = _asset(
        asset_id=f"{raw_key}-asset-1",
        url="https://app.example.test/assets/one.js?build=same-value",
        content=b"fetch('/api/one');",
        source=AssetSource.STATIC,
    )
    second = _asset(
        asset_id=f"{raw_key}-asset-2",
        url="https://app.example.test/assets/two.js?build=same-value",
        content=b"fetch('/api/two');",
        source=AssetSource.STATIC,
    )
    report = Report(
        id=f"{raw_key}-report",
        job_id=raw_key,
        assets=[first, second],
        findings=[
            _finding(finding_id=f"{raw_key}-finding-1", asset=first, index=1),
            _finding(finding_id=f"{raw_key}-finding-2", asset=second, index=2),
        ],
    )
    report.compute_summary()
    finalize_report(report)
    service = _service(tmp_path / "scoped", report=report, kind=AnalysisKind.REMOTE)
    handoff = await _handoff(service, report, AnalysisKind.REMOTE)
    query_revisions = [
        subject.asset_binding.target.query[0].scoped_value_revision
        for subject in handoff.subjects
    ]

    assert query_revisions[0] != query_revisions[1]
    assert "same-value" not in str(handoff.model_dump(mode="json"))

    port_zero = _report(
        raw_key="remote-port-zero",
        kind=AnalysisKind.REMOTE,
        remote_url="https://app.example.test:0/assets/app.js?build=release-42",
    )
    invalid_service = _service(
        tmp_path / "port-zero",
        report=port_zero,
        kind=AnalysisKind.REMOTE,
    )
    with pytest.raises(CollaborationServiceUnavailable):
        await _handoff(invalid_service, port_zero, AnalysisKind.REMOTE)

    unsafe_urls = (
        "https://allowed.example\t.evil/assets/app.js?build=release-42",
        "https://app.example.test/assets\\app.js?build=release-42",
    )
    for index, unsafe_url in enumerate(unsafe_urls):
        unsafe_report = _report(
            raw_key=f"remote-unsafe-{index}",
            kind=AnalysisKind.REMOTE,
            remote_url=unsafe_url,
        )
        unsafe_service = _service(
            tmp_path / f"unsafe-{index}",
            report=unsafe_report,
            kind=AnalysisKind.REMOTE,
        )
        with pytest.raises(CollaborationServiceUnavailable):
            await _handoff(unsafe_service, unsafe_report, AnalysisKind.REMOTE)

    normal_security_paths = (
        "https://app.example.test/static/auth.js?build=release-42",
        "https://app.example.test/reset-password.js?build=release-42",
        "https://app.example.test/token.js?build=release-42",
    )
    for index, normal_url in enumerate(normal_security_paths):
        normal_report = _report(
            raw_key=f"remote-normal-security-path-{index}",
            kind=AnalysisKind.REMOTE,
            remote_url=normal_url,
        )
        normal_service = _service(
            tmp_path / f"normal-security-path-{index}",
            report=normal_report,
            kind=AnalysisKind.REMOTE,
        )
        normal_handoff = await _handoff(
            normal_service,
            normal_report,
            AnalysisKind.REMOTE,
        )
        assert normal_handoff.subjects[0].asset_binding.target.normalized_path in normal_url

    secret_value = "SUPERSECRETTOKEN"
    secret_asset = _asset(
        asset_id="remote-path-secret-asset",
        url=f"https://app.example.test/reset/{secret_value}/app.js?build=release-42",
        content=b"fetch('/api/one');",
        source=AssetSource.STATIC,
    )
    path_secret_report = Report(
        id="remote-path-secret-report",
        job_id="remote-path-secret",
        assets=[secret_asset],
        findings=[
            _finding(
                finding_id="remote-path-secret-endpoint",
                asset=secret_asset,
            ),
            Finding(
                id="remote-path-secret-finding",
                rule_id="secret-rule",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Credential",
                evidence=Evidence(
                    file_url=secret_asset.url,
                    file_hash=secret_asset.content_hash,
                    line=1,
                ),
                extracted_value=secret_value,
                value_type="credential",
            ),
        ],
    )
    path_secret_report.compute_summary()
    finalize_report(path_secret_report)
    path_secret_service = _service(
        tmp_path / "path-secret",
        report=path_secret_report,
        kind=AnalysisKind.REMOTE,
    )
    _analysis_id, _analysis_revision, path_secret_refs = _refs(
        path_secret_report,
        AnalysisKind.REMOTE,
    )
    path_handoff = await _handoff(
        path_secret_service, path_secret_report, AnalysisKind.REMOTE,
        finding_refs=(path_secret_refs[0],),
    )
    assert path_handoff.subjects[0].asset_binding.target.normalized_path == f"/reset/{secret_value}/app.js"


async def test_asset_revisions_are_scoped_to_their_analysis_and_asset(
    tmp_path: Path,
) -> None:
    first_report = _report(raw_key="scope-one", kind=AnalysisKind.REMOTE)
    second_report = _report(raw_key="scope-two", kind=AnalysisKind.REMOTE)
    first_handoff = await _handoff(
        _service(
            tmp_path / "scope-one",
            report=first_report,
            kind=AnalysisKind.REMOTE,
        ),
        first_report,
        AnalysisKind.REMOTE,
        finding_refs=(_refs(first_report, AnalysisKind.REMOTE)[2][0],),
    )
    second_handoff = await _handoff(
        _service(
            tmp_path / "scope-two",
            report=second_report,
            kind=AnalysisKind.REMOTE,
        ),
        second_report,
        AnalysisKind.REMOTE,
        finding_refs=(_refs(second_report, AnalysisKind.REMOTE)[2][0],),
    )
    first_binding = first_handoff.subjects[0].asset_binding
    second_binding = second_handoff.subjects[0].asset_binding

    assert first_report.assets[0].content == second_report.assets[0].content
    assert first_binding.entity_revision != second_binding.entity_revision
    assert first_binding.source_revision != second_binding.source_revision
    assert first_binding.transform_revision != second_binding.transform_revision


async def test_audit_outage_blocks_mutation_before_journal_access(tmp_path: Path) -> None:
    report = _report(raw_key="remote-audit", kind=AnalysisKind.REMOTE)
    audit = _ToggleAudit()
    journal_root = tmp_path / "audit"
    service = _service(
        journal_root,
        report=report,
        kind=AnalysisKind.REMOTE,
        audit=audit,
    )

    audit.fail = True
    with pytest.raises(AuditError, match="audit intent"):
        await _handoff(service, report, AnalysisKind.REMOTE)
    assert list(journal_root.glob("*.seal")) == []

    audit.fail = False
    handoff = await _handoff(service, report, AnalysisKind.REMOTE)
    manifest = await service.get_collaboration_manifest(
        handoff.analysis_ref.analysis_id,
        expected_analysis_revision=handoff.analysis_ref.analysis_revision,
    )
    seal_path = next(journal_root.glob("*.seal"))
    sealed_before = seal_path.read_bytes()

    audit.fail = True
    with pytest.raises(AuditError, match="audit intent"):
        await service.append_validation_evidence(
            handoff.analysis_ref.analysis_id,
            observations=(_observation(handoff, ref="audit-blocked-observation"),),
            expected_analysis_revision=handoff.analysis_ref.analysis_revision,
            expected_parent_evidence_revision=manifest.evidence_head.revision,
            idempotency_key="audit-blocked-evidence",
        )
    assert seal_path.read_bytes() == sealed_before


async def test_full_evidence_feedback_overlay_loop_is_revision_pinned(tmp_path: Path) -> None:
    report = _report(raw_key="remote-job", kind=AnalysisKind.REMOTE)
    original = report.model_dump(mode="json")
    service = _service(tmp_path, report=report, kind=AnalysisKind.REMOTE)
    analysis_id, analysis_revision, _finding_refs = _refs(report, AnalysisKind.REMOTE)
    handoff = await _handoff(service, report, AnalysisKind.REMOTE)
    manifest = await service.get_collaboration_manifest(
        analysis_id,
        expected_analysis_revision=analysis_revision,
    )

    appended = await service.append_validation_evidence(
        analysis_id,
        observations=(
            _observation(handoff, ref="external-observation-1", subject_index=0),
            _observation(handoff, ref="external-observation-2", subject_index=1),
        ),
        expected_analysis_revision=analysis_revision,
        expected_parent_evidence_revision=manifest.evidence_head.revision,
        idempotency_key="evidence-idempotency-key",
    )
    first_page = await service.query_validation_evidence(
        analysis_id,
        expected_analysis_revision=analysis_revision,
        evidence_revision=appended.current_head.revision,
        limit=1,
    )
    assert first_page.returned == 1
    assert first_page.total == 2
    assert first_page.truncated is True
    assert first_page.next_cursor is not None
    second_page = await service.query_validation_evidence(
        analysis_id,
        expected_analysis_revision=analysis_revision,
        evidence_revision=appended.current_head.revision,
        limit=1,
        cursor=first_page.next_cursor,
    )
    assert second_page.returned == 1
    assert {
        first_page.events[0].event_id,
        second_page.events[0].event_id,
    } == {event.event_id for event in appended.events}
    assert all(event.assurance == "caller_asserted_unverified" for event in appended.events)
    assert all(event.comparison_state == "comparison_unavailable" for event in appended.events)
    assert all(
        event.producer_observation_ref.startswith("collab-producer-")
        and event.request_revision is not None
        and event.request_revision.startswith("collab-request-")
        and event.response_revision is not None
        and event.response_revision.startswith("collab-response-")
        for event in appended.events
    )
    assert "external-observation-" not in str(appended.model_dump(mode="json"))
    assert "external-request-rev-1" not in str(appended.model_dump(mode="json"))
    assert "external-response-rev-1" not in str(appended.model_dump(mode="json"))

    first_feedback = await service.append_feedback_assessment(
        analysis_id,
        assessment=FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(appended.events[0].event_id,),
            assessment=FeedbackAssessment.SUPPORTS,
            reason_codes=(FeedbackReasonCode.OBSERVATION_PRESENT,),
        ),
        expected_analysis_revision=analysis_revision,
        expected_parent_evidence_revision=appended.current_head.revision,
        idempotency_key="feedback-idempotency-key-1",
    )
    second_feedback = await service.append_feedback_assessment(
        analysis_id,
        assessment=FeedbackAssessmentInput(
            handoff_id=handoff.handoff_id,
            subject_refs=(handoff.subjects[0].finding_ref,),
            cited_evidence_refs=(appended.events[0].event_id,),
            assessment=FeedbackAssessment.REFUTES,
            reason_codes=(FeedbackReasonCode.METADATA_INCONSISTENT,),
            supersedes=(first_feedback.event.feedback_id,),
        ),
        expected_analysis_revision=analysis_revision,
        expected_parent_evidence_revision=first_feedback.current_head.revision,
        idempotency_key="feedback-idempotency-key-2",
    )
    active = await service.get_feedback_overlay(
        analysis_id,
        expected_analysis_revision=analysis_revision,
        evidence_revision=second_feedback.current_head.revision,
    )
    history = await service.get_feedback_overlay(
        analysis_id,
        expected_analysis_revision=analysis_revision,
        evidence_revision=second_feedback.current_head.revision,
        include_superseded=True,
    )

    assert active.events == (second_feedback.event,)
    assert history.events == (first_feedback.event, second_feedback.event)
    assert report.model_dump(mode="json") == original
    final_manifest = await service.get_collaboration_manifest(
        analysis_id,
        expected_analysis_revision=analysis_revision,
    )
    assert final_manifest.evidence_event_count == 2
    assert final_manifest.feedback_event_count == 2
    assert final_manifest.evidence_head == second_feedback.current_head


async def test_report_binding_and_journal_error_boundaries_fail_closed(
    tmp_path: Path,
) -> None:
    report = _report(raw_key="remote-job", kind=AnalysisKind.REMOTE)
    analysis_id, revision, _finding_refs = _refs(report, AnalysisKind.REMOTE)
    mismatched = _service(
        tmp_path / "mismatched",
        report=report,
        kind=AnalysisKind.REMOTE,
        bound_report_id="different-report",
    )
    with pytest.raises(CollaborationServiceUnavailable, match="resource unavailable"):
        await mismatched.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision=revision,
        )

    audit = RecordingAuditSink()
    journal_root = tmp_path / "journal"
    service = _service(
        journal_root,
        report=report,
        kind=AnalysisKind.REMOTE,
        audit=audit,
    )
    with pytest.raises(CollaborationServiceUnavailable, match="resource unavailable"):
        await service.create_validation_handoff(
            analysis_id,
            finding_refs=(_finding_refs[0],),
            observation_requirements=(ObservationKind.RESPONSE_METADATA,),
            expected_analysis_revision=revision,
            ttl_seconds=300,
            idempotency_key="short",
        )
    assert [event.outcome for event in audit.events[-2:]] == [
        "write_intent",
        "denied",
    ]
    assert audit.events[-2].input_digest == audit.events[-1].input_digest

    handoff = await _handoff(service, report, AnalysisKind.REMOTE)
    manifest = await service.get_collaboration_manifest(
        analysis_id,
        expected_analysis_revision=revision,
    )
    first = await service.append_validation_evidence(
        analysis_id,
        observations=(_observation(handoff, ref="observation-1"),),
        expected_analysis_revision=revision,
        expected_parent_evidence_revision=manifest.evidence_head.revision,
        idempotency_key="evidence-conflict-key",
    )

    with pytest.raises(RevisionConflict, match="evidence revision is stale"):
        await service.append_validation_evidence(
            analysis_id,
            observations=(_observation(handoff, ref="observation-2"),),
            expected_analysis_revision=revision,
            expected_parent_evidence_revision=manifest.evidence_head.revision,
            idempotency_key="stale-parent-key",
        )
    with pytest.raises(CollaborationServiceUnavailable, match="resource unavailable"):
        await service.append_validation_evidence(
            analysis_id,
            observations=(_observation(handoff, ref="observation-3"),),
            expected_analysis_revision=revision,
            expected_parent_evidence_revision=first.previous_head.revision,
            idempotency_key="evidence-conflict-key",
        )

    seal_path = next(journal_root.glob("*.seal"))
    seal_path.write_bytes(b"tampered collaboration journal")
    with pytest.raises(CollaborationServiceUnavailable, match="resource unavailable"):
        await service.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision=revision,
        )
    assert audit.events[-1].tool == "get_collaboration_manifest"
    assert audit.events[-1].outcome == "denied"


async def test_separate_grant_revision_and_hmac_cursor_boundaries(tmp_path: Path) -> None:
    report = _report(raw_key="remote-job", kind=AnalysisKind.REMOTE)
    passive = PrivilegedGrant(
        principal_id="alice",
        tier=GrantTier.PASSIVE,
        analysis_ids=(report.job_id,),
        permitted_tools=TOOLS,
        expiry_epoch_seconds=1000,
        nonce="passive-grant",
        policy_revision="policy-rev-1",
    )
    with pytest.raises(ValueError, match="collaboration-privileged"):
        _service(
            tmp_path,
            report=report,
            kind=AnalysisKind.REMOTE,
            grant=passive,
        )

    audit = RecordingAuditSink()
    service = _service(
        tmp_path,
        report=report,
        kind=AnalysisKind.REMOTE,
        audit=audit,
    )
    analysis_id, revision, _refs_value = _refs(report, AnalysisKind.REMOTE)
    with pytest.raises(RevisionConflict):
        await service.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision="stale-analysis-revision",
        )
    with pytest.raises(RevisionConflict):
        await service.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision="stale-\uac80\uc0c9",
        )
    handoff = await _handoff(service, report, AnalysisKind.REMOTE)
    manifest = await service.get_collaboration_manifest(
        analysis_id,
        expected_analysis_revision=revision,
    )
    appended = await service.append_validation_evidence(
        analysis_id,
        observations=(
            _observation(handoff, ref="external-observation-1"),
            _observation(handoff, ref="external-observation-2"),
        ),
        expected_analysis_revision=revision,
        expected_parent_evidence_revision=manifest.evidence_head.revision,
        idempotency_key="evidence-cursor-key",
    )
    page = await service.query_validation_evidence(
        analysis_id,
        expected_analysis_revision=revision,
        evidence_revision=appended.current_head.revision,
        limit=1,
    )
    assert page.next_cursor is not None
    tampered = page.next_cursor[:-1] + (
        "A" if page.next_cursor[-1] != "A" else "B"
    )
    with pytest.raises(CollaborationServiceUnavailable):
        await service.query_validation_evidence(
            analysis_id,
            expected_analysis_revision=revision,
            evidence_revision=appended.current_head.revision,
            limit=1,
            cursor=tampered,
        )
    assert audit.events[-1].tool == "query_validation_evidence"
    assert audit.events[-1].outcome == "denied"
    with pytest.raises(CollaborationServiceUnavailable):
        await service.query_validation_evidence(
            analysis_id,
            expected_analysis_revision=revision,
            evidence_revision=appended.current_head.revision,
            limit=2,
            cursor=page.next_cursor,
        )


async def test_wrong_tool_expiry_and_cross_principal_all_fail_closed(tmp_path: Path) -> None:
    report = _report(raw_key="remote-job", kind=AnalysisKind.REMOTE)
    analysis_id, revision, _refs_value = _refs(report, AnalysisKind.REMOTE)
    base = PrivilegedGrant(
        principal_id="alice",
        tier=GrantTier.COLLABORATION,
        analysis_ids=(report.job_id,),
        permitted_tools=("get_collaboration_manifest",),
        expiry_epoch_seconds=1000,
        nonce="restricted-grant",
        policy_revision="policy-rev-1",
    )
    restricted = _service(
        tmp_path / "restricted",
        report=report,
        kind=AnalysisKind.REMOTE,
        grant=base,
    )
    with pytest.raises(CollaborationServiceUnavailable):
        await _handoff(restricted, report, AnalysisKind.REMOTE)

    expired = _service(
        tmp_path / "expired",
        report=report,
        kind=AnalysisKind.REMOTE,
        grant=base.model_copy(update={"expiry_epoch_seconds": 100}),
        now=100,
    )
    with pytest.raises(CollaborationServiceUnavailable):
        await expired.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision=revision,
        )

    wrong_principal = _service(
        tmp_path / "principal",
        report=report,
        kind=AnalysisKind.REMOTE,
        grant=base.model_copy(update={"principal_id": "mallory"}),
        owner="alice",
    )
    with pytest.raises(CollaborationServiceUnavailable):
        await wrong_principal.get_collaboration_manifest(
            analysis_id,
            expected_analysis_revision=revision,
        )
