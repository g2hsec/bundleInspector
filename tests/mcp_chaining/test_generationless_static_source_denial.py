"""Fail-closed source disclosure for generationless static-composed secrets."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

import pytest

from bundleInspector.mcp_server.contract.analysis import (
    AnalysisKind,
    FindingComponent,
    FindingContextLink,
)
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState, ReasonCode
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.server import create_privileged_server
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
)
from bundleInspector.mcp_server.privileged.source_slice import SourceSliceEngine
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import REDACTED
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Finding,
    JSAsset,
    Report,
    SourceRedactionAuthorityV2,
)
from bundleInspector.storage.source_redaction_authority import (
    build_source_redaction_authority,
)
from tests.mcp_chaining.wire_helpers import error_envelope, success_data

_RAW_KEY = "generationless-static-source-job"
_PRINCIPAL = "generationless-static-source-principal"
_POLICY = "generationless-static-source-policy"
_FILE_URL = "https://example.test/static-source.js"
_PROJECTOR_KEY = b"P" * 32
_ANCHOR_KEY = b"A" * 32
_AUTHORITY_KEY = b"K" * 32
_TOOLS = (
    "get_finding_context",
    "plan_source_disclosure",
    "get_source_slice",
)
_GENERIC_SECRET = "AlphaCredential123"


@dataclass(frozen=True, slots=True)
class _ScannedCase:
    program: str
    source: str
    content: bytes
    content_hash: str
    secret: str
    report: Report
    secret_finding_id: str
    endpoint_finding_id: str


class _MutableLoader:
    def __init__(self, report: Report) -> None:
        self.report = report

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        if (raw_key, principal_id) != (_RAW_KEY, _PRINCIPAL):
            return None
        return self.report


class _CountingGateway:
    def __init__(self, case: _ScannedCase) -> None:
        self._case = case
        self.resolve_calls = 0
        self.read_calls = 0

    async def resolve_slice_hash(
        self,
        raw_key: str,
        original_hash: str,
    ) -> str | None:
        self.resolve_calls += 1
        if raw_key != _RAW_KEY or original_hash != self._case.content_hash:
            return None
        return self._case.content_hash

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        self.read_calls += 1
        if content_hash != self._case.content_hash:
            return None
        return self._case.content


@dataclass(frozen=True, slots=True)
class _Harness:
    service: PassiveMCPService
    projector: PrivilegedAnalysisProjector
    loader: _MutableLoader
    gateway: _CountingGateway
    ledger: SourceDisclosureLedger

    @property
    def analysis_id(self) -> str:
        return self.projector.analysis_id(_RAW_KEY)

    def finding_id(self, raw_finding_id: str) -> str:
        return self.projector.finding_id(raw_finding_id, _RAW_KEY)


def _scan_case(program: str, secret: str = _GENERIC_SECRET) -> _ScannedCase:
    source = f"{program}\n/*{'x' * 2_400}*/\n"
    content = source.encode("utf-8")
    content_hash = hashlib.sha256(content).hexdigest()
    parsed = parse_js(source)
    assert parsed.success is True
    assert parsed.partial is False
    assert parsed.ast is not None
    context = AnalysisContext(
        file_url=_FILE_URL,
        file_hash=content_hash,
        source_content=source,
    )
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    engine = RuleEngine()
    engine.register_defaults()
    findings = engine.analyze(ir, context)
    secret_finding = next(
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.extracted_value == secret
    )
    endpoint_finding = next(
        finding
        for finding in findings
        if finding.category is Category.ENDPOINT
        and finding.extracted_value == "/api/x"
    )
    report = Report(
        id="generationless-static-source-report",
        job_id=_RAW_KEY,
        assets=[
            JSAsset(
                id="generationless-static-source-asset",
                url=_FILE_URL,
                content_hash=content_hash,
                normalized_hash=content_hash,
                size=len(content),
                content=content,
                parse_success=True,
            )
        ],
        findings=list(findings),
    )
    report.compute_summary()
    return _ScannedCase(
        program=program,
        source=source,
        content=content,
        content_hash=content_hash,
        secret=secret,
        report=report,
        secret_finding_id=secret_finding.id,
        endpoint_finding_id=endpoint_finding.id,
    )


def _harness(case: _ScannedCase, *, report: Report | None = None) -> _Harness:
    selected_report = report if report is not None else case.report
    loader = _MutableLoader(selected_report)
    gateway = _CountingGateway(case)
    ledger = SourceDisclosureLedger()
    projector = PrivilegedAnalysisProjector(_PROJECTOR_KEY)
    service = PassiveMCPService(
        grant=PrivilegedGrant(
            principal_id=_PRINCIPAL,
            tier=GrantTier.PASSIVE,
            analysis_ids=(_RAW_KEY,),
            permitted_tools=_TOOLS,
            expiry_epoch_seconds=10**12,
            nonce="generationless-static-source-grant",
            policy_revision=_POLICY,
        ),
        projector=projector,
        loader=loader,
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
            policy_revision=_POLICY,
            provider=gateway,
            ledger=ledger,
        ),
        slice_resolver=gateway,
    )
    assert service._generation_loader is None
    return _Harness(
        service=service,
        projector=projector,
        loader=loader,
        gateway=gateway,
        ledger=ledger,
    )


def _finding(report: Report, finding_id: str) -> Finding:
    return next(finding for finding in report.findings if finding.id == finding_id)


async def _source_link(
    harness: _Harness,
    *,
    raw_finding_id: str,
) -> FindingContextLink:
    context = await harness.service.get_finding_context(
        harness.analysis_id,
        harness.finding_id(raw_finding_id),
    )
    return next(
        link
        for link in context.links
        if link.component is FindingComponent.SOURCE_SLICE
    )


def _legacy_compatible_report(
    case: _ScannedCase,
    *,
    static_composed: bool | None,
) -> Report:
    report = case.report.model_copy(deep=True)
    finding = _finding(report, case.secret_finding_id)
    finding.metadata = dict(finding.metadata)
    if static_composed is None:
        finding.metadata.pop("static_composed", None)
    else:
        finding.metadata["static_composed"] = static_composed
    report.source_redaction_authority = None
    return report


_STATIC_COMPOSITION_CASES = (
    (
        "identity",
        'const z="Alpha" + "Credential123"; fetch("/api/x");',
        _GENERIC_SECRET,
    ),
    (
        "escape-identity",
        r'const z="\x41lpha" + "Credential123"; fetch("/api/x");',
        _GENERIC_SECRET,
    ),
    (
        "mixed-template",
        r'const z=`\x41lpha` + "Credential123"; fetch("/api/x");',
        _GENERIC_SECRET,
    ),
    (
        "noncontiguous-comments",
        (
            r'const z="\x41lpha" /* first */ + '
            r'/* second */ `Credential123`; fetch("/api/x");'
        ),
        _GENERIC_SECRET,
    ),
    (
        "reversed-repeated",
        (
            r'const unit="\x41BCD"; '
            r'const assembled="AKIA"+unit+unit+"EFGHIJKL"; fetch("/api/x");'
        ),
        "AKIAABCDABCDEFGHIJKL",
    ),
    (
        "multiline",
        'const z="Alpha" +\n"Credential123"; fetch("/api/x");',
        _GENERIC_SECRET,
    ),
)


@pytest.mark.parametrize(
    ("_name", "program", "secret"),
    _STATIC_COMPOSITION_CASES,
    ids=[case[0] for case in _STATIC_COMPOSITION_CASES],
)
async def test_actual_scanner_static_composition_suppresses_generationless_source_anchor(
    _name: str,
    program: str,
    secret: str,
) -> None:
    case = _scan_case(program, secret)
    secret_finding = _finding(case.report, case.secret_finding_id)
    provenance = secret_finding.metadata["decoded_source_provenance"]
    assert secret_finding.metadata["static_composed"] is True
    assert provenance["source_spans"]
    if _name == "reversed-repeated":
        coordinates = [
            (span["source_start"], span["source_end"])
            for span in provenance["source_spans"]
        ]
        assert coordinates != sorted(coordinates)
        assert len(coordinates) != len(set(coordinates))

    harness = _harness(case)
    link = await _source_link(
        harness,
        raw_finding_id=case.endpoint_finding_id,
    )

    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.reason_code is ReasonCode.SOURCE_ARTIFACT_UNAVAILABLE
    assert link.anchor is None
    assert harness.gateway.resolve_calls == 0
    assert harness.gateway.read_calls == 0
    assert harness.ledger._plans == {}
    assert harness.ledger._committed == {}
    assert harness.ledger._total_bytes == {}


async def test_actual_fastmcp_static_composition_is_unavailable_without_an_anchor() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    case = _scan_case(_STATIC_COMPOSITION_CASES[3][1])
    harness = _harness(case)
    server = create_privileged_server(harness.service)

    async with memory.create_connected_server_and_client_session(server) as client:
        context = success_data(
            await client.call_tool(
                "get_finding_context",
                {
                    "analysis_id": harness.analysis_id,
                    "finding_id": harness.finding_id(case.endpoint_finding_id),
                },
            )
        )
        link = next(
            candidate
            for candidate in context["links"]
            if candidate["component"] == "source_slice"
        )
        denied_plan = error_envelope(
            await client.call_tool(
                "plan_source_disclosure",
                {
                    "analysis_id": harness.analysis_id,
                    "candidates": [
                        {
                            "slice_anchor_id": "unavailable-static-source-anchor",
                            "before": 0,
                            "after": 0,
                            "max_utf8_bytes": len(case.program.encode("utf-8")) + 1,
                            "purpose_code": "generationless-static-source-denial",
                        }
                    ],
                    "idempotency_key": "generationless-static-source-denial",
                },
            )
        )

    assert link["state"] == "unavailable"
    assert link["reason_code"] == "source_artifact_unavailable"
    assert link["anchor"] is None
    assert denied_plan.error.code.value == "RESOURCE_UNAVAILABLE"
    serialized = json.dumps(context, sort_keys=True)
    assert case.program not in serialized
    assert case.secret not in serialized
    assert harness.gateway.resolve_calls == 0
    assert harness.gateway.read_calls == 0
    assert harness.ledger._plans == {}
    assert harness.ledger._committed == {}
    assert harness.ledger._total_bytes == {}


async def test_static_composition_rejects_preissued_anchor_before_plan_reservation() -> None:
    case = _scan_case(_STATIC_COMPOSITION_CASES[1][1])
    initially_supported = _legacy_compatible_report(
        case,
        static_composed=False,
    )
    harness = _harness(case, report=initially_supported)
    link = await _source_link(
        harness,
        raw_finding_id=case.endpoint_finding_id,
    )
    assert link.anchor is not None
    harness.loader.report = case.report
    harness.gateway.read_calls = 0

    with pytest.raises(PassiveResourceUnavailable):
        await harness.service.plan_source_disclosure(
            harness.analysis_id,
            candidates=(
                DisclosureCandidate(
                    slice_anchor_id=link.anchor,
                    before=0,
                    after=0,
                    max_utf8_bytes=len(case.program.encode("utf-8")) + 1,
                    purpose_code="generationless-static-plan-denial",
                ),
            ),
            idempotency_key="generationless-static-plan-denial",
        )

    assert harness.gateway.read_calls == 0
    assert harness.ledger._plans == {}
    assert harness.ledger._committed == {}
    assert harness.ledger._total_bytes == {}


async def test_static_composition_rejects_existing_plan_before_provider_or_commit() -> None:
    case = _scan_case(_STATIC_COMPOSITION_CASES[1][1])
    initially_supported = _legacy_compatible_report(
        case,
        static_composed=False,
    )
    harness = _harness(case, report=initially_supported)
    link = await _source_link(
        harness,
        raw_finding_id=case.endpoint_finding_id,
    )
    assert link.anchor is not None
    plan = await harness.service.plan_source_disclosure(
        harness.analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=link.anchor,
                before=0,
                after=0,
                max_utf8_bytes=len(case.program.encode("utf-8")) + 1,
                purpose_code="generationless-static-get-denial",
            ),
        ),
        idempotency_key="generationless-static-get-denial",
    )
    before = harness.ledger.budget_state(
        _PRINCIPAL,
        case.content_hash,
        now=1_000,
    )
    assert before.committed_bytes == 0
    assert before.charged_bytes == plan.items[0].byte_length
    harness.loader.report = case.report
    read_calls = harness.gateway.read_calls

    with pytest.raises(PassiveResourceUnavailable):
        await harness.service.get_source_slice(
            harness.analysis_id,
            disclosure_plan_id=plan.plan_id,
            item_id=plan.items[0].item_id,
        )

    after = harness.ledger.budget_state(
        _PRINCIPAL,
        case.content_hash,
        now=1_000,
    )
    assert harness.gateway.read_calls == read_calls
    assert after == before
    assert harness.ledger.committed_bytes(_PRINCIPAL, case.content_hash) == 0
    assert len(harness.ledger._plans) == 1


@pytest.mark.parametrize("invalid_flag", (None, 0, 1, "true", [], {}))
async def test_generationless_present_ill_typed_static_flag_fails_closed(
    invalid_flag: object,
) -> None:
    case = _scan_case(
        r'const z="\x41lphaCredential123"; fetch("/api/x");'
    )
    report = case.report.model_copy(deep=True)
    finding = _finding(report, case.secret_finding_id)
    finding.metadata = dict(finding.metadata)
    finding.metadata["static_composed"] = invalid_flag
    harness = _harness(case, report=report)

    link = await _source_link(
        harness,
        raw_finding_id=case.endpoint_finding_id,
    )

    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.reason_code is ReasonCode.SOURCE_ARTIFACT_UNAVAILABLE
    assert link.anchor is None
    assert harness.gateway.resolve_calls == 0
    assert harness.gateway.read_calls == 0


@pytest.mark.parametrize("static_composed", (False, None), ids=("false", "missing"))
async def test_generationless_legacy_single_literal_cooked_secret_remains_supported(
    static_composed: bool | None,
) -> None:
    case = _scan_case(
        r'const z="\x41lphaCredential123"; fetch("/api/x");'
    )
    report = _legacy_compatible_report(
        case,
        static_composed=static_composed,
    )
    harness = _harness(case, report=report)
    link = await _source_link(
        harness,
        raw_finding_id=case.endpoint_finding_id,
    )
    assert link.state is AvailabilityState.AVAILABLE
    assert link.anchor is not None
    plan = await harness.service.plan_source_disclosure(
        harness.analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=link.anchor,
                before=0,
                after=0,
                max_utf8_bytes=len(case.program.encode("utf-8")) + 1,
                purpose_code="generationless-cooked-control",
            ),
        ),
        idempotency_key=f"generationless-cooked-{static_composed}",
    )
    source_slice = await harness.service.get_source_slice(
        harness.analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=plan.items[0].item_id,
    )

    assert REDACTED in source_slice.text
    assert case.secret not in source_slice.text
    assert r"\x41lphaCredential123" not in source_slice.text
    assert source_slice.redacted is True
    assert harness.ledger.committed_bytes(
        _PRINCIPAL,
        case.content_hash,
    ) == source_slice.byte_length


async def test_generationless_v2_authority_is_rejected_without_authenticated_recovery() -> None:
    case = _scan_case(
        r'const z="\x41lphaCredential123"; fetch("/api/x");'
    )
    report = case.report.model_copy(deep=True)
    authority = build_source_redaction_authority(report, _AUTHORITY_KEY)
    assert type(authority) is SourceRedactionAuthorityV2
    report.source_redaction_authority = authority
    harness = _harness(case, report=report)

    link = await _source_link(
        harness,
        raw_finding_id=case.endpoint_finding_id,
    )

    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.reason_code is ReasonCode.SOURCE_ARTIFACT_UNAVAILABLE
    assert link.anchor is None
    assert harness.gateway.resolve_calls == 0
    assert harness.gateway.read_calls == 0
    assert harness.ledger._plans == {}
    assert harness.ledger._committed == {}
    assert harness.ledger._total_bytes == {}
