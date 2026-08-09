"""Source-disclosure wiring through PassiveMCPService + the JobArtifactGateway (sub-increment 2e-ii-b).

Proves the served loop end to end: ``get_finding_context`` mints a server-issued anchor, that anchor
round-trips into ``plan_source_disclosure`` (analysis binding intact), ``get_source_slice`` returns a
credential-redacted slice with the budget committed, and ``cancel`` is idempotent. Also proves the
unprovisioned service degrades safely and the real content-addressed gateway follows the recipe.
"""

from __future__ import annotations

import hashlib
import json
from urllib.parse import quote_plus, unquote_plus

import pytest

from bundleInspector.mcp_server.contract.analysis import AnalysisKind, FindingComponent
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.artifact_provider import JobArtifactGateway
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.server import create_privileged_server
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
    RecordingAuditSink,
)
from bundleInspector.mcp_server.privileged.source_slice import SourceSliceEngine
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.redaction import REDACTED
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.artifact_store import ArtifactStore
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
from tests.mcp_chaining.wire_helpers import success_data

KEY = b"k" * 32
ANCHOR_KEY = b"anchor-signing-key-that-is-32bytes!!"
RAW_KEY = "job-1"
PRINCIPAL = "alice"
ORIGINAL_HASH = "orig-content-hash"
SECRET = "supersecretvalue123"

_TOOLS = (
    "get_finding_context",
    "plan_source_disclosure",
    "get_source_slice",
    "cancel_source_disclosure_plan",
)


def _content() -> bytes:
    lines = []
    for i in range(1, 61):
        if i == 10:
            lines.append(f"const KEY = '{SECRET}'  // detected here")
        else:
            lines.append(f"const v{i:02d} = compute({i}) + padding_padding_padding")
    return ("\n".join(lines) + "\n").encode("utf-8")


CONTENT = _content()
CONTENT_HASH = hashlib.sha256(CONTENT).hexdigest()


def _report() -> Report:
    evidence = Evidence(file_url="https://ex.com/a.js", file_hash=ORIGINAL_HASH, line=10)
    findings = [
        Finding(
            id="finding-ep", rule_id="ep", category=Category.ENDPOINT, severity=Severity.HIGH,
            confidence=Confidence.HIGH, title="endpoint", evidence=evidence, extracted_value="/api/x",
            risk_score=0.5, risk_tier=RiskTier.P1,
        ),
        Finding(
            id="finding-sec", rule_id="sec", category=Category.SECRET, severity=Severity.CRITICAL,
            confidence=Confidence.HIGH, title="leaked key",
            evidence=Evidence(file_url="https://ex.com/a.js", file_hash=ORIGINAL_HASH, line=10),
            extracted_value=SECRET, masked_value="[MASKED]",
        ),
    ]
    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=findings)
    report.compute_summary()
    return report


class _Loader:
    def __init__(self) -> None:
        self._report = _report()

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self._report if principal_id == PRINCIPAL and raw_key == RAW_KEY else None


class _FakeGateway:
    """A gateway keyed by a single known asset; mirrors JobArtifactGateway's dual role."""

    def __init__(self, *, resolvable: bool = True) -> None:
        self._resolvable = resolvable

    async def resolve_slice_hash(self, raw_key: str, original_hash: str) -> str | None:
        if not self._resolvable or raw_key != RAW_KEY or original_hash != ORIGINAL_HASH:
            return None
        return CONTENT_HASH

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return CONTENT if content_hash == CONTENT_HASH else None


def _projector() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(KEY)


def _service(
    *,
    provisioned: bool = True,
    resolvable: bool = True,
    audit: RecordingAuditSink | None = None,
) -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id=PRINCIPAL, tier=GrantTier.PASSIVE, analysis_ids=(RAW_KEY,),
        permitted_tools=_TOOLS, expiry_epoch_seconds=10**12, nonce="n", policy_revision="p",
    )
    kwargs = {}
    if provisioned:
        gateway = _FakeGateway(resolvable=resolvable)
        kwargs = {
            "slice_engine": SourceSliceEngine(
                signing_key=ANCHOR_KEY,
                principal_id=PRINCIPAL,
                policy_revision="p",
                provider=gateway,
                ledger=SourceDisclosureLedger(),
            ),
            "slice_resolver": gateway,
        }
    return PassiveMCPService(
        grant=grant, projector=_projector(), loader=_Loader(),
        bindings=(PassiveAnalysisBinding(raw_key=RAW_KEY, analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1000, audit=audit, **kwargs,
    )


def _ids() -> tuple[str, str]:
    projector = _projector()
    return projector.analysis_id(RAW_KEY), projector.finding_id("finding-ep", RAW_KEY)


def _source_link(context):
    for link in context.links:
        if link.component is FindingComponent.SOURCE_SLICE:
            return link
    raise AssertionError("no source_slice link")


@pytest.mark.parametrize(
    ("engine_principal", "engine_policy"),
    [("other-principal", "p"), (PRINCIPAL, "other-policy")],
)
def test_service_rejects_slice_engine_bound_to_a_different_grant(
    engine_principal: str,
    engine_policy: str,
) -> None:
    grant = PrivilegedGrant(
        principal_id=PRINCIPAL,
        tier=GrantTier.PASSIVE,
        analysis_ids=(RAW_KEY,),
        permitted_tools=_TOOLS,
        expiry_epoch_seconds=10**12,
        nonce="n",
        policy_revision="p",
    )
    gateway = _FakeGateway()
    engine = SourceSliceEngine(
        signing_key=ANCHOR_KEY,
        principal_id=engine_principal,
        policy_revision=engine_policy,
        provider=gateway,
        ledger=SourceDisclosureLedger(),
    )
    with pytest.raises(ValueError, match="bound to the passive grant"):
        PassiveMCPService(
            grant=grant,
            projector=_projector(),
            loader=_Loader(),
            bindings=(
                PassiveAnalysisBinding(
                    raw_key=RAW_KEY,
                    analysis_kind=AnalysisKind.LOCAL,
                ),
            ),
            clock=lambda: 1000,
            slice_engine=engine,
            slice_resolver=gateway,
        )


# --- served loop: anchor -> plan -> slice -> cancel ---------------------------------------------


async def test_finding_context_mints_a_source_anchor() -> None:
    service = _service()
    analysis_id, finding_id = _ids()
    context = await service.get_finding_context(analysis_id, finding_id)
    link = _source_link(context)
    assert link.state is AvailabilityState.AVAILABLE
    assert link.anchor is not None and len(link.anchor) > 0


async def test_anchor_round_trips_through_plan_slice_cancel() -> None:
    service = _service()
    analysis_id, finding_id = _ids()
    expected_ref = _projector().analysis_ref(
        _report(), analysis_kind=AnalysisKind.LOCAL, raw_analysis_key=RAW_KEY
    )
    context = await service.get_finding_context(analysis_id, finding_id)
    anchor = _source_link(context).anchor
    assert anchor is not None

    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=1, after=1),),
        idempotency_key="plan-1",
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert plan.items, "the anchor must reserve a span"
    assert plan.analysis_revision == expected_ref.analysis_revision
    assert plan.projection_revision == expected_ref.projection_revision
    assert plan.source_revision
    item = plan.items[0]

    slice_ = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=item.item_id,
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert SECRET not in slice_.text  # credential redacted (VAL-039)
    assert "const" in slice_.text  # surrounding structure retained
    assert slice_.byte_length == item.byte_length
    assert slice_.disclosure_committed_bytes == slice_.byte_length
    assert slice_.analysis_revision == plan.analysis_revision
    assert slice_.projection_revision == plan.projection_revision
    assert slice_.source_revision == plan.source_revision

    cancel = await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        idempotency_key="cancel-1",
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert cancel.retained_committed_bytes == slice_.byte_length
    assert cancel.released_uncommitted_bytes == 0
    # Idempotent replay returns the identical terminal result.
    again = await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        idempotency_key="cancel-1",
        expected_analysis_revision=expected_ref.analysis_revision,
    )
    assert again == cancel


@pytest.mark.parametrize(
    ("raw_secret", "expected_content_bytes", "expected_target_bytes", "expected_remaining"),
    [
        pytest.param(
            "A9z! Q7p# L2m$ X8v%",
            692,
            47,
            22,
            id="percent-plus",
        ),
        pytest.param(
            "Alpha Beta Credential 123",
            696,
            45,
            24,
            id="pure-plus",
        ),
    ],
)
async def test_scanner_form_encoded_secret_is_redacted_through_real_service_and_fastmcp_wire(
    monkeypatch: pytest.MonkeyPatch,
    raw_secret: str,
    expected_content_bytes: int,
    expected_target_bytes: int,
    expected_remaining: int,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    encoded_secret = quote_plus(raw_secret, safe="")
    target_line = f'fetch("/api/x"); // {encoded_secret}'
    source = (
        f"const password = {raw_secret!r};\n"
        f"/*{'x' * 600}*/\n"
        f"{target_line}"
    )
    content = source.encode("utf-8")
    parsed = parse_js(source)
    assert parsed.success
    context = AnalysisContext(
        file_url="https://ex.com/a.js",
        file_hash=ORIGINAL_HASH,
        source_content=source,
    )
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    rule_engine = RuleEngine()
    rule_engine.register_defaults()
    findings = rule_engine.analyze(ir, context)
    secret_finding = next(
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.extracted_value == raw_secret
    )
    endpoint_finding = next(
        finding
        for finding in findings
        if finding.category is Category.ENDPOINT
        and finding.extracted_value == "/api/x"
        and finding.evidence.line == 3
    )
    assert secret_finding.value_type == "generic_secret"

    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=list(findings))
    report.compute_summary()
    replacements = _projector().replacements(report)
    assert raw_secret in replacements._patterns
    assert encoded_secret not in replacements._patterns

    monkeypatch.setitem(globals(), "CONTENT", content)
    monkeypatch.setitem(
        globals(),
        "CONTENT_HASH",
        hashlib.sha256(content).hexdigest(),
    )
    service = _service()
    loader = service._loader
    assert isinstance(loader, _Loader)
    loader._report = report
    projector = _projector()
    analysis_id = projector.analysis_id(RAW_KEY)
    finding_id = projector.finding_id(endpoint_finding.id, RAW_KEY)
    target_bytes = len(target_line.encode("utf-8"))
    assert (len(content), target_bytes) == (
        expected_content_bytes,
        expected_target_bytes,
    )

    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        served_context = success_data(
            await client.call_tool(
                "get_finding_context",
                {"analysis_id": analysis_id, "finding_id": finding_id},
            )
        )
        anchor = next(
            link["anchor"]
            for link in served_context["links"]
            if link["component"] == "source_slice"
        )
        assert anchor
        plan = success_data(
            await client.call_tool(
                "plan_source_disclosure",
                {
                    "analysis_id": analysis_id,
                    "candidates": [
                        {
                            "slice_anchor_id": anchor,
                            "before": 0,
                            "after": 0,
                            "max_utf8_bytes": target_bytes,
                            "purpose_code": "encoded-redaction",
                        }
                    ],
                    "idempotency_key": "encoded-redaction-plan",
                },
            )
        )
        assert len(plan["items"]) == 1
        item = plan["items"][0]
        source_slice = success_data(
            await client.call_tool(
                "get_source_slice",
                {
                    "analysis_id": analysis_id,
                    "disclosure_plan_id": plan["plan_id"],
                    "item_id": item["item_id"],
                },
            )
        )

    assert source_slice["text"].startswith('fetch("/api/x"); // ')
    assert REDACTED in source_slice["text"]
    assert raw_secret not in unquote_plus(
        source_slice["text"],
        errors="strict",
    )
    assert encoded_secret not in source_slice["text"]
    assert source_slice["redacted"] is True
    assert source_slice["truncated"] is False
    assert (
        source_slice["byte_start"],
        source_slice["byte_end"],
        source_slice["byte_length"],
    ) == (len(content) - target_bytes, len(content), target_bytes)
    assert source_slice["disclosure_committed_bytes"] == expected_target_bytes
    assert source_slice["disclosure_remaining_bytes"] == expected_remaining
    serialized = json.dumps(source_slice, sort_keys=True)
    assert raw_secret not in serialized
    assert encoded_secret not in serialized


async def test_scanner_js_hex_escape_secret_is_redacted_through_real_service_and_fastmcp_wire(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    raw_secret = "AlphaCredential123"
    escaped_secret = "".join(
        f"\\x{ord(character):02x}"
        for character in raw_secret
    )
    target_line = f'const z="{escaped_secret}"; fetch("/api/x");'
    source = f"{target_line}\n/*{'x' * 1_200}*/"
    content = source.encode("utf-8")
    parsed = parse_js(source)
    assert parsed.success
    context = AnalysisContext(
        file_url="https://ex.com/a.js",
        file_hash=ORIGINAL_HASH,
        source_content=source,
    )
    ir = build_ir(parsed.ast, context.file_url, context.file_hash)
    rule_engine = RuleEngine()
    rule_engine.register_defaults()
    findings = rule_engine.analyze(ir, context)
    secret_finding = next(
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.extracted_value == raw_secret
    )
    endpoint_finding = next(
        finding
        for finding in findings
        if finding.category is Category.ENDPOINT
        and finding.extracted_value == "/api/x"
        and finding.evidence.line == 1
    )
    assert escaped_secret in secret_finding.evidence.snippet

    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=list(findings))
    report.compute_summary()
    replacements = _projector().replacements(report)
    assert raw_secret in replacements._patterns
    assert escaped_secret not in replacements._patterns

    monkeypatch.setitem(globals(), "CONTENT", content)
    monkeypatch.setitem(
        globals(),
        "CONTENT_HASH",
        hashlib.sha256(content).hexdigest(),
    )
    service = _service()
    loader = service._loader
    assert isinstance(loader, _Loader)
    loader._report = report
    projector = _projector()
    analysis_id = projector.analysis_id(RAW_KEY)
    finding_id = projector.finding_id(endpoint_finding.id, RAW_KEY)
    target_bytes = len(target_line.encode("utf-8")) + 1
    assert (len(content), target_bytes) == (1_305, 101)

    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        served_context = success_data(
            await client.call_tool(
                "get_finding_context",
                {"analysis_id": analysis_id, "finding_id": finding_id},
            )
        )
        anchor = next(
            link["anchor"]
            for link in served_context["links"]
            if link["component"] == "source_slice"
        )
        assert anchor
        plan = success_data(
            await client.call_tool(
                "plan_source_disclosure",
                {
                    "analysis_id": analysis_id,
                    "candidates": [
                        {
                            "slice_anchor_id": anchor,
                            "before": 0,
                            "after": 0,
                            "max_utf8_bytes": target_bytes,
                            "purpose_code": "js-escape-redaction",
                        }
                    ],
                    "idempotency_key": "js-escape-redaction-plan",
                },
            )
        )
        assert len(plan["items"]) == 1
        item = plan["items"][0]
        assert (
            item["byte_start"],
            item["byte_end"],
            item["byte_length"],
        ) == (0, 101, 101)
        source_slice = success_data(
            await client.call_tool(
                "get_source_slice",
                {
                    "analysis_id": analysis_id,
                    "disclosure_plan_id": plan["plan_id"],
                    "item_id": item["item_id"],
                },
            )
        )

    assert REDACTED in source_slice["text"]
    assert raw_secret not in source_slice["text"]
    assert escaped_secret not in source_slice["text"]
    assert source_slice["redacted"] is True
    assert source_slice["truncated"] is False
    assert (
        source_slice["byte_start"],
        source_slice["byte_end"],
        source_slice["byte_length"],
    ) == (0, 101, 101)
    assert source_slice["disclosure_committed_bytes"] == 101
    assert source_slice["disclosure_remaining_bytes"] == 29
    serialized = json.dumps(source_slice, sort_keys=True)
    assert raw_secret not in serialized
    assert escaped_secret not in serialized


async def test_cancel_idempotency_key_binds_terminal_replay_and_audit_digest() -> None:
    audit = RecordingAuditSink()
    service = _service(audit=audit)
    analysis_id, finding_id = _ids()
    anchor = _source_link(await service.get_finding_context(analysis_id, finding_id)).anchor
    assert anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
        idempotency_key="cancel-plan",
    )

    first = await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        idempotency_key="cancel-replay-key",
    )
    replay = await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        idempotency_key="cancel-replay-key",
    )
    assert replay == first
    with pytest.raises(PassiveResourceUnavailable):
        await service.cancel_source_disclosure_plan(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            idempotency_key="changed-cancel-key",
        )

    cancel_reads = [
        event
        for event in audit.events
        if event.tool == "cancel_source_disclosure_plan" and event.outcome == "read"
    ]
    assert len(cancel_reads) == 2
    assert cancel_reads[0].input_digest == cancel_reads[1].input_digest
    privacy_safe_key_digest = service._digest(
        {"idempotency_key": "cancel-replay-key"}
    )
    assert cancel_reads[0].input_digest == service._digest(
        {
            "tool": "cancel_source_disclosure_plan",
            "input": {
                "analysis_id": analysis_id,
                "plan_id": plan.plan_id,
                "idempotency_key_digest": privacy_safe_key_digest,
            },
        }
    )
    serialized = str([event.model_dump(mode="json") for event in audit.events])
    assert "cancel-replay-key" not in serialized
    assert "changed-cancel-key" not in serialized


async def test_report_drift_invalidates_an_existing_source_anchor_and_plan() -> None:
    service = _service()
    analysis_id, finding_id = _ids()
    anchor = _source_link(await service.get_finding_context(analysis_id, finding_id)).anchor
    assert anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),),
        idempotency_key="before-drift",
    )
    loader = service._loader
    assert isinstance(loader, _Loader)
    loader._report.findings[0].title = "materially changed after plan"

    with pytest.raises(PassiveResourceUnavailable):
        await service.get_source_slice(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            item_id=plan.items[0].item_id,
        )
    with pytest.raises(PassiveResourceUnavailable):
        await service.cancel_source_disclosure_plan(
            analysis_id,
            disclosure_plan_id=plan.plan_id,
            idempotency_key="after-drift",
        )


async def test_plan_is_indistinguishably_unavailable_for_a_foreign_anchor() -> None:
    service = _service()
    analysis_id, _finding_id = _ids()
    # An anchor minted by a different engine key cannot resolve here.
    foreign_engine = SourceSliceEngine(
        signing_key=b"z" * 32,
        principal_id=PRINCIPAL,
        policy_revision="p",
        provider=_FakeGateway(),
        ledger=SourceDisclosureLedger(),
    )
    foreign = foreign_engine.issue_anchor(
        analysis_id=analysis_id, content_hash=CONTENT_HASH, line=10, finding_id="priv-finding-x"
    )
    with pytest.raises(PassiveResourceUnavailable):
        await service.plan_source_disclosure(
            analysis_id,
            candidates=(DisclosureCandidate(slice_anchor_id=foreign),),
            idempotency_key="k",
        )


async def test_plan_rejects_out_of_range_candidate_count() -> None:
    service = _service()
    analysis_id, finding_id = _ids()
    anchor = _source_link(await service.get_finding_context(analysis_id, finding_id)).anchor
    assert anchor is not None
    too_many = tuple(DisclosureCandidate(slice_anchor_id=anchor) for _ in range(21))
    with pytest.raises(PassiveResourceUnavailable):
        await service.plan_source_disclosure(analysis_id, candidates=too_many, idempotency_key="k")


async def test_plan_duplicate_anchor_is_indistinguishably_unavailable() -> None:
    service = _service()
    analysis_id, finding_id = _ids()
    anchor = _source_link(await service.get_finding_context(analysis_id, finding_id)).anchor
    assert anchor is not None
    with pytest.raises(PassiveResourceUnavailable):
        await service.plan_source_disclosure(
            analysis_id,
            candidates=(
                DisclosureCandidate(slice_anchor_id=anchor, before=0, after=0),
                DisclosureCandidate(slice_anchor_id=anchor, before=1, after=1),
            ),
            idempotency_key="duplicate-anchor",
        )


async def test_plan_purpose_is_idempotency_and_privacy_safe_audit_bound() -> None:
    audit = RecordingAuditSink()
    service = _service(audit=audit)
    analysis_id, finding_id = _ids()
    anchor = _source_link(await service.get_finding_context(analysis_id, finding_id)).anchor
    assert anchor is not None
    candidate = DisclosureCandidate(
        slice_anchor_id=anchor,
        before=0,
        after=0,
        purpose_code="review-a",
    )
    first = await service.plan_source_disclosure(
        analysis_id,
        candidates=(candidate,),
        idempotency_key="purpose-key",
    )
    replay = await service.plan_source_disclosure(
        analysis_id,
        candidates=(candidate,),
        idempotency_key="purpose-key",
    )
    assert replay == first
    plan_reads = [
        event
        for event in audit.events
        if event.tool == "plan_source_disclosure" and event.outcome == "read"
    ]
    assert len(plan_reads) == 2
    assert plan_reads[0].input_digest == plan_reads[1].input_digest

    with pytest.raises(PassiveResourceUnavailable):
        await service.plan_source_disclosure(
            analysis_id,
            candidates=(
                candidate.model_copy(update={"purpose_code": "review-b"}),
            ),
            idempotency_key="purpose-key",
        )

    await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=first.plan_id,
        idempotency_key="cancel-purpose-a",
    )
    await service.plan_source_disclosure(
        analysis_id,
        candidates=(
            candidate.model_copy(update={"purpose_code": "review-b"}),
        ),
        idempotency_key="purpose-key-b",
    )
    plan_reads = [
        event
        for event in audit.events
        if event.tool == "plan_source_disclosure" and event.outcome == "read"
    ]
    assert plan_reads[-1].input_digest != plan_reads[0].input_digest
    serialized_events = str([event.model_dump(mode="json") for event in audit.events])
    assert anchor not in serialized_events
    assert "review-a" not in serialized_events
    assert "review-b" not in serialized_events


# --- degraded modes -----------------------------------------------------------------------------


async def test_unprovisioned_service_omits_anchor_and_refuses_source_tools() -> None:
    service = _service(provisioned=False)
    analysis_id, finding_id = _ids()
    context = await service.get_finding_context(analysis_id, finding_id)
    link = _source_link(context)
    assert link.state is AvailabilityState.NOT_COLLECTED
    assert link.reason_code == "source_disclosure_not_provisioned"
    assert link.anchor is None
    for coro in (
        service.plan_source_disclosure(
            analysis_id, candidates=(DisclosureCandidate(slice_anchor_id="x"),), idempotency_key="k"
        ),
        service.get_source_slice(analysis_id, disclosure_plan_id="p", item_id="i"),
        service.cancel_source_disclosure_plan(analysis_id, disclosure_plan_id="p", idempotency_key="k"),
    ):
        with pytest.raises(PassiveResourceUnavailable):
            await coro


async def test_unresolvable_artifact_downgrades_the_link() -> None:
    service = _service(resolvable=False)
    analysis_id, finding_id = _ids()
    context = await service.get_finding_context(analysis_id, finding_id)
    link = _source_link(context)
    assert link.state is AvailabilityState.UNAVAILABLE
    assert link.reason_code == "source_artifact_unavailable"
    assert link.anchor is None


async def test_source_tools_deny_an_unauthorized_analysis() -> None:
    service = _service()
    with pytest.raises(PassiveResourceUnavailable):
        await service.plan_source_disclosure(
            "priv-analysis-UNKNOWN000000000000000",
            candidates=(DisclosureCandidate(slice_anchor_id="x"),),
            idempotency_key="k",
        )


async def test_non_ascii_ids_collapse_to_indistinguishable_unavailable() -> None:
    # A non-ASCII opaque id must not reach hmac.compare_digest (which raises TypeError); it collapses
    # to the single PassiveResourceUnavailable like any other malformed id.
    service = _service()
    analysis_id, _finding_id = _ids()
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_finding_context("priv-analysis-é", "priv-finding-abc")
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_finding_context(analysis_id, "priv-finding-é")


# --- real gateway recipe (content-addressed store) ----------------------------------------------


async def test_job_artifact_gateway_follows_the_recipe(tmp_path) -> None:
    store = ArtifactStore(tmp_path / RAW_KEY / "artifacts")
    original = b"var a=1;var b=2;\n"
    beautified = b"var a = 1;\nvar b = 2;\n"
    original_hash, _ = await store.store_js(original, "https://ex.com/a.js")
    normalized_hash, _ = await store.store_js(beautified, "https://ex.com/a.js")
    asset = JSAsset(url="https://ex.com/a.js", content=beautified)
    asset.content_hash = original_hash
    asset.normalized_hash = normalized_hash
    await store.store_asset_meta(asset)

    gateway = JobArtifactGateway(cache_dir=tmp_path, raw_keys=(RAW_KEY,))
    # original hash -> normalized hash -> beautified bytes
    assert await gateway.resolve_slice_hash(RAW_KEY, original_hash) == normalized_hash
    assert await gateway.get_source_bytes(normalized_hash) == beautified
    # unknown asset + unauthorized job both resolve to nothing
    assert await gateway.resolve_slice_hash(RAW_KEY, "f" * 64) is None
    assert await gateway.resolve_slice_hash("other-job", original_hash) is None
    assert await gateway.get_source_bytes("f" * 64) is None
