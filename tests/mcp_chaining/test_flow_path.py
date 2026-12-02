"""get_flow_path projection + service wiring (sub-increment 2f-4).

Projects a taint-flow finding's ordered source->sink path, credential-free (steps re-redacted, only line
coordinates for endpoints), honouring the step-depth budget and direction; a non-flow finding yields the
actionable CONTEXT_UNAVAILABLE.
"""

from __future__ import annotations

import json

import pytest

from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    ContextUnavailable,
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)
from tests.mcp_chaining.wire_helpers import success_data

KEY = b"k" * 32
RAW_KEY = "job-1"
PRINCIPAL = "alice"
FLOW_SECRET = "flowsecretvalue12345"


def _flow(steps: int = 3) -> Finding:
    path = [
        f"source: location.hash captured into userVar (secret {FLOW_SECRET})",
        "propagates through string concatenation",
        "sink: element.innerHTML assignment at line 12",
    ]
    path += [f"extra propagation step {i}" for i in range(steps - 3)]
    return Finding(
        id="finding-flow", rule_id="taint", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="dom xss flow", value_type="taint_flow",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=12),
        extracted_value="location.hash -> innerHTML",
        metadata={
            "flow_path": path,
            "source_kind": "location.hash",
            "source_line": 5,
            "sink": "innerHTML",
            "sink_line": 12,
            "sink_attr": "innerHTML",
            "sink_source": "document.getElementById",
            "confirmed": True,
            "evidence": "confirmed",
        },
    )


def _plain() -> Finding:
    return Finding(
        id="finding-plain", rule_id="r", category=Category.SECRET, severity=Severity.LOW,
        confidence=Confidence.LOW, title="no flow",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=2), extracted_value="x",
    )


def _report(steps: int = 3) -> Report:
    secret = Finding(
        id="sec-1", rule_id="secret", category=Category.SECRET, severity=Severity.CRITICAL,
        confidence=Confidence.HIGH, title="leaked",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=3),
        extracted_value=FLOW_SECRET, masked_value="[MASKED]",
    )
    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=[_flow(steps), _plain(), secret])
    report.compute_summary()
    return report


@pytest.mark.parametrize("case", ["same-asset", "different-asset", "stale", "ambiguous"])
def test_saved_locations_respect_the_single_asset_flow_contract(case: str) -> None:
    from tests.test_reporter.test_semantic_report_contract import _recorded_flow_report

    report = Report.model_validate_json(_recorded_flow_report().model_dump_json())
    finding = report.findings[0]
    finding.metadata["flow_path"] = ["read the value", "display the value"]
    anchors = finding.metadata["flow_locations"]
    if case != "different-asset":
        for key in ("file_url", "file_hash"):
            anchors["source"][key] = anchors["sink"][key]
    if case == "stale":
        anchors["sink"]["column"] += 1
    if case == "ambiguous":
        report.assets.append(report.assets[-1].model_copy(deep=True))
    projector = PrivilegedAnalysisProjector(KEY)
    view = projector.flow_path(report, finding, raw_analysis_key=RAW_KEY)
    manifest = projector.build_manifest(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key=RAW_KEY)
    context = projector.finding_context(report, finding, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key=RAW_KEY)
    feature = next(item for item in manifest.feature_availability if item.feature == "flow_path")
    link = next(item for item in context.links if item.component.value == "flow_path")
    if case == "same-asset":
        assert view is not None and view.source.line == 4 and view.sink.line == 9
        assert view.source.evidence_ref.asset_ref == view.sink.evidence_ref.asset_ref == context.summary.asset_ref
        assert context.summary.asset_ref is not None
        assert feature.state.value == link.state.value == "available"
    else:
        assert view is None
        assert feature.state.value == link.state.value == "unavailable"


class _Loader:
    def __init__(self, report: Report) -> None:
        self._report = report

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self._report if principal_id == PRINCIPAL and raw_key == RAW_KEY else None


def _service(report: Report | None = None) -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id=PRINCIPAL, tier=GrantTier.PASSIVE, analysis_ids=(RAW_KEY,),
        permitted_tools=("get_flow_path",),
        expiry_epoch_seconds=10**12, nonce="n", policy_revision="p",
    )
    return PassiveMCPService(
        grant=grant, projector=PrivilegedAnalysisProjector(KEY), loader=_Loader(report or _report()),
        bindings=(PassiveAnalysisBinding(raw_key=RAW_KEY, analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1000,
    )


def _pj() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(KEY)


# --- projection --------------------------------------------------------------------------------


def test_flow_path_orders_steps_and_preserves_original_text() -> None:
    projector = _pj()
    report = _report()
    view = projector.flow_path(report, report.findings[0], raw_analysis_key=RAW_KEY)
    assert view is not None
    assert view.state == "confirmed" and view.direction == "forward"
    assert view.source.kind == "location.hash" and view.source.line == 5
    assert view.sink.kind == "innerHTML" and view.sink.line == 12
    assert [step.order for step in view.steps] == [0, 1, 2]
    assert FLOW_SECRET in json.dumps(view.model_dump(mode="json"))


def test_flow_path_direction_reverses_steps() -> None:
    projector = _pj()
    report = _report()
    forward = projector.flow_path(report, report.findings[0], raw_analysis_key=RAW_KEY, direction="forward")
    backward = projector.flow_path(report, report.findings[0], raw_analysis_key=RAW_KEY, direction="backward")
    assert forward is not None and backward is not None
    assert backward.direction == "backward"
    assert [s.description for s in backward.steps] == [s.description for s in reversed(forward.steps)]


def test_flow_path_depth_budget_truncates() -> None:
    projector = _pj()
    report = _report(steps=10)
    view = projector.flow_path(report, report.findings[0], raw_analysis_key=RAW_KEY, max_steps=3)
    assert view is not None
    assert view.step_count == 3 and view.truncated is True


def test_non_flow_finding_returns_none() -> None:
    projector = _pj()
    report = _report()
    plain = next(f for f in report.findings if f.id == "finding-plain")
    assert projector.flow_path(report, plain, raw_analysis_key=RAW_KEY) is None


@pytest.mark.parametrize(
    "raw_path",
    [
        None,
        [],
        "",
        "source -> sink",
        [None, 1, {"step": "sink"}],
        ["", "   "],
    ],
)
def test_taint_type_without_nonempty_string_steps_is_unavailable(raw_path: object) -> None:
    projector = _pj()
    report = _report()
    finding = report.findings[0]
    if raw_path is None:
        finding.metadata.pop("flow_path", None)
    else:
        finding.metadata["flow_path"] = raw_path

    manifest = projector.build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    )
    context = projector.finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
    )

    availability = {
        feature.feature: feature.state.value
        for feature in manifest.feature_availability
    }
    flow_link = next(link for link in context.links if link.component.value == "flow_path")
    assert availability["flow_path"] == "unavailable"
    assert flow_link.state.value == "unavailable"
    assert projector.flow_path(report, finding, raw_analysis_key=RAW_KEY) is None


# --- service wiring ----------------------------------------------------------------------------


async def test_service_returns_flow_and_context_unavailable() -> None:
    service = _service()
    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    view = await service.get_flow_path(analysis_id, projector.finding_id("finding-flow", RAW_KEY))
    assert view.state == "confirmed"
    assert FLOW_SECRET in json.dumps(view.model_dump(mode="json"))
    with pytest.raises(ContextUnavailable):
        await service.get_flow_path(analysis_id, projector.finding_id("finding-plain", RAW_KEY))


async def test_service_rejects_unknown_finding_and_analysis() -> None:
    service = _service()
    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_flow_path(analysis_id, "priv-finding-UNKNOWN0000000000000")
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_flow_path("priv-analysis-UNKNOWN00000000000", "priv-finding-x")


async def test_served_flow_path() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.privileged.server import create_privileged_server

    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    server = create_privileged_server(_service())
    async with memory.create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(
            "get_flow_path",
            {"analysis_id": analysis_id, "finding_id": projector.finding_id("finding-flow", RAW_KEY)},
        )
        view = success_data(result)
        payload = json.dumps(view)
        assert view["state"] == "confirmed" and view["step_count"] == 3
        assert FLOW_SECRET in payload
