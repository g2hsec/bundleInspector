"""End-to-end host-mediated collaboration through the served privileged stdio surface."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.core.report_context import dashboard_analysis_ref, dashboard_finding_ref
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.runtime_observation import mark_runtime_observation
from bundleInspector.mcp_server.privileged.config_security import (
    create_config_key,
    write_signed_config,
)
from bundleInspector.mcp_server.privileged.runtime import load_privileged_runtime
from bundleInspector.mcp_server.privileged.server import create_privileged_server
from bundleInspector.mcp_server.privileged.startup_config import (
    STARTUP_PAYLOAD_SCHEMA_VERSION,
    PrivilegedStartupConfig,
    materialize_startup_config_bindings,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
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
from tests.mcp_chaining.wire_helpers import (
    assert_closed_wire_output_schema,
    error_envelope,
    success_data,
)

_PASSIVE_TOOLS = [
    "list_authorized_analyses",
    "get_analysis_manifest",
    "query_findings",
    "get_request_contract",
]
_COLLABORATION_TOOLS = [
    "create_validation_handoff",
    "get_collaboration_manifest",
    "append_validation_evidence",
    "query_validation_evidence",
    "append_feedback_assessment",
    "get_feedback_overlay",
]


def _report(
    *,
    job_id: str,
    report_id: str,
    analysis_kind: str,
    target_url: str,
    content: bytes,
    additional_finding: bool = False,
    include_request_contract: bool = False,
) -> Report:
    asset = JSAsset(
        id=f"{report_id}-asset",
        url=target_url,
        content=content,
        size=len(content),
        parse_success=True,
    )
    asset.compute_hash()
    finding = Finding(
        id=f"{report_id}-finding",
        rule_id="endpoint-fetch",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Observed API endpoint",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            snippet='fetch("/api/account")',
        ),
        extracted_value="/api/account",
        value_type="api_endpoint",
        risk_tier=RiskTier.P1,
        metadata=(
            {
                "request_contract": {
                    "method": "GET",
                    "url": "/api/account",
                    "headers": {},
                    "auth": None,
                    "query_params": {},
                    "body": {"kind": "none", "shape": {}},
                    "content_type": None,
                    "confidence": "high",
                    "notes": ["detector-derived request contract"],
                }
            }
            if include_request_contract
            else {}
        ),
    )
    findings = [finding]
    if additional_finding:
        findings.append(
            Finding(
                id=f"{report_id}-finding-secondary",
                rule_id="endpoint-fetch",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Observed secondary API endpoint",
                evidence=Evidence(
                    file_url=asset.url,
                    file_hash=asset.content_hash,
                    line=1,
                    snippet='fetch("/api/profile")',
                ),
                extracted_value="/api/profile",
                value_type="api_endpoint",
                risk_tier=RiskTier.P2,
            )
        )
    report = Report(
        id=report_id,
        job_id=job_id,
        seed_urls=[target_url],
        config={"mode": analysis_kind},
        assets=[asset],
        findings=findings,
    )
    if analysis_kind == "remote":
        mark_runtime_observation(
            report,
            state="collected",
            observed_request_count=1,
            reason_code="collector_evidence_complete",
        )
    else:
        mark_runtime_observation(
            report,
            state="not_collected",
            observed_request_count=0,
            reason_code="analysis_mode_local",
        )
    finalize_report(report)
    report.compute_summary()
    return report


async def _persist(cache_dir: Path, report: Report) -> Path:
    repository = JobRepository(cache_dir)
    repository.register_owner(report.job_id, "alice")
    path = await FindingStore(cache_dir / report.job_id).store_report(report)
    return path


async def _write_config(
    cache_dir: Path,
    *,
    analysis: dict[str, Any],
    collaboration_analysis: dict[str, Any],
) -> tuple[Path, Path]:
    key_path = cache_dir / "privileged-config.key"
    config_path = cache_dir / "privileged-config.json"
    key = create_config_key(key_path)
    profile = PrivilegedStartupConfig.model_validate(
        {
            "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
            "cache_dir": str(cache_dir),
            "passive": {
                "grant": {
                    "principal_id": "alice",
                    "tier": "passive-privileged",
                    "analysis_ids": [analysis["raw_key"]],
                    "permitted_tools": _PASSIVE_TOOLS,
                    "expiry_epoch_seconds": 1_000,
                    "nonce": "passive-nonce",
                    "policy_revision": "passive-policy-v1",
                },
                "analyses": [analysis],
            },
            "collaboration": {
                "grant": {
                    "principal_id": "alice",
                    "tier": "collaboration-privileged",
                    "analysis_ids": [analysis["raw_key"]],
                    "permitted_tools": _COLLABORATION_TOOLS,
                    "expiry_epoch_seconds": 900,
                    "nonce": "collaboration-nonce",
                    "policy_revision": "collaboration-policy-v1",
                },
                "analyses": [collaboration_analysis],
            },
        }
    )
    bound = await materialize_startup_config_bindings(
        profile,
        master_config_key=key,
    )
    write_signed_config(bound.model_dump(mode="json"), path=config_path, key=key)
    return config_path, key_path


def _decode_tool_result(result: Any) -> dict[str, Any]:
    return success_data(result)


def _dashboard_model(report: Report) -> dict[str, Any]:
    html = DashboardReporter().generate(report)
    marker = '<script id="bundleInspector-dashboard-model" type="application/json">'
    start = html.index(marker) + len(marker)
    end = html.index("</script>", start)
    decoded = json.loads(html[start:end])
    assert isinstance(decoded, dict)
    return decoded


@pytest.mark.asyncio
async def test_remote_dashboard_to_burp_shaped_observation_round_trip_is_durable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    report = _report(
        job_id="remote-job",
        report_id="remote-report-a",
        analysis_kind="remote",
        target_url="https://target.example/static/app.js?build=123",
        content=b'fetch("/api/account")',
        additional_finding=True,
        include_request_contract=True,
    )
    report_path = await _persist(tmp_path, report)
    # A later report for the same job must not replace the explicitly pinned dashboard snapshot.
    await _persist(
        tmp_path,
        _report(
            job_id="remote-job",
            report_id="remote-report-b",
            analysis_kind="remote",
            target_url="https://target.example/static/new.js",
            content=b'fetch("/api/new")',
        ),
    )
    stored = await JobRepository(tmp_path).get_report(
        "remote-job", "alice", report_id="remote-report-a"
    )
    assert stored is not None
    before_report_bytes = report_path.read_bytes()
    dashboard = _dashboard_model(stored)
    expected_analysis_ref = dashboard_analysis_ref(stored)
    expected_finding_ref = dashboard_finding_ref(stored, stored.findings[0])
    assert dashboard["meta"]["ai_analysis_ref"] == expected_analysis_ref
    assert dashboard["fragments"]["0"]["ai_finding_ref"] == expected_finding_ref

    analysis = {
        "raw_key": "remote-job",
        "report_id": "remote-report-a",
        "analysis_kind": "remote",
    }
    collaboration_analysis = {
        **analysis,
        "scope_claim_ref": "scope-remote",
        "scope_claim_revision": "scope-remote-v1",
        "allowed_producer_modes": ["passive_observation", "a1_manual"],
        "local_target_mappings": [],
    }
    config_path, key_path = await _write_config(
        tmp_path,
        analysis=analysis,
        collaboration_analysis=collaboration_analysis,
    )
    runtime = load_privileged_runtime(
        config_path,
        key_path=key_path,
        clock=lambda: 100,
    )
    assert runtime.collaboration is not None
    server = create_privileged_server(runtime.passive, runtime.collaboration)

    network_calls: list[tuple[object, ...]] = []

    def deny_network(*args: object, **_kwargs: object) -> None:
        network_calls.append(args)
        raise AssertionError("privileged collaboration attempted target egress")

    monkeypatch.setattr(socket, "create_connection", deny_network)
    async with memory.create_connected_server_and_client_session(server) as client:
        tools = (await client.list_tools()).tools
        names = {tool.name for tool in tools}
        assert names == {"get_capabilities", *_PASSIVE_TOOLS, *_COLLABORATION_TOOLS} | {
            "get_finding_context",
            "get_completeness",
            "plan_source_disclosure",
            "get_source_slice",
            "cancel_source_disclosure_plan",
            "get_provenance",
            "get_correlation_neighborhood",
            "get_request_contract",
            "get_flow_path",
        }
        for tool in tools:
            assert_closed_wire_output_schema(tool.outputSchema)
        append_schema = next(
            tool.inputSchema for tool in tools if tool.name == "append_validation_evidence"
        )
        observation_schema = append_schema["properties"]["observations"]["items"]
        if "$ref" in observation_schema:
            definition = observation_schema["$ref"].rsplit("/", 1)[-1]
            observation_schema = append_schema["$defs"][definition]
        assert observation_schema["additionalProperties"] is False

        capabilities = _decode_tool_result(await client.call_tool("get_capabilities", {}))
        assert capabilities["envelope_schema_versions"]["collaboration"] == (
            "mcp-ai-collaboration-2"
        )
        tiers = {item["tier"]: item["state"] for item in capabilities["tiers"]}
        assert tiers["collaboration-privileged"] == "shipped"

        listed = _decode_tool_result(
            await client.call_tool(
                "list_authorized_analyses",
                {"dashboard_analysis_ref": expected_analysis_ref},
            )
        )["analyses"]
        assert len(listed) == 1
        analysis_id = listed[0]["analysis_id"]
        assert listed[0]["dashboard_analysis_ref"] == expected_analysis_ref

        manifest = _decode_tool_result(
            await client.call_tool("get_analysis_manifest", {"analysis_id": analysis_id})
        )
        analysis_revision = manifest["ref"]["analysis_revision"]
        findings = _decode_tool_result(
            await client.call_tool(
                "query_findings",
                {
                    "analysis_id": analysis_id,
                    "dashboard_finding_ref": expected_finding_ref,
                    "expected_analysis_revision": analysis_revision,
                },
            )
        )["findings"]
        assert len(findings) == 1
        all_findings = _decode_tool_result(
            await client.call_tool(
                "query_findings",
                {
                    "analysis_id": analysis_id,
                    "expected_analysis_revision": analysis_revision,
                },
            )
        )["findings"]
        assert len(all_findings) == 2

        request_contract = _decode_tool_result(
            await client.call_tool(
                "get_request_contract",
                {
                    "analysis_id": analysis_id,
                    "finding_id": findings[0]["finding_id"],
                    "expected_analysis_revision": analysis_revision,
                },
            )
        )
        assert request_contract["method"] == "GET"
        assert request_contract["url_template"] == "/api/account"
        assert request_contract["notes"] == ["detector-derived request contract"]
        assert request_contract["notes_truncated"] is False

        handoff = _decode_tool_result(
            await client.call_tool(
                "create_validation_handoff",
                {
                    "analysis_id": analysis_id,
                    "finding_refs": [finding["finding_id"] for finding in all_findings],
                    "observation_requirements": ["response_metadata"],
                    "expected_analysis_revision": analysis_revision,
                    "idempotency_key": "handoff-remote-1",
                    "ttl_seconds": 300,
                },
            )
        )
        assert handoff["orchestration"] == "host_mediated_only"
        assert handoff["authority"] == "non_authorizing"
        assert handoff["subjects"][0]["asset_binding"]["target"] == {
            "scheme": "https",
            "ascii_host": "target.example",
            "effective_port": 443,
            "normalized_path": "/static/app.js",
            "query": [
                {
                    "name": "build",
                    "presence": "present_without_value",
                    "scoped_value_revision": handoff["subjects"][0]["asset_binding"]["target"][
                        "query"
                    ][0]["scoped_value_revision"],
                }
            ],
            "target_revision": handoff["subjects"][0]["asset_binding"]["target"]["target_revision"],
        }

        collaboration_manifest = _decode_tool_result(
            await client.call_tool(
                "get_collaboration_manifest",
                {
                    "analysis_id": analysis_id,
                    "expected_analysis_revision": analysis_revision,
                },
            )
        )
        assert collaboration_manifest["active_integration_state"] == "unavailable"
        initial_head = collaboration_manifest["evidence_head"]["revision"]
        observations = [
            {
                "handoff_id": handoff["handoff_id"],
                "subject": subject,
                "producer_mode": "passive_observation",
                "observation_kind": "response_metadata",
                "observation_state": "present",
                "producer_observation_ref": f"burp-history-item-{index}",
                "observed_at": 100,
                "request_revision": f"burp-request-revision-{index}",
                "response_revision": f"burp-response-revision-{index}",
                "status_code": 200,
                "content_type_class": "javascript",
                "content_length_bytes": 320 + index,
                "completeness": "complete",
                "truncated": False,
                "reason_codes": ["capture_present"],
            }
            for index, subject in enumerate(handoff["subjects"], start=1)
        ]
        appended = _decode_tool_result(
            await client.call_tool(
                "append_validation_evidence",
                {
                    "analysis_id": analysis_id,
                    "observations": observations,
                    "expected_analysis_revision": analysis_revision,
                    "expected_parent_evidence_revision": initial_head,
                    "idempotency_key": "evidence-remote-1",
                },
            )
        )
        evidence_revision = appended["current_head"]["revision"]
        events = appended["events"]
        assert len(events) == 2
        for observation, event in zip(observations, events, strict=True):
            assert event["assurance"] == "caller_asserted_unverified"
            assert event["comparison_state"] == "comparison_unavailable"
            assert event["producer_observation_ref"].startswith("collab-producer-")
            assert event["request_revision"].startswith("collab-request-")
            assert event["response_revision"].startswith("collab-response-")
            assert event["producer_observation_ref"] != observation["producer_observation_ref"]
            assert event["request_revision"] != observation["request_revision"]
            assert event["response_revision"] != observation["response_revision"]

        evidence_page = _decode_tool_result(
            await client.call_tool(
                "query_validation_evidence",
                {
                    "analysis_id": analysis_id,
                    "expected_analysis_revision": analysis_revision,
                    "evidence_revision": evidence_revision,
                },
            )
        )
        assert evidence_page["returned"] == evidence_page["total"] == 2
        bad_cursor = await client.call_tool(
            "query_validation_evidence",
            {
                "analysis_id": analysis_id,
                "expected_analysis_revision": analysis_revision,
                "evidence_revision": evidence_revision,
                "cursor": "bad",
            },
        )
        assert error_envelope(bad_cursor).error.code.value == "CURSOR_INVALID"

        feedback = _decode_tool_result(
            await client.call_tool(
                "append_feedback_assessment",
                {
                    "analysis_id": analysis_id,
                    "assessment": {
                        "handoff_id": handoff["handoff_id"],
                        "subject_refs": [subject["finding_ref"] for subject in handoff["subjects"]],
                        "cited_evidence_refs": [event["event_id"] for event in events],
                        "assessment": "supports",
                        "reason_codes": ["observation_present", "source_unverified"],
                        "supersedes": [],
                    },
                    "expected_analysis_revision": analysis_revision,
                    "expected_parent_evidence_revision": evidence_revision,
                    "idempotency_key": "feedback-remote-1",
                },
            )
        )
        overlay_revision = feedback["current_head"]["revision"]
        overlay = _decode_tool_result(
            await client.call_tool(
                "get_feedback_overlay",
                {
                    "analysis_id": analysis_id,
                    "expected_analysis_revision": analysis_revision,
                    "evidence_revision": overlay_revision,
                    "subject_refs": [handoff["subjects"][0]["finding_ref"]],
                },
            )
        )
        assert overlay["returned"] == 1
        assert overlay["events"][0]["assessment"] == "supports"
        assert set(overlay["events"][0]["subject_refs"]) == {
            subject["finding_ref"] for subject in handoff["subjects"]
        }

    assert network_calls == []
    assert report_path.read_bytes() == before_report_bytes

    runtime.close()
    restarted = load_privileged_runtime(
        config_path,
        key_path=key_path,
        clock=lambda: 101,
    )
    assert restarted.collaboration is not None
    durable = await restarted.collaboration.get_collaboration_manifest(
        analysis_id,
        expected_analysis_revision=analysis_revision,
    )
    assert durable.evidence_event_count == 2
    assert durable.feedback_event_count == 1
    assert durable.evidence_head.revision == overlay_revision
    restarted.close()


@pytest.mark.asyncio
async def test_local_dashboard_requires_authenticated_live_target_mapping(tmp_path: Path) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    report = _report(
        job_id="local-job",
        report_id="local-report",
        analysis_kind="local",
        target_url="file:///workspace/dist/app.js",
        content=b'fetch("/api/account")',
    )
    await _persist(tmp_path, report)
    stored = await JobRepository(tmp_path).get_report(
        "local-job", "alice", report_id="local-report"
    )
    assert stored is not None
    analysis = {
        "raw_key": "local-job",
        "report_id": "local-report",
        "analysis_kind": "local",
    }
    collaboration_analysis = {
        **analysis,
        "scope_claim_ref": "scope-local",
        "scope_claim_revision": "scope-local-v1",
        "allowed_producer_modes": ["passive_observation"],
        "local_target_mappings": [
            {
                "selector": {"content_hash": stored.assets[0].content_hash},
                "target_url": "https://staging.example/static/app.js",
                "canonical_target_ref": "staging-app-js",
                "observation_mode": "passive_observation",
                "issued_at": 1,
                "expires_at": 800,
            }
        ],
    }
    config_path, key_path = await _write_config(
        tmp_path,
        analysis=analysis,
        collaboration_analysis=collaboration_analysis,
    )
    runtime = load_privileged_runtime(
        config_path,
        key_path=key_path,
        clock=lambda: 100,
    )
    assert runtime.collaboration is not None
    server = create_privileged_server(runtime.passive, runtime.collaboration)
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = _decode_tool_result(
            await client.call_tool(
                "list_authorized_analyses",
                {"dashboard_analysis_ref": dashboard_analysis_ref(stored)},
            )
        )["analyses"]
        analysis_id = listed[0]["analysis_id"]
        manifest = _decode_tool_result(
            await client.call_tool("get_analysis_manifest", {"analysis_id": analysis_id})
        )
        revision = manifest["ref"]["analysis_revision"]
        finding = _decode_tool_result(
            await client.call_tool(
                "query_findings",
                {
                    "analysis_id": analysis_id,
                    "dashboard_finding_ref": dashboard_finding_ref(stored, stored.findings[0]),
                    "expected_analysis_revision": revision,
                },
            )
        )["findings"][0]
        handoff = _decode_tool_result(
            await client.call_tool(
                "create_validation_handoff",
                {
                    "analysis_id": analysis_id,
                    "finding_refs": [finding["finding_id"]],
                    "observation_requirements": ["asset_capture_metadata"],
                    "expected_analysis_revision": revision,
                    "idempotency_key": "handoff-local-1",
                    "ttl_seconds": 300,
                },
            )
        )
    mapping = handoff["subjects"][0]["asset_binding"]["target_mapping"]
    assert mapping["verification_state"] == "server_verified_signed"
    assert mapping["authority"] == "non_authorizing"
    assert mapping["observation_mode"] == "passive_observation"
    assert mapping["target"]["ascii_host"] == "staging.example"
    assert mapping["local_analysis_revision"] == revision
    runtime.close()
