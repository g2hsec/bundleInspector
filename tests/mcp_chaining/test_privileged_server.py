"""Privileged passive server wiring (sub-increments 2d + 2e-ii-b).

Verifies the separate default-off privileged server serves capability negotiation + the eight passive
tools (five navigation + three source disclosure), dispatches the full loop, keeps errors leak-free,
leaves the public server untouched, and refuses to start without protected configuration.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bundleInspector.core.report_context import dashboard_analysis_ref
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.contract import (
    AnalysisKind,
    AnalysisManifest,
    CapabilityTier,
    FinalizationState,
    FindingContext,
    TierState,
    build_capability_document,
    build_privileged_capability_document,
)
from bundleInspector.mcp_server.privileged import (
    GrantTier,
    PassiveAnalysisBinding,
    PassiveMCPService,
    PrivilegedAnalysisProjector,
    PrivilegedGrant,
)
from bundleInspector.mcp_server.privileged import runtime as runtime_module
from bundleInspector.mcp_server.privileged import server as server_module
from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationMCPService,
)
from bundleInspector.mcp_server.privileged.config_security import (
    create_config_key,
    write_signed_config,
)
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.runtime import (
    PrivilegedRuntimeLeaseError,
    load_privileged_runtime,
)
from bundleInspector.mcp_server.privileged.server import (
    create_privileged_server,
    load_privileged_service,
)
from bundleInspector.mcp_server.privileged.source_slice import SourceSliceEngine
from bundleInspector.mcp_server.privileged.startup_config import (
    STARTUP_PAYLOAD_SCHEMA_VERSION,
    PrivilegedStartupConfig,
    derive_startup_runtime_keys,
    materialize_startup_config_bindings,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)
from tests.mcp_chaining.wire_helpers import (
    assert_closed_wire_output_schema,
    error_envelope,
    success_data,
    success_envelope,
)

KEY = b"k" * 32
GOLDEN = Path(__file__).parent / "golden" / "capability_document.privileged.json"
_PASSIVE_TOOLS = {
    "get_capabilities", "list_authorized_analyses", "get_analysis_manifest",
    "query_findings", "get_finding_context", "get_completeness",
    "plan_source_disclosure", "get_source_slice", "cancel_source_disclosure_plan",
    "get_provenance", "get_correlation_neighborhood", "get_request_contract", "get_flow_path",
}
_REVISION_PINNED_TOOLS = _PASSIVE_TOOLS - {
    "get_capabilities",
    "list_authorized_analyses",
}
_COLLABORATION_TOOLS = {
    "create_validation_handoff",
    "get_collaboration_manifest",
    "append_validation_evidence",
    "query_validation_evidence",
    "append_feedback_assessment",
    "get_feedback_overlay",
}


def _report(job: str) -> Report:
    findings = [
        Finding(
            rule_id="r", category=Category.ENDPOINT, severity=Severity.HIGH, confidence=Confidence.HIGH,
            title=f"T{index}", evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=index + 1),
            extracted_value=f"/api/{index}", risk_score=0.1 * index, risk_tier=RiskTier.P1,
        )
        for index in range(4)
    ]
    report = Report(id=f"{job}-rep", job_id=job, findings=findings)
    report.compute_summary()
    return report


class _FakeLoader:
    def __init__(self) -> None:
        self._report = _report("job-1")  # a persisted report has stable finding ids across loads

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self._report if principal_id == "alice" and raw_key == "job-1" else None


def _service() -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id="alice", tier=GrantTier.PASSIVE, analysis_ids=("job-1",),
        permitted_tools=tuple(_PASSIVE_TOOLS - {"get_capabilities"}),
        expiry_epoch_seconds=10**12, nonce="n", policy_revision="p",
    )
    return PassiveMCPService(
        grant=grant, projector=PrivilegedAnalysisProjector(KEY), loader=_FakeLoader(),
        bindings=(PassiveAnalysisBinding(raw_key="job-1", analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1,
    )


def _startup_payload(
    tmp_path: Path,
    *,
    permitted_tools: list[str],
) -> dict[str, object]:
    return {
        "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
        "cache_dir": str(tmp_path),
        "passive": {
            "grant": {
                "principal_id": "alice",
                "tier": "passive-privileged",
                "analysis_ids": ["job-1"],
                "permitted_tools": permitted_tools,
                "expiry_epoch_seconds": 10**12,
                "nonce": "passive-nonce",
                "policy_revision": "passive-policy-v1",
            },
            "analyses": [
                {
                    "raw_key": "job-1",
                    "report_id": None,
                    "analysis_kind": "local",
                }
            ],
        },
    }


def _write_startup_config(
    tmp_path: Path,
    *,
    permitted_tools: list[str],
) -> tuple[Path, Path]:
    key_path = tmp_path / "privileged.key"
    config_path = tmp_path / "privileged.json"
    key = create_config_key(key_path)
    write_signed_config(
        _startup_payload(tmp_path, permitted_tools=permitted_tools),
        path=config_path,
        key=key,
    )
    return config_path, key_path


async def _write_bound_startup_config(
    tmp_path: Path,
    *,
    permitted_tools: list[str],
    report_id: str,
) -> tuple[Path, Path]:
    key_path = tmp_path / "privileged.key"
    config_path = tmp_path / "privileged.json"
    key = create_config_key(key_path)
    payload = _startup_payload(tmp_path, permitted_tools=permitted_tools)
    passive = payload["passive"]
    assert isinstance(passive, dict)
    analyses = passive["analyses"]
    assert isinstance(analyses, list)
    analyses[0]["report_id"] = report_id
    profile = PrivilegedStartupConfig.model_validate(payload)
    bound = await materialize_startup_config_bindings(
        profile,
        master_config_key=key,
    )
    write_signed_config(bound.model_dump(mode="json"), path=config_path, key=key)
    return config_path, key_path


_SLICE_CONTENT = ("\n".join(f"line {i:02d} padding_padding_padding_padding" for i in range(1, 61)) + "\n").encode("utf-8")
_SLICE_HASH = hashlib.sha256(_SLICE_CONTENT).hexdigest()


class _SliceGateway:
    async def resolve_slice_hash(self, raw_key: str, original_hash: str) -> str | None:
        return _SLICE_HASH if raw_key == "job-1" and original_hash == "h" else None

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        return _SLICE_CONTENT if content_hash == _SLICE_HASH else None


def _provisioned_service() -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id="alice", tier=GrantTier.PASSIVE, analysis_ids=("job-1",),
        permitted_tools=tuple(_PASSIVE_TOOLS - {"get_capabilities"}),
        expiry_epoch_seconds=10**12, nonce="n", policy_revision="p",
    )
    gateway = _SliceGateway()
    return PassiveMCPService(
        grant=grant, projector=PrivilegedAnalysisProjector(KEY), loader=_FakeLoader(),
        bindings=(PassiveAnalysisBinding(raw_key="job-1", analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1,
        slice_engine=SourceSliceEngine(
            signing_key=b"a" * 32,
            principal_id="alice",
            policy_revision="p",
            provider=gateway,
            ledger=SourceDisclosureLedger(),
        ),
        slice_resolver=gateway,
    )


class _EnabledCollaborationStub(CollaborationMCPService):
    def __init__(self) -> None:
        pass

    @property
    def permitted_tools(self) -> frozenset[str]:
        return frozenset(_COLLABORATION_TOOLS)


# --- capability document -----------------------------------------------------------------------


def test_privileged_capability_document_matches_golden_and_is_honest() -> None:
    document = build_privileged_capability_document()
    assert document.model_dump(mode="json") == json.loads(GOLDEN.read_text(encoding="utf-8"))
    tiers = {tier.tier: tier.state for tier in document.tiers}
    assert tiers[CapabilityTier.PUBLIC] is TierState.SHIPPED
    assert tiers[CapabilityTier.PASSIVE] is TierState.SHIPPED
    assert tiers[CapabilityTier.COLLABORATION] is TierState.DISABLED_UNTIL_GRANT
    assert tiers[CapabilityTier.ACTIVE] is TierState.FUTURE
    passive_tools = {t.name for t in document.tools if t.tier == CapabilityTier.PASSIVE}
    assert passive_tools == _PASSIVE_TOOLS - {"get_capabilities"}
    assert all(t.state is TierState.SHIPPED for t in document.tools if t.name in _PASSIVE_TOOLS - {"get_capabilities"})
    request_contract = next(
        tool for tool in document.tools if tool.name == "get_request_contract"
    )
    assert request_contract.summary == (
        "Credential-free reconstructed request contract for a replayable HTTP finding."
    )


def test_public_only_capability_document_is_unchanged() -> None:
    public = build_capability_document()
    public_golden = Path(__file__).parent / "golden" / "capability_document.public.json"
    assert public.model_dump(mode="json") == json.loads(public_golden.read_text(encoding="utf-8"))
    # the public-only document still marks the privileged tiers future
    assert {t.state for t in public.tiers if t.tier != CapabilityTier.PUBLIC} == {TierState.FUTURE}


def test_privileged_capabilities_reflect_the_protected_grants() -> None:
    document = build_privileged_capability_document(
        collaboration_enabled=True,
        enabled_analysis_modes=frozenset({"remote"}),
        enabled_passive_tools=frozenset({"query_findings"}),
        enabled_collaboration_tools=frozenset({"create_validation_handoff"}),
    )
    states = {tool.name: tool.state for tool in document.tools}
    assert states["query_findings"] is TierState.SHIPPED
    assert states["get_source_slice"] is TierState.DISABLED_UNTIL_GRANT
    assert states["create_validation_handoff"] is TierState.SHIPPED
    assert states["append_validation_evidence"] is TierState.DISABLED_UNTIL_GRANT
    modes = {mode.mode: mode.state for mode in document.analysis_modes}
    assert modes == {
        "remote": TierState.SHIPPED,
        "local": TierState.DISABLED_UNTIL_GRANT,
    }


# --- key isolation -----------------------------------------------------------------------------


def test_privileged_runtime_keys_are_domain_and_context_separated() -> None:
    keys = derive_startup_runtime_keys(
        KEY,
        principal_id="alice",
        passive_policy_revision="passive-v1",
        collaboration_policy_revision="collaboration-v1",
    )
    values = {
        keys.projector_key,
        keys.source_anchor_key,
        keys.disclosure_ledger_key,
        keys.audit_journal_key,
        keys.collaboration_key,
    }
    assert KEY not in values and len(values) == 5
    assert all(len(value) == 32 for value in values)


# --- served surface + dispatch -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_privileged_server_serves_only_the_passive_surface_and_dispatches() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    service = _service()
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    finalize_report(loader._report)
    expected_dashboard_ref = dashboard_analysis_ref(loader._report)
    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        served_tools = (await client.list_tools()).tools
        assert {tool.name for tool in served_tools} == _PASSIVE_TOOLS
        by_name = {tool.name: tool for tool in served_tools}
        for tool in served_tools:
            assert_closed_wire_output_schema(tool.outputSchema)
        assert all(
            "expected_analysis_revision" in by_name[name].inputSchema["properties"]
            for name in _REVISION_PINNED_TOOLS
        )
        assert "dashboard_analysis_ref" in by_name["list_authorized_analyses"].inputSchema[
            "properties"
        ]
        assert "dashboard_finding_ref" in by_name["query_findings"].inputSchema["properties"]

        capabilities = await client.call_tool("get_capabilities", {})
        assert success_data(capabilities)["server_name"] == "BundleInspector"
        # the capability document is also readable as a static resource
        resource = await client.read_resource("bundleinspector://capabilities")
        assert json.loads(resource.contents[0].text)["server_name"] == "BundleInspector"

        listed = await client.call_tool("list_authorized_analyses", {"limit": 10})
        analyses = success_data(listed)["analyses"]
        analysis_id = analyses[0]["analysis_id"]
        assert analysis_id.startswith("priv-analysis-")
        assert analyses[0]["dashboard_analysis_ref"] == expected_dashboard_ref
        selected = await client.call_tool(
            "list_authorized_analyses",
            {"limit": 10, "dashboard_analysis_ref": expected_dashboard_ref},
        )
        assert len(success_data(selected)["analyses"]) == 1

        page = await client.call_tool("query_findings", {"analysis_id": analysis_id, "limit": 2})
        decoded = success_data(page)
        assert decoded["total"] == 4 and decoded["returned"] == 2
        envelope = success_envelope(page)
        assert envelope.subject.analysis_id == analysis_id
        assert envelope.analysis_revision == decoded["analysis_ref"]["analysis_revision"]
        assert envelope.projection_revision == decoded["analysis_ref"]["projection_revision"]
        assert envelope.truncation.truncated is True
        assert envelope.truncation.returned_items == 2
        bad_cursor = await client.call_tool(
            "query_findings",
            {"analysis_id": analysis_id, "limit": 2, "cursor": "bad"},
        )
        assert error_envelope(bad_cursor).error.code.value == "CURSOR_INVALID"
        finding_selector = decoded["findings"][0]["dashboard_finding_ref"]
        selected_finding = await client.call_tool(
            "query_findings",
            {
                "analysis_id": analysis_id,
                "dashboard_finding_ref": finding_selector,
            },
        )
        assert success_data(selected_finding)["total"] == 1
        context = await client.call_tool(
            "get_finding_context", {"analysis_id": analysis_id, "finding_id": decoded["findings"][0]["finding_id"]}
        )
        success_data(context)
        success_data(await client.call_tool("get_completeness", {"analysis_id": analysis_id}))

        stale = await client.call_tool(
            "query_findings",
            {"analysis_id": analysis_id, "expected_analysis_revision": "stale"},
        )
        assert error_envelope(stale).error.code.value == "REVISION_CONFLICT"


@pytest.mark.asyncio
async def test_query_findings_oversized_literal_is_leak_free() -> None:
    # A `literal` over the DTO max length must collapse to the uniform error, never surface a pydantic
    # ValidationError naming the field/constraint (leak-free-error invariant).
    memory = pytest.importorskip("mcp.shared.memory")
    server = create_privileged_server(_service())
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = await client.call_tool("list_authorized_analyses", {"limit": 10})
        analysis_id = success_data(listed)["analyses"][0]["analysis_id"]
        result = await client.call_tool(
            "query_findings", {"analysis_id": analysis_id, "literal": "x" * 300}
        )
        payload = error_envelope(result).model_dump(mode="json")
        payload.pop("request_id")
        text = json.dumps(payload, sort_keys=True).lower()
        assert "validationerror" not in text and "max_length" not in text and "256" not in text


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ("value_type", "tag"))
async def test_query_findings_secret_filter_guesses_share_one_empty_success_surface(
    field: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    secret = "sk_live_WIRE_FILTER_CANARY_1234567890"
    service = _service()
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    finding = loader._report.findings[0]
    finding.category = Category.SECRET
    finding.extracted_value = secret
    finding.masked_value = "[MASKED]"
    finding.value_type = f"type-{secret}"
    finding.tags = [f"tag-{secret}", "endpoint"]
    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = await client.call_tool("list_authorized_analyses", {"limit": 10})
        analysis_id = success_data(listed)["analyses"][0]["analysis_id"]
        unfiltered = success_data(
            await client.call_tool(
                "query_findings",
                {"analysis_id": analysis_id, "limit": 100},
            )
        )
        projected_summary = next(
            summary for summary in unfiltered["findings"] if summary["tags"]
        )
        projected = (
            projected_summary["value_type"]
            if field == "value_type"
            else projected_summary["tags"][0]
        )
        raw_correct = f"type-{secret}" if field == "value_type" else f"tag-{secret}"
        raw_wrong = raw_correct[:-1] + ("0" if raw_correct[-1] != "0" else "1")
        correct = await client.call_tool(
            "query_findings",
            {"analysis_id": analysis_id, field: raw_correct},
        )
        wrong = await client.call_tool(
            "query_findings",
            {"analysis_id": analysis_id, field: raw_wrong},
        )
        projected_match = await client.call_tool(
            "query_findings",
            {"analysis_id": analysis_id, field: projected},
        )
    correct_data = success_data(correct)
    wrong_data = success_data(wrong)
    assert correct_data == wrong_data
    assert correct_data["total"] == 0
    assert success_data(projected_match)["total"] == 1
    assert secret not in json.dumps(
        [
            correct.structuredContent,
            wrong.structuredContent,
            projected_match.structuredContent,
        ]
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("collaboration", "expected_reason"),
    (
        (None, "collaboration_tier_not_enabled"),
        (_EnabledCollaborationStub(), "collaboration_evidence_not_collected"),
    ),
    ids=("disabled", "enabled-without-evidence"),
)
async def test_manifest_and_context_reflect_runtime_collaboration_discoverability(
    collaboration: CollaborationMCPService | None,
    expected_reason: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    service = _service()
    server = create_privileged_server(service, collaboration)
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = success_data(
            await client.call_tool("list_authorized_analyses", {"limit": 10})
        )
        analysis_id = listed["analyses"][0]["analysis_id"]
        manifest = success_data(
            await client.call_tool(
                "get_analysis_manifest",
                {"analysis_id": analysis_id},
            )
        )
        finding = success_data(
            await client.call_tool(
                "query_findings",
                {"analysis_id": analysis_id, "limit": 1},
            )
        )["findings"][0]
        context = success_data(
            await client.call_tool(
                "get_finding_context",
                {
                    "analysis_id": analysis_id,
                    "finding_id": finding["finding_id"],
                },
            )
        )
    direct_manifest = await service.get_analysis_manifest(analysis_id)
    external = next(
        row
        for row in manifest["feature_availability"]
        if row["feature"] == "external_validation"
    )
    validation = next(
        row for row in context["links"] if row["component"] == "validation"
    )
    assert external == {
        "feature": "external_validation",
        "state": "not_collected",
        "reason_code": expected_reason,
    }
    assert {
        key: value for key, value in validation.items() if key != "evidence_ref"
    } == {
        "component": "validation",
        "state": "not_collected",
        "reason_code": expected_reason,
        "anchor": None,
    }

    projector = PrivilegedAnalysisProjector(KEY)
    manifest_model = AnalysisManifest.model_validate(manifest)
    context_model = FindingContext.model_validate(context)
    validation_model = next(
        link for link in context_model.links if link.component.value == "validation"
    )
    assert direct_manifest == projector.bind_analysis_manifest(direct_manifest)
    if collaboration is None:
        assert manifest_model.evidence_ref == direct_manifest.evidence_ref
    else:
        assert manifest_model.evidence_ref != direct_manifest.evidence_ref
    assert manifest_model == projector.bind_analysis_manifest(manifest_model)
    assert validation_model == projector.bind_finding_context_link(
        analysis_ref=context_model.analysis_ref,
        summary=context_model.summary,
        link=validation_model,
    )
    assert context_model == projector.bind_finding_context(
        analysis_ref=context_model.analysis_ref,
        summary=context_model.summary,
        links=context_model.links,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "candidates",
    (
        (
            r"C:\Users\alice\private\app.js",
            r"C:\Users\bob\private\app.js",
        ),
        (
            "/home/alice/private/app.js",
            "/Users/bob/private/app.js",
        ),
        (
            r"C:\Users\Alice Smith\My Project\app bundle.js",
            r"C:\Users\Bob Jones\Other Project\app bundle.js",
        ),
        (
            "file:///C:/Users/Alice Smith/My Project/app bundle.js",
            "webpack:///Users/Bob Jones/Other Project/source map.js",
        ),
        (
            "/home/Alice Smith/My Project/app bundle.js",
            "/Users/Bob Jones/Other Project/source map.js",
        ),
        (
            "initiator:/home/Alice Smith/My Project/app bundle.js",
            "path:/Users/Bob Jones/Other Project/source map.js",
        ),
        (
            r"initiator:C:\Users\Alice Smith\private\project",
            r"source:C:\Users\Bob Jones\private\project",
        ),
        (
            "Loaded from /Users/Alice Smith/private/project directory",
            "Loaded from /home/Bob Jones/private/project directory",
        ),
        (
            r"C:\Users\Alice Smith\private\bundle.verylongextensionname",
            "/Users/Bob Jones/private/source.verylongextensionname",
        ),
        (
            r"initiator:C:\Users\Doe, John\private\key.txt",
            r"source:C:\Users\Roe; Jane\private\key.txt",
        ),
        (
            r"at C:\Users\Doe\private\key.txt (line 7)",
            "source /var/lib/acme/private; backup/report.json",
        ),
        (
            "/root/private/project/key.txt",
            "/opt/acme/private/app/main.js",
        ),
        (
            "/root",
            "/var",
        ),
        (
            "/home/alice",
            "/Users/jdoe",
        ),
        (
            "C:\\",
            "D:/",
        ),
        (
            "\\Windows",
            "\\Users",
        ),
        (
            "/home/alice/project<ANGLE_CANARY_7f9>/secret.txt",
            r"C:\Users\Alice\project>GREATER_CANARY_7f9\secret.txt",
        ),
        (
            "file:///home/alice/project|PIPE_CANARY_7f9/secret.txt",
            'source "/var/lib/acme/project<QUOTED_CANARY_7f9>/key.txt" failed',
        ),
        (
            """source "/home/alice/project'SINGLE_CANARY_7f9/secret.txt" failed""",
            """source '/home/alice/project"DOUBLE_CANARY_7f9/secret.txt' failed""",
        ),
        (
            "file:/home/alice/FILE_ONE_SLASH_CANARY_7f9/app.js",
            "file:home/alice/FILE_OPAQUE_CANARY_7f9/app.js",
        ),
        (
            "webpack:/src/WEBPACK_ONE_SLASH_CANARY_7f9/app.js",
            "webpack-internal:src/WEBPACK_OPAQUE_CANARY_7f9/app.js",
        ),
        (
            r"CANARYD:\SecretProject\DRIVE_BACKSLASH_CANARY_7f9\file.txt",
            r"abcD:\SecretProject\DRIVE_EMBEDDED_CANARY_7f9\file.txt",
        ),
        (
            "/home//alice/REPEATED_HOME_CANARY_7f9/app.js",
            "/Users///jdoe/REPEATED_USERS_CANARY_7f9/app.js",
        ),
        (
            r"\Device\HarddiskVolume3\GENERIC_NT_CANARY_7f9\app.js",
            r"\Registry\Machine\GENERIC_REGISTRY_CANARY_7f9\value",
        ),
        (
            r'source "/home/alice/proj\"SAME_DOUBLE_CANARY_7f9/private.txt" after',
            r"source '/home/alice/proj\'SAME_SINGLE_CANARY_7f9/private.txt' after",
        ),
        (
            "/home/alice/project\nLINE_CANARY_7f9/private.txt",
            'source "/home/alice/project\r\nCRLF_CANARY_7f9/private.txt" after',
        ),
        (
            "%2Fhome%2Falice%2FENCODED_HOME_CANARY_7f9%2Fapp.js",
            "C%3A%5CUsers%5CAlice%5CENCODED_DRIVE_CANARY_7f9%5Capp.js",
        ),
        (
            "/proc/123/SYSTEM_ROOT_CANARY_7f9/environ",
            "/System/Library/SYSTEM_MAC_CANARY_7f9/private",
        ),
        (
            "foo/bar=/home/alice/REARM_POSIX_CANARY_7f9/secret.js",
            "foo/bar=%2Fhome%2Falice%2FREARM_ENCODED_CANARY_7f9%2Fsecret.js",
        ),
        (
            "foo/bar=file:///home/alice/REARM_FILE_CANARY_7f9/secret.js",
            "foo/path:/home/alice/REARM_LABEL_CANARY_7f9/secret.js",
        ),
        (
            "x,source:/home/alice/PUNCT_SOURCE_CANARY_7f9/secret.js",
            "x;path=%2Fhome%2Falice%2FPUNCT_PATH_CANARY_7f9%2Fsecret.js",
        ),
        (
            "foo=bar,file:///home/alice/PUNCT_FILE_CANARY_7f9/secret.js",
            "foo=bar,file%3A%2Fhome%2Falice%2FPUNCT_ENCODED_FILE_CANARY_7f9",
        ),
        (
            "/assets/file:///home/alice/NESTED_FILE_CANARY_7f9/secret.js",
            "prefix=/assets/file:///home/alice/NESTED_PREFIX_FILE_CANARY_7f9/secret.js",
        ),
        (
            "/assets/file:C:/Users/alice/NESTED_DRIVE_FILE_CANARY_7f9/secret.js",
            "prefix=/assets/file:D:/Users/alice/NESTED_PREFIX_DRIVE_FILE_CANARY_7f9/secret.js",
        ),
        (
            "/assets/file:/home/alice/NESTED_HOME_FILE_CANARY_7f9/secret.js",
            "/assets/file:/var/log/NESTED_VAR_FILE_CANARY_7f9/secret.js",
        ),
        (
            "/assets/webpack:/home/alice/NESTED_WEBPACK_CANARY_7f9/secret.js",
            "prefix=/assets/webpack:/root/NESTED_WEBPACK_ROOT_CANARY_7f9/secret.js",
        ),
    ),
    ids=(
        "windows",
        "posix",
        "windows-spaces",
        "uri-spaces",
        "posix-spaces",
        "labeled-posix-spaces",
        "labeled-windows-directory-spaces",
        "posix-directory-spaces",
        "long-extension-spaces",
        "windows-delimiter-suffixes",
        "unquoted-dangling-punctuation",
        "posix-system-roots",
        "posix-bare-roots",
        "posix-one-level-homes",
        "windows-drive-roots",
        "windows-rooted-directories",
        "angle-bracket-path-suffixes",
        "pipe-and-quoted-path-suffixes",
        "opposite-quote-inside-quoted-paths",
        "file-scheme-slash-variants",
        "webpack-scheme-slash-variants",
        "embedded-drive-prefixes",
        "repeated-posix-home-separators",
        "generic-nt-rooted-paths",
        "escaped-same-quote-paths",
        "quoted-and-full-multiline-paths",
        "percent-encoded-paths",
        "expanded-system-roots",
        "same-token-value-rearm",
        "same-token-scheme-and-label-rearm",
        "punctuation-known-label-rearm",
        "punctuation-local-scheme-rearm",
        "nested-unambiguous-local-uris",
        "nested-drive-local-uris",
        "nested-posix-local-uris",
        "nested-webpack-local-uris",
    ),
)
async def test_privileged_fastmcp_local_paths_collapse_without_candidate_fingerprints(
    candidates: tuple[str, str],
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    service = _service()
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    loader._report.findings[0].title = candidates[0]
    loader._report.findings[1].title = candidates[1]
    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = success_data(
            await client.call_tool("list_authorized_analyses", {"limit": 10})
        )
        result = await client.call_tool(
            "query_findings",
            {
                "analysis_id": listed["analyses"][0]["analysis_id"],
                "limit": 10,
            },
        )
    payload = json.dumps(success_data(result), sort_keys=True)
    assert payload.count("[local-resource]") >= 2
    for candidate in candidates:
        assert candidate not in payload
        assert hashlib.sha256(candidate.encode()).hexdigest()[:16] not in payload
    for sensitive_fragment in (
        "Alice Smith",
        "Bob Jones",
        "My Project",
        "Other Project",
        "app bundle.js",
        "source map.js",
        "Doe",
        "John",
        "Roe",
        "Jane",
        "line 7",
        "backup/report.json",
        "/root/private",
        "/opt/acme",
        "ANGLE_CANARY_7f9",
        "GREATER_CANARY_7f9",
        "PIPE_CANARY_7f9",
        "QUOTED_CANARY_7f9",
        "SINGLE_CANARY_7f9",
        "DOUBLE_CANARY_7f9",
        "FILE_ONE_SLASH_CANARY_7f9",
        "FILE_OPAQUE_CANARY_7f9",
        "WEBPACK_ONE_SLASH_CANARY_7f9",
        "WEBPACK_OPAQUE_CANARY_7f9",
        "DRIVE_BACKSLASH_CANARY_7f9",
        "DRIVE_EMBEDDED_CANARY_7f9",
        "REPEATED_HOME_CANARY_7f9",
        "REPEATED_USERS_CANARY_7f9",
        "GENERIC_NT_CANARY_7f9",
        "GENERIC_REGISTRY_CANARY_7f9",
        "SAME_DOUBLE_CANARY_7f9",
        "SAME_SINGLE_CANARY_7f9",
        "LINE_CANARY_7f9",
        "CRLF_CANARY_7f9",
        "ENCODED_HOME_CANARY_7f9",
        "ENCODED_DRIVE_CANARY_7f9",
        "SYSTEM_ROOT_CANARY_7f9",
        "SYSTEM_MAC_CANARY_7f9",
        "REARM_POSIX_CANARY_7f9",
        "REARM_ENCODED_CANARY_7f9",
        "REARM_FILE_CANARY_7f9",
        "REARM_LABEL_CANARY_7f9",
        "PUNCT_SOURCE_CANARY_7f9",
        "PUNCT_PATH_CANARY_7f9",
        "PUNCT_FILE_CANARY_7f9",
        "PUNCT_ENCODED_FILE_CANARY_7f9",
        "NESTED_FILE_CANARY_7f9",
        "NESTED_PREFIX_FILE_CANARY_7f9",
        "NESTED_DRIVE_FILE_CANARY_7f9",
        "NESTED_PREFIX_DRIVE_FILE_CANARY_7f9",
        "NESTED_HOME_FILE_CANARY_7f9",
        "NESTED_VAR_FILE_CANARY_7f9",
        "NESTED_WEBPACK_CANARY_7f9",
        "NESTED_WEBPACK_ROOT_CANARY_7f9",
        "secret.txt",
    ):
        if sensitive_fragment in " ".join(candidates):
            assert sensitive_fragment not in payload


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "candidates",
    (
        (
            "profile://api.example/path",
            "myfile://remote/resource",
            "notwebpack://example/app.js",
            "https://example.com/profile://x",
        ),
        (
            "https://host.example/?next=/home/alice",
            "https://host.example/api/../home/alice",
            "//host.example/api/../home/alice",
            "//host.example/file:/data/home/alice",
        ),
        (
            "/api/../home/alice",
            "/redirect?next=/home/alice",
            "/home",
            "/dev/register",
        ),
        (
            "profile:/home/alice/private",
            "custom-scheme:/var/lib/private",
            "abcD:/SecretProject/DRIVE_SCHEME_AMBIGUITY/file.txt",
            "myfile:/root/private",
        ),
        (
            "https://host.example/assets/file:///home/alice/private",
            "//host.example/assets/file:///home/alice/private",
            "/assets/file:/icons/logo.svg",
            "prefix=/assets/file:/icons/logo.svg",
        ),
    ),
    ids=(
        "uri-schemes",
        "atomic-remote-urls",
        "relative-routes",
        "ambiguous-general-schemes",
        "nested-file-route-controls",
    ),
)
async def test_privileged_fastmcp_preserves_nonlocal_uri_schemes(
    candidates: tuple[str, str, str, str],
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    service = _service()
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    for finding, candidate in zip(
        loader._report.findings,
        candidates,
        strict=True,
    ):
        finding.title = candidate
    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = success_data(
            await client.call_tool("list_authorized_analyses", {"limit": 10})
        )
        result = await client.call_tool(
            "query_findings",
            {
                "analysis_id": listed["analyses"][0]["analysis_id"],
                "limit": 10,
            },
        )
    payload = json.dumps(success_data(result), sort_keys=True)
    for candidate in candidates:
        assert candidate in payload


@pytest.mark.asyncio
async def test_privileged_fastmcp_url_fragment_uses_scalar_policy_not_local_path_token() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    service = _service()
    loader = service._loader
    assert isinstance(loader, _FakeLoader)
    loader._report.findings[0].title = "https://host.example/#/root"
    server = create_privileged_server(service)
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = success_data(
            await client.call_tool("list_authorized_analyses", {"limit": 10})
        )
        result = await client.call_tool(
            "query_findings",
            {
                "analysis_id": listed["analyses"][0]["analysis_id"],
                "limit": 10,
            },
        )
    payload = json.dumps(success_data(result), sort_keys=True)
    assert "https://host.example/" in payload
    assert "#/root" not in payload
    assert "[local-resource]" not in payload


@pytest.mark.asyncio
async def test_served_source_disclosure_loop() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    server = create_privileged_server(_provisioned_service())
    async with memory.create_connected_server_and_client_session(server) as client:
        listed = await client.call_tool("list_authorized_analyses", {"limit": 10})
        analysis_id = success_data(listed)["analyses"][0]["analysis_id"]
        page = await client.call_tool("query_findings", {"analysis_id": analysis_id, "limit": 1})
        finding_id = success_data(page)["findings"][0]["finding_id"]

        context = await client.call_tool(
            "get_finding_context", {"analysis_id": analysis_id, "finding_id": finding_id}
        )
        links = success_data(context)["links"]
        anchor = next(link["anchor"] for link in links if link["component"] == "source_slice")
        assert anchor

        planned = await client.call_tool(
            "plan_source_disclosure",
            {
                "analysis_id": analysis_id,
                "candidates": [
                    {
                        "slice_anchor_id": anchor,
                        "before": 1,
                        "after": 1,
                        "purpose_code": "review-a",
                    }
                ],
                "idempotency_key": "k",
            },
        )
        plan = success_data(planned)
        item_id = plan["items"][0]["item_id"]
        replayed = await client.call_tool(
            "plan_source_disclosure",
            {
                "analysis_id": analysis_id,
                "candidates": [
                    {
                        "slice_anchor_id": anchor,
                        "before": 1,
                        "after": 1,
                        "purpose_code": "review-a",
                    }
                ],
                "idempotency_key": "k",
            },
        )
        assert success_data(replayed) == plan
        changed_purpose = await client.call_tool(
            "plan_source_disclosure",
            {
                "analysis_id": analysis_id,
                "candidates": [
                    {
                        "slice_anchor_id": anchor,
                        "before": 1,
                        "after": 1,
                        "purpose_code": "review-b",
                    }
                ],
                "idempotency_key": "k",
            },
        )
        assert error_envelope(changed_purpose).error.code.value == "RESOURCE_UNAVAILABLE"
        duplicate_anchor = await client.call_tool(
            "plan_source_disclosure",
            {
                "analysis_id": analysis_id,
                "candidates": [
                    {"slice_anchor_id": anchor, "purpose_code": "review-a"},
                    {"slice_anchor_id": anchor, "purpose_code": "review-b"},
                ],
                "idempotency_key": "duplicate-purpose",
            },
        )
        assert error_envelope(duplicate_anchor).error.code.value == "INVALID_ARGUMENT"
        for invalid_purpose in ("audit\n", "x" * 161):
            invalid = await client.call_tool(
                "plan_source_disclosure",
                {
                    "analysis_id": analysis_id,
                    "candidates": [
                        {"slice_anchor_id": anchor, "purpose_code": invalid_purpose}
                    ],
                    "idempotency_key": "invalid-purpose",
                },
            )
            assert error_envelope(invalid).error.code.value == "INVALID_ARGUMENT"

        sliced = await client.call_tool(
            "get_source_slice",
            {"analysis_id": analysis_id, "disclosure_plan_id": plan["plan_id"], "item_id": item_id},
        )
        source = success_data(sliced)
        assert source["byte_length"] > 0 and "padding_padding" in source["text"]

        canceled = await client.call_tool(
            "cancel_source_disclosure_plan",
            {"analysis_id": analysis_id, "disclosure_plan_id": plan["plan_id"], "idempotency_key": "c"},
        )
        success_data(canceled)


@pytest.mark.asyncio
async def test_privileged_server_errors_are_leak_free() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    server = create_privileged_server(_service())
    async with memory.create_connected_server_and_client_session(server) as client:
        unknown = await client.call_tool(
            "get_analysis_manifest", {"analysis_id": f"priv-analysis-{'A' * 24}"}
        )
        raw_id = await client.call_tool("get_analysis_manifest", {"analysis_id": "job-1"})
        bad_sort = await client.call_tool(
            "query_findings",
            {"analysis_id": f"priv-analysis-{'A' * 24}", "sort": "nope"},
        )
    unavailable_errors = [error_envelope(result) for result in (unknown, raw_id)]
    normalized = []
    for envelope in unavailable_errors:
        payload = envelope.model_dump(mode="json")
        payload.pop("request_id")
        normalized.append(payload)
        assert envelope.error.code.value == "RESOURCE_UNAVAILABLE"
    assert normalized[0] == normalized[1]
    assert unavailable_errors[0].request_id != unavailable_errors[1].request_id
    assert error_envelope(bad_sort).error.code.value == "INVALID_ARGUMENT"
    for result in (unknown, raw_id, bad_sort):
        text = "".join(i.text for i in result.content if hasattr(i, "text")).lower()
        assert "job-1" not in text and "traceback" not in text and "/api/" not in text


# --- default-off entry + config loading --------------------------------------------------------


def test_privileged_server_entry_is_disabled_by_default() -> None:
    env = os.environ.copy()
    env.pop("BUNDLEINSPECTOR_PRIVILEGED_CONFIG", None)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "bundleInspector.mcp_server.privileged.server"],
        capture_output=True, text=True, env=env, timeout=30, check=False,
    )
    assert result.returncode != 0
    assert result.stdout == ""
    assert "disabled by default" in result.stderr


@pytest.mark.parametrize("failure_point", ["create", "run"])
def test_privileged_server_main_closes_runtime_on_startup_failure(
    monkeypatch: pytest.MonkeyPatch,
    failure_point: str,
) -> None:
    class _Runtime:
        passive = object()
        collaboration = None

        def __init__(self) -> None:
            self.close_calls = 0

        def close(self) -> None:
            self.close_calls += 1

    class _Server:
        def run(self, *, transport: str) -> None:
            assert transport == "stdio"
            raise RuntimeError("injected run failure")

    runtime = _Runtime()
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bundleinspector-privileged-mcp",
            "--config",
            "protected-config",
            "--config-key",
            "protected-key",
        ],
    )
    monkeypatch.setattr(
        server_module,
        "load_privileged_runtime",
        lambda *_args, **_kwargs: runtime,
    )

    if failure_point == "create":
        def fail_create(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError("injected create failure")

        monkeypatch.setattr(
            server_module,
            "create_privileged_server",
            fail_create,
        )
        expected = "injected create failure"
    else:
        monkeypatch.setattr(
            server_module,
            "create_privileged_server",
            lambda *_args, **_kwargs: _Server(),
        )
        expected = "injected run failure"

    with pytest.raises(RuntimeError, match=expected):
        server_module.main()
    assert runtime.close_calls == 1


@pytest.mark.asyncio
async def test_load_privileged_service_from_config(tmp_path: Path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "alice")
    report = _report("job-1")
    finalize_report(report)
    report.compute_summary()
    await FindingStore(tmp_path / "job-1").store_report(report)
    config, key_path = await _write_bound_startup_config(
        tmp_path,
        permitted_tools=["list_authorized_analyses", "get_analysis_manifest"],
        report_id=report.id,
    )
    service = load_privileged_service(config, key_path=key_path, clock=lambda: 1)
    assert service._bindings["job-1"].require_finalization_marker is True
    listed = await service.list_authorized_analyses(limit=10)
    assert len(listed) == 1 and listed[0].analysis_kind is AnalysisKind.LOCAL
    assert listed[0].finalization_state is FinalizationState.CANONICAL
    manifest = await service.get_analysis_manifest(listed[0].analysis_id)
    assert manifest.counts.findings == 4
    assert manifest.finalization_state is FinalizationState.CANONICAL
    service.close()


def test_runtime_startup_maps_disclosure_lease_contention_without_secrets(
    tmp_path: Path,
) -> None:
    config, key_path = _write_startup_config(
        tmp_path,
        permitted_tools=["get_source_slice"],
    )
    first = load_privileged_runtime(config, key_path=key_path, clock=lambda: 1)
    try:
        with pytest.raises(
            PrivilegedRuntimeLeaseError,
            match="privileged source-disclosure state is already active",
        ) as exc_info:
            load_privileged_runtime(config, key_path=key_path, clock=lambda: 2)
        message = str(exc_info.value)
        assert str(tmp_path) not in message
        assert "alice" not in message
        assert KEY.decode("ascii") not in message
    finally:
        first.close()
    with load_privileged_runtime(
        config,
        key_path=key_path,
        clock=lambda: 3,
    ) as restarted:
        assert restarted.passive is not None


def test_runtime_startup_maps_unsafe_disclosure_lease_without_path(
    tmp_path: Path,
) -> None:
    config, key_path = _write_startup_config(
        tmp_path,
        permitted_tools=["get_source_slice"],
    )
    principal_tag = hashlib.sha256(b"alice").hexdigest()[:16]
    unsafe_lease = (
        tmp_path
        / "privileged"
        / f"disclosure_ledger_{principal_tag}.seal.lease"
    )
    unsafe_lease.parent.mkdir(parents=True, exist_ok=True)
    unsafe_lease.mkdir()
    with pytest.raises(
        PrivilegedRuntimeLeaseError,
        match="privileged source-disclosure state lease is unavailable",
    ) as exc_info:
        load_privileged_runtime(config, key_path=key_path, clock=lambda: 1)
    assert str(tmp_path) not in str(exc_info.value)
    assert "alice" not in str(exc_info.value)


def test_runtime_context_rejects_a_foreign_process_lease(
    tmp_path: Path,
) -> None:
    config, key_path = _write_startup_config(
        tmp_path,
        permitted_tools=["get_source_slice"],
    )
    runtime = load_privileged_runtime(config, key_path=key_path, clock=lambda: 1)
    journal = runtime.passive._disclosure_journal
    assert journal is not None
    owner_pid = journal._lease_owner_pid
    journal._lease_owner_pid = os.getpid() + 1
    try:
        for context in (runtime.passive, runtime):
            with pytest.raises(
                PrivilegedRuntimeLeaseError,
                match="state lease is unavailable",
            ):
                context.__enter__()
    finally:
        journal._lease_owner_pid = owner_pid
        runtime.close()


@pytest.mark.asyncio
async def test_guard_preserves_safe_error_identity_and_uses_fixed_unexpected_error() -> None:
    async def raise_error(error: Exception) -> None:
        raise error

    safe_error = server_module.PassiveResourceUnavailable()
    with pytest.raises(server_module.PassiveResourceUnavailable) as safe_info:
        await server_module._guard(raise_error(safe_error))
    assert safe_info.value is safe_error

    unexpected_error = RuntimeError("unexpected guard canary")
    with pytest.raises(server_module.PrivilegedToolError) as unexpected_info:
        await server_module._guard(raise_error(unexpected_error))
    assert str(unexpected_info.value) == "internal error"
    assert unexpected_info.value.__cause__ is None
    assert unexpected_info.value.__suppress_context__ is True


def test_runtime_construction_failure_releases_disclosure_lease(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, key_path = _write_startup_config(
        tmp_path,
        permitted_tools=["get_source_slice"],
    )
    original_gateway = runtime_module.JobArtifactGateway

    def fail_gateway(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("injected gateway construction failure")

    monkeypatch.setattr(runtime_module, "JobArtifactGateway", fail_gateway)
    with pytest.raises(RuntimeError, match="injected gateway construction failure"):
        load_privileged_runtime(config, key_path=key_path, clock=lambda: 1)

    monkeypatch.setattr(runtime_module, "JobArtifactGateway", original_gateway)
    with load_privileged_runtime(
        config,
        key_path=key_path,
        clock=lambda: 2,
    ):
        pass


@pytest.mark.asyncio
async def test_load_privileged_service_persists_disclosure_budget_across_restart(tmp_path: Path) -> None:
    # The server wires a per-principal durable ledger, so a committed source-disclosure charge survives
    # rebuilding the service from the same protected config (a process restart). VAL-037 across restart.
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "alice")
    await FindingStore(tmp_path / "job-1").store_report(_report("job-1"))
    config, key_path = _write_startup_config(
        tmp_path,
        permitted_tools=["get_source_slice"],
    )
    # First "process": commit a charge directly on the journal-backed ledger.
    service1 = load_privileged_service(
        config, key_path=key_path, clock=lambda: 1
    )
    slice_engine1 = service1._slice_engine
    assert slice_engine1 is not None
    ledger1 = slice_engine1._ledger
    plan = ledger1.plan(
        principal_id="alice", content_family="famX", total_bytes=1000,
        candidates=[("a", 0, 60)], idempotency_key="k", now=1,
    )
    ledger1.commit(plan.plan_id, plan.items[0].item_id, 1)
    assert ledger1.committed_bytes("alice", "famX") == 60
    service1.close()
    service1.close()
    assert service1._slice_engine is None

    # Second "process": a fresh service from the same config restores the committed charge — not reset.
    service2 = load_privileged_service(
        config, key_path=key_path, clock=lambda: 2
    )
    slice_engine2 = service2._slice_engine
    assert slice_engine2 is not None
    ledger2 = slice_engine2._ledger
    assert ledger2.committed_bytes("alice", "famX") == 60
    service2.close()
