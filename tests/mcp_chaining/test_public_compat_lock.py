"""VAL-001 / VAL-003(public) / VAL-025(public) - public surface/migration lock.

Phase I0 adds the contract package as an isolated, additive sidecar. These tests prove the shipped
public MCP keeps exactly three tools and one resource with zero privileged-package coupling. The
    public-v4 test separately locks the intentional response migration instead of claiming v3 byte or
    semantic compatibility.
"""

from __future__ import annotations

import inspect

import pytest

import bundleInspector.mcp_server.server as server_module
import bundleInspector.mcp_server.service as service_module
from bundleInspector.mcp_server.contract import (
    CapabilityTier,
    TierState,
    build_capability_document,
)

_SHIPPED_PUBLIC_TOOLS = {"list_jobs", "get_report_page", "get_job_status"}
_SHIPPED_PUBLIC_RESOURCES = {"bundleinspector://jobs/{job_id}"}
# Any of these appearing on the public service would mean a privileged tier leaked into it.
_PRIVILEGED_METHOD_MARKERS = (
    "grant",
    "handoff",
    "slice",
    "challenge",
    "proof",
    "capabilities",
    "manifest",
    "provenance",
    "flow",
    "correlation",
)


def _assert_v4_revision(value: object) -> None:
    assert isinstance(value, str)
    assert len(value) == 64
    assert set(value) <= set("0123456789abcdef")


def test_public_runtime_has_no_contract_coupling() -> None:
    """The shipped public server/service must not import the privileged contract package."""
    for module in (server_module, service_module):
        assert "mcp_server.contract" not in inspect.getsource(module)


def test_public_service_exposes_no_privileged_surface() -> None:
    from bundleInspector.mcp_server.service import MCPService

    public_methods = {
        name
        for name in dir(MCPService)
        if not name.startswith("_") and callable(getattr(MCPService, name, None))
    }
    assert public_methods == {"list_jobs", "get_report_page", "get_job_status"}
    for method in public_methods:
        for marker in _PRIVILEGED_METHOD_MARKERS:
            assert marker not in method


@pytest.mark.asyncio
async def test_shipped_surface_equals_capability_documents_shipped_public_tools(tmp_path) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.server import create_server
    from bundleInspector.mcp_server.service import MCPService
    from bundleInspector.storage.job_repository import JobRepository

    server = create_server(MCPService(JobRepository(tmp_path)))
    async with memory.create_connected_server_and_client_session(server) as client:
        tools = (await client.list_tools()).tools
        tool_names = {tool.name for tool in tools}
        for tool in tools:
            assert tool.outputSchema is not None
            assert tool.outputSchema.get("type") == "object"
            assert tool.outputSchema.get("additionalProperties") is True
        templates = {
            template.uriTemplate
            for template in (await client.list_resource_templates()).resourceTemplates
        }

    document = build_capability_document()
    shipped_tools = {
        tool.name
        for tool in document.tools
        if tool.tier == CapabilityTier.PUBLIC and tool.state == TierState.SHIPPED
    }
    shipped_resources = {
        resource.uri_template
        for resource in document.resources
        if resource.tier == CapabilityTier.PUBLIC and resource.state == TierState.SHIPPED
    }

    assert tool_names == shipped_tools == _SHIPPED_PUBLIC_TOOLS
    assert templates == shipped_resources == _SHIPPED_PUBLIC_RESOURCES


@pytest.mark.asyncio
@pytest.mark.parametrize("old_version", [3, 4, 5])
async def test_public_v4_response_and_v3_cursor_migration_contract(tmp_path, old_version) -> None:
    from bundleInspector.mcp_server.service import MCPService
    from bundleInspector.reporter.public_view import CursorError
    from bundleInspector.storage.finding_store import FindingStore
    from bundleInspector.storage.job_repository import JobRepository
    from bundleInspector.storage.models import Report

    (tmp_path / ".public-view-key").write_bytes(b"k" * 32)
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    repository.register_owner("job-2", "local")
    report = Report(id="report-1", job_id="job-1")
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)

    listed = await service.list_jobs(limit=10)
    assert listed["schema_version"] == 6
    _assert_v4_revision(listed["revision"])
    assert all(row["schema_version"] == 6 for row in listed["jobs"])
    report_row = next(row for row in listed["jobs"] if row.get("report_id") is not None)
    status = await service.get_job_status(str(report_row["job_id"]))
    assert status["schema_version"] == 6
    page = await service.get_report_page(str(report_row["job_id"]), limit=1)
    assert page["schema_version"] == 6
    _assert_v4_revision(page["revision"])

    principal_binding = service._public_id("principal", service.principal_id)
    public_v3_job_cursor = service._encode_cursor({
        "schema_version": old_version,
        "kind": "jobs",
        "revision": listed["revision"],
        "limit": 1,
        "principal": principal_binding,
        "offset": 1,
    })
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=1, cursor=public_v3_job_cursor)

    prepared_v4 = service.projector.prepare_report(
        report,
        principal_id=service.principal_id,
    )
    public_v3_report_cursor = service.projector._encode_cursor({
        "schema_version": old_version,
        "kind": "report",
        "report_id": prepared_v4.report_id,
        "revision": prepared_v4.revision,
        "page_kind": "findings",
        "limit": 1,
        "principal": prepared_v4.principal_binding,
        "offset": 0,
    })
    with pytest.raises(CursorError, match="revision"):
        service.projector.project_prepared(
            prepared_v4,
            page_kind="findings",
            limit=1,
            cursor=public_v3_report_cursor,
        )

    legacy_job_cursor = service._encode_cursor({
        "kind": "jobs",
        "revision": "a" * 24,
        "limit": 1,
        "principal": principal_binding,
        "offset": 1,
    })
    with pytest.raises(ValueError, match="revision") as job_error:
        await service.list_jobs(limit=1, cursor=legacy_job_cursor)
    assert "restart pagination without a cursor" in str(job_error.value)

    prepared = service.projector.prepare_report(report, principal_id=service.principal_id)
    legacy_report_cursor = service.projector._encode_cursor({
        "report_id": prepared.report_id,
        "revision": "b" * 24,
        "page_kind": "findings",
        "limit": 1,
        "principal": prepared.principal_binding,
        "offset": 0,
    })
    with pytest.raises(CursorError, match="revision") as report_error:
        service.projector.project_prepared(
            prepared,
            page_kind="findings",
            limit=1,
            cursor=legacy_report_cursor,
        )
    assert "restart pagination without a cursor" in str(report_error.value)
