"""Smoke-test the installed privileged MCP entry point with a signed exact-report profile."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import tempfile
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.types import CallToolResult, TextResourceContents
from pydantic import AnyUrl

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.mcp_server.privileged.config_security import (
    create_config_key,
    write_signed_config,
)
from bundleInspector.mcp_server.privileged.startup_config import (
    STARTUP_PAYLOAD_SCHEMA_VERSION,
    PrivilegedStartupConfig,
    materialize_startup_config_bindings,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessStatus,
    Report,
)

_RAW_JOB_ID = "installed-privileged-job-1"
_RAW_REPORT_ID = "installed-privileged-report-1"
_PASSIVE_TOOLS = frozenset({
    "get_capabilities",
    "list_authorized_analyses",
    "get_analysis_manifest",
    "query_findings",
    "get_finding_context",
    "get_completeness",
    "plan_source_disclosure",
    "get_source_slice",
    "cancel_source_disclosure_plan",
    "get_provenance",
    "get_correlation_neighborhood",
    "get_request_contract",
    "get_flow_path",
})
_COLLABORATION_TOOLS = frozenset({
    "create_validation_handoff",
    "get_collaboration_manifest",
    "append_validation_evidence",
    "query_validation_evidence",
    "append_feedback_assessment",
    "get_feedback_overlay",
})


def _content_json(result: CallToolResult) -> dict[str, object]:
    payload = json.loads(
        "".join(item.text for item in result.content if hasattr(item, "text"))
    )
    if not isinstance(payload, dict):
        raise AssertionError("installed privileged MCP returned a non-object payload")
    if result.structuredContent != payload:
        raise AssertionError("installed privileged MCP text/structured payloads differ")
    return payload


def _assert_no_protected_data(payload: object, *, operation: str) -> None:
    encoded = json.dumps(payload, sort_keys=True)
    if (
        _RAW_JOB_ID in encoded
        or _RAW_REPORT_ID in encoded
        or "INSTALLED_PRIVATE_CANARY" in encoded
    ):
        raise AssertionError(f"installed privileged {operation} exposed protected data")


def _successful_content_json(
    result: CallToolResult,
    *,
    operation: str,
) -> dict[str, object]:
    payload = _content_json(result)
    _assert_no_protected_data(payload, operation=operation)
    if result.isError:
        raise AssertionError(f"installed privileged {operation} failed")
    return payload


def _object_field(
    payload: dict[str, object],
    field: str,
    *,
    operation: str,
) -> dict[str, object]:
    value = payload.get(field)
    if not isinstance(value, dict):
        raise AssertionError(f"installed privileged {operation} is malformed")
    return value


def _capability_names(
    payload: dict[str, object],
    *,
    operation: str,
) -> tuple[str, ...]:
    tools = payload.get("tools")
    if not isinstance(tools, list):
        raise AssertionError(f"installed privileged {operation} is malformed")
    names: list[str] = []
    for row in tools:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise AssertionError(f"installed privileged {operation} is malformed")
        names.append(row["name"])
    return tuple(names)


def _assert_disabled_by_default(entrypoint: Path) -> None:
    environment = os.environ.copy()
    environment.pop("BUNDLEINSPECTOR_PRIVILEGED_CONFIG", None)
    environment.pop("BUNDLEINSPECTOR_PRIVILEGED_CONFIG_KEY", None)
    result = subprocess.run(
        [str(entrypoint)],
        capture_output=True,
        check=False,
        env=environment,
        text=True,
        timeout=30,
    )
    if result.returncode == 0 or result.stdout != "" or "disabled by default" not in result.stderr:
        raise AssertionError("installed privileged MCP did not fail closed without config")


async def _write_bound_config(work_path: Path) -> tuple[Path, Path]:
    cache_path = work_path / "cache"
    config_path = work_path / "protected.json"
    key_path = work_path / "protected.key"
    cache_path.mkdir()
    repository = JobRepository(cache_path)
    repository.register_owner(_RAW_JOB_ID, "local")
    report = Report(
        id=_RAW_REPORT_ID,
        job_id=_RAW_JOB_ID,
        seed_urls=["https://example.invalid/owned.js?token=INSTALLED_PRIVATE_CANARY"],
        completeness=AnalysisCompleteness(status=CompletenessStatus.COMPLETE),
    )
    finalize_report(report)
    report.compute_summary()
    await FindingStore(cache_path / report.job_id).store_report(report)

    analysis = {
        "raw_key": report.job_id,
        "report_id": report.id,
        "analysis_kind": "local",
    }
    profile = PrivilegedStartupConfig.model_validate({
        "schema_version": STARTUP_PAYLOAD_SCHEMA_VERSION,
        "cache_dir": str(cache_path),
        "passive": {
            "grant": {
                "principal_id": "local",
                "tier": "passive-privileged",
                "analysis_ids": [report.job_id],
                "permitted_tools": sorted(_PASSIVE_TOOLS - {"get_capabilities"}),
                "expiry_epoch_seconds": 10**12,
                "nonce": "installed-passive-nonce",
                "policy_revision": "installed-passive-policy-v1",
            },
            "analyses": [analysis],
        },
        "collaboration": {
            "grant": {
                "principal_id": "local",
                "tier": "collaboration-privileged",
                "analysis_ids": [report.job_id],
                "permitted_tools": sorted(_COLLABORATION_TOOLS),
                "expiry_epoch_seconds": 10**12 - 1,
                "nonce": "installed-collaboration-nonce",
                "policy_revision": "installed-collaboration-policy-v1",
            },
            "analyses": [{
                **analysis,
                "scope_claim_ref": "installed-owned-scope",
                "scope_claim_revision": "installed-owned-scope-v1",
                "allowed_producer_modes": ["passive_observation"],
                "local_target_mappings": [],
            }],
        },
    })
    key = create_config_key(key_path)
    bound = await materialize_startup_config_bindings(
        profile,
        master_config_key=key,
    )
    write_signed_config(bound.model_dump(mode="json"), path=config_path, key=key)
    return config_path, key_path


async def _smoke(entrypoint: Path) -> int:
    _assert_disabled_by_default(entrypoint)
    with tempfile.TemporaryDirectory() as work_dir:
        work_path = Path(work_dir)
        config_path, key_path = await _write_bound_config(work_path)
        stderr_path = work_path / "privileged-stderr.log"
        parameters = StdioServerParameters(
            command=str(entrypoint),
            args=[
                "--config",
                str(config_path),
                "--config-key",
                str(key_path),
                "--transport",
                "stdio",
            ],
        )
        with stderr_path.open("w", encoding="utf-8") as errlog:
            async with stdio_client(parameters, errlog=errlog) as streams:
                async with ClientSession(*streams) as client:
                    await client.initialize()
                    tools = await client.list_tools()
                    names = {tool.name for tool in tools.tools}
                    expected = _PASSIVE_TOOLS | _COLLABORATION_TOOLS
                    if len(expected) != 19:
                        raise AssertionError("installed privileged expected tool set is invalid")
                    if len(tools.tools) != len(expected) or names != expected:
                        raise AssertionError(
                            f"installed privileged MCP tools differ: {sorted(names)!r}"
                        )
                    capability = await client.read_resource(
                        AnyUrl("bundleinspector://capabilities")
                    )
                    if len(capability.contents) != 1:
                        raise AssertionError("installed capability resource is malformed")
                    capability_content = capability.contents[0]
                    if not isinstance(capability_content, TextResourceContents):
                        raise AssertionError("installed capability resource is malformed")
                    capability_payload = json.loads(capability_content.text)
                    if not isinstance(capability_payload, dict):
                        raise AssertionError("installed capability resource is malformed")
                    _assert_no_protected_data(
                        capability_payload,
                        operation="capability resource",
                    )
                    resource_names = _capability_names(
                        capability_payload,
                        operation="capability resource tool registry",
                    )
                    if len(resource_names) != len(expected) or set(resource_names) != expected:
                        raise AssertionError("installed capability tool registry is incomplete")

                    capability_result = await client.call_tool("get_capabilities", {})
                    capability_envelope = _successful_content_json(
                        capability_result,
                        operation="capability query",
                    )
                    capability_data = _object_field(
                        capability_envelope,
                        "data",
                        operation="capability query",
                    )
                    tool_capability_names = _capability_names(
                        capability_data,
                        operation="capability query tool registry",
                    )
                    if (
                        len(tool_capability_names) != len(expected)
                        or set(tool_capability_names) != expected
                    ):
                        raise AssertionError(
                            "installed capability query tool registry is incomplete"
                        )

                    listed = await client.call_tool(
                        "list_authorized_analyses",
                        {"limit": 10},
                    )
                    listed_envelope = _successful_content_json(
                        listed,
                        operation="authorized-analysis query",
                    )
                    listed_data = _object_field(
                        listed_envelope,
                        "data",
                        operation="authorized-analysis query",
                    )
                    analyses = listed_data.get("analyses")
                    if not isinstance(analyses, list) or len(analyses) != 1:
                        raise AssertionError("installed authorized-analysis query is malformed")
                    analysis = analyses[0]
                    if not isinstance(analysis, dict):
                        raise AssertionError("installed authorized-analysis query is malformed")
                    analysis_id = analysis.get("analysis_id")
                    if not isinstance(analysis_id, str):
                        raise AssertionError("installed authorized-analysis ID is malformed")

                    manifest_result = await client.call_tool(
                        "get_analysis_manifest",
                        {"analysis_id": analysis_id},
                    )
                    manifest_envelope = _successful_content_json(
                        manifest_result,
                        operation="analysis-manifest query",
                    )
                    manifest_data = _object_field(
                        manifest_envelope,
                        "data",
                        operation="analysis-manifest query",
                    )
                    analysis_ref = _object_field(
                        manifest_data,
                        "ref",
                        operation="analysis-manifest query",
                    )
                    analysis_revision = analysis_ref.get("analysis_revision")
                    if not isinstance(analysis_revision, str):
                        raise AssertionError("installed analysis revision is malformed")

                    collaboration_result = await client.call_tool(
                        "get_collaboration_manifest",
                        {
                            "analysis_id": analysis_id,
                            "expected_analysis_revision": analysis_revision,
                        },
                    )
                    _successful_content_json(
                        collaboration_result,
                        operation="collaboration-manifest query",
                    )
                    observed_tool_count = len(tools.tools)
        stderr = stderr_path.read_text(encoding="utf-8")
        if (
            _RAW_JOB_ID in stderr
            or _RAW_REPORT_ID in stderr
            or "INSTALLED_PRIVATE_CANARY" in stderr
        ):
            raise AssertionError("installed privileged stderr exposed protected data")
        return observed_tool_count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entrypoint", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    args = parser.parse_args()
    if not args.entrypoint.is_file():
        raise SystemExit("installed privileged MCP entry point is missing")
    if args.timeout_seconds <= 0:
        raise SystemExit("timeout must be positive")
    observed_tool_count = asyncio.run(
        asyncio.wait_for(_smoke(args.entrypoint), timeout=args.timeout_seconds)
    )
    print(json.dumps({"passed": True, "tool_count": observed_tool_count}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
