"""Closed capability-v2 truthfulness locks for privileged source disclosure."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from bundleInspector.mcp_server.contract.capabilities import (
    CAPABILITIES_SCHEMA_VERSION,
    CapabilityDocument,
    build_capability_document,
    build_privileged_capability_document,
)
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.source_slice import (
    SourceSliceEngine,
    SourceSliceError,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_MIB = 1024 * 1024


class _CountingProvider:
    def __init__(self) -> None:
        self.calls = 0

    async def get_source_bytes(self, content_hash: str) -> bytes | None:
        del content_hash
        self.calls += 1
        return None


def _limit_payload(*, privileged: bool) -> dict[str, object]:
    document = (
        build_privileged_capability_document()
        if privileged
        else build_capability_document()
    )
    return document.model_dump(mode="json")["limits"]


def test_capability_contract_is_closed_v2_without_v1_fallback() -> None:
    assert CAPABILITIES_SCHEMA_VERSION == "mcp-ai-capabilities-2"
    document = build_privileged_capability_document()
    assert document.schema_version == "mcp-ai-capabilities-2"
    assert document.envelope_schema_versions["capabilities"] == "mcp-ai-capabilities-2"

    legacy = document.model_dump(mode="json")
    legacy["schema_version"] = "mcp-ai-capabilities-1"
    with pytest.raises(ValidationError):
        CapabilityDocument.model_validate(legacy)


def test_public_capability_projects_future_source_limits_and_normative_profiles() -> None:
    assert _limit_payload(privileged=False) == {
        **{
            "page_items": {"default": 50, "hard_max": 100},
            "cursor_length_bytes_max": 4096,
            "filter_literal_scalars_max": 256,
            "finding_ids_per_batch": {"default": 20, "hard_max": 100},
            "source_lines_before_after_default": {"before": 10, "after": 10},
            "source_lines_before_after_max": {"before": 50, "after": 50},
            "source_slice_text_bytes": {"default": 4096, "hard_max": 16384},
            "flow_depth": {"default": 4, "hard_max": 8},
            "flow_nodes": {"default": 100, "hard_max": 200},
            "flow_edges": {"default": 200, "hard_max": 400},
            "provenance_records": {"default": 50, "hard_max": 200},
            "completeness_issues": {"default": 100, "hard_max": 500},
            "combined_read_payload_bytes": {"default": 65536, "hard_max": 262144},
            "combined_context_token_estimate": {"default": 8000, "hard_max": 16000},
            "passive_server_execution_seconds_max": 5,
        },
        "source_artifact_plaintext_bytes_max": None,
        "source_authority_aggregate_scan_bytes_max": None,
        "normalized_source_lines_max": None,
        "source_disclosure_candidates": {"default": 20, "hard_max": 20},
        "source_disclosure_unique_budget": {
            "default": {
                "percentage": 10,
                "percentage_rounding": "floor",
                "absolute_cap_bytes": 64 * 1024,
                "combination": "minimum",
                "never_full": True,
            },
            "hard_max": {
                "percentage": 20,
                "percentage_rounding": "floor",
                "absolute_cap_bytes": 256 * 1024,
                "combination": "minimum",
                "never_full": True,
            },
        },
        "source_disclosure_outstanding_plans": {"default": 1, "hard_max": 4},
        "source_disclosure_plan_ttl_seconds": {"default": 30, "hard_max": 60},
    }


def test_privileged_capability_projects_exact_enforced_source_limits() -> None:
    limits = _limit_payload(privileged=True)
    assert limits["source_artifact_plaintext_bytes_max"] == 64 * _MIB
    assert limits["source_authority_aggregate_scan_bytes_max"] == 64 * _MIB
    assert limits["normalized_source_lines_max"] == 1_000_000
    assert limits["source_disclosure_candidates"] == {"default": 20, "hard_max": 20}
    assert limits["source_disclosure_unique_budget"] == {
        "default": {
            "percentage": 10,
            "percentage_rounding": "floor",
            "absolute_cap_bytes": 64 * 1024,
            "combination": "minimum",
            "never_full": True,
        },
        "hard_max": {
            "percentage": 10,
            "percentage_rounding": "floor",
            "absolute_cap_bytes": 64 * 1024,
            "combination": "minimum",
            "never_full": True,
        },
    }
    assert limits["source_disclosure_outstanding_plans"] == {
        "default": 1,
        "hard_max": 1,
    }
    assert limits["source_disclosure_plan_ttl_seconds"] == {
        "default": 30,
        "hard_max": 30,
    }


def test_one_source_limit_owner_matches_every_runtime_consumer() -> None:
    assert importlib.util.find_spec("bundleInspector.core.source_limits") is not None
    source_limits = importlib.import_module("bundleInspector.core.source_limits")
    artifact_store = importlib.import_module("bundleInspector.storage.artifact_store")
    authority = importlib.import_module(
        "bundleInspector.storage.source_redaction_authority"
    )
    normalized_source = importlib.import_module(
        "bundleInspector.storage.normalized_source"
    )
    source_slice = importlib.import_module(
        "bundleInspector.mcp_server.privileged.source_slice"
    )
    disclosure = importlib.import_module(
        "bundleInspector.mcp_server.privileged.disclosure"
    )
    service = importlib.import_module(
        "bundleInspector.mcp_server.privileged.service"
    )
    server = importlib.import_module(
        "bundleInspector.mcp_server.privileged.server"
    )
    wire = importlib.import_module(
        "bundleInspector.mcp_server.privileged.wire"
    )
    source_contract = importlib.import_module(
        "bundleInspector.mcp_server.contract.source"
    )

    assert (
        artifact_store._MAX_EXACT_JS_BYTES
        == source_slice._MAX_SOURCE_ARTIFACT_BYTES
        == source_limits.SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
    )
    assert (
        authority.MAX_SOURCE_AUTHORITY_SCAN_BYTES
        == source_limits.SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX
    )
    assert (
        normalized_source.MAX_NORMALIZED_SOURCE_LINES
        == source_slice._MAX_SOURCE_LINES
        == source_limits.NORMALIZED_SOURCE_LINES_MAX
    )
    assert (
        source_slice.MAX_CANDIDATES
        == disclosure._MAX_CANDIDATES
        == service._MAX_DISCLOSURE_CANDIDATES
        == source_limits.SOURCE_DISCLOSURE_CANDIDATES_MAX
    )
    for consumer in (source_contract, service, server, source_slice, disclosure, wire):
        assert "SOURCE_DISCLOSURE_CANDIDATES_MAX" in inspect.getsource(consumer)

    candidate_max = source_limits.SOURCE_DISCLOSURE_CANDIDATES_MAX
    server_schema = TypeAdapter(server._DisclosureCandidates).json_schema()
    assert server_schema["maxItems"] == candidate_max
    item_schema = source_contract.DisclosurePlanItemView.model_json_schema()
    assert item_schema["properties"]["anchor_refs"]["maxItems"] == candidate_max
    plan_schema = source_contract.DisclosurePlanView.model_json_schema()
    assert plan_schema["properties"]["items"]["maxItems"] == candidate_max
    assert plan_schema["properties"]["rejected"]["maxItems"] == candidate_max
    wire_schema = wire.WireRequestContext.model_json_schema()
    wire_candidate_schema = wire_schema["properties"]["candidate_anchor_refs"]
    assert any(
        branch.get("maxItems") == candidate_max
        for branch in wire_candidate_schema["anyOf"]
    )
    assert (
        source_contract.DEFAULT_DISCLOSURE_BUDGET_CAP_BYTES
        == disclosure._DEFAULT_CAP
        == source_limits.SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES
    )
    assert (
        source_contract.HARD_DISCLOSURE_BUDGET_CAP_BYTES
        == disclosure._HARD_CAP
        == source_limits.SOURCE_DISCLOSURE_HARD_CAP_BYTES
    )
    assert (
        disclosure.DEFAULT_PLAN_TTL_SECONDS
        == source_limits.SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS
    )
    assert (
        disclosure.MAX_PLAN_TTL_SECONDS
        == source_limits.SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS
    )

    for total_bytes in (0, 1, 2, 10, 11, 65_536, 64 * _MIB):
        for hard in (False, True):
            expected = source_limits.source_disclosure_budget(
                total_bytes,
                hard=hard,
            )
            assert disclosure.disclosure_budget(total_bytes, hard=hard) == expected
            assert source_contract._disclosure_budget(total_bytes, hard=hard) == expected


def test_64_mib_plus_one_is_rejected_before_provider_read_or_source_allocation() -> None:
    provider = _CountingProvider()
    engine = SourceSliceEngine(
        signing_key=b"k" * 32,
        principal_id="principal",
        policy_revision="policy-v1",
        provider=provider,
        ledger=SourceDisclosureLedger(),
    )

    engine.issue_anchor(
        analysis_id="analysis",
        content_hash="a" * 64,
        line=1,
        finding_id="finding",
        artifact_job="job",
        artifact_size=64 * _MIB,
    )
    with pytest.raises(SourceSliceError, match="artifact scope is invalid"):
        engine.issue_anchor(
            analysis_id="analysis",
            content_hash="a" * 64,
            line=1,
            finding_id="finding",
            artifact_job="job",
            artifact_size=(64 * _MIB) + 1,
        )
    assert provider.calls == 0


def test_perf_003_remains_an_explicit_not_met_release_blocker() -> None:
    matrix = (
        REPO_ROOT
        / "next_plan"
        / "mcp_ai_burp_chaining"
        / "11_MCP_CHAINING_VALIDATION_MATRIX.md"
    ).read_text(encoding="utf-8")
    checklist = (REPO_ROOT / "docs" / "IMPLEMENTATION_CHECKLIST.md").read_text(
        encoding="utf-8"
    )
    marker = "PERF-003: `NOT_MET`"
    assert marker in matrix
    assert marker in checklist
    assert "100 MiB" in matrix
    assert "32 MiB" in matrix
