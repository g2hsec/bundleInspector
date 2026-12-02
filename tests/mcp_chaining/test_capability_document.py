"""VAL-002 — current-versus-target capability output.

The capability document must express shipped, disabled, experimental, and future capabilities as
distinct machine-readable states and never describe an unimplemented capability as usable.
"""

from __future__ import annotations

import json
from pathlib import Path

from bundleInspector.mcp_server.contract import (
    ANALYSIS_SCHEMA_VERSION,
    CapabilityTier,
    TierState,
    build_capability_document,
    canonical_json_text,
    parse_strict_json,
)
from bundleInspector.mcp_server.contract.capabilities import CAPABILITIES_SCHEMA_VERSION

GOLDEN = Path(__file__).parent / "golden" / "capability_document.public.json"

_SHIPPED_PUBLIC_TOOLS = {"list_jobs", "get_report_page", "get_job_status"}


def test_capability_document_matches_committed_golden() -> None:
    document = build_capability_document().model_dump(mode="json")
    assert document == json.loads(GOLDEN.read_text(encoding="utf-8"))


def test_document_is_canonical_round_trippable() -> None:
    document = build_capability_document().model_dump(mode="json")
    canonical = canonical_json_text(document)
    assert parse_strict_json(canonical.encode("utf-8")) == document


def test_all_four_capability_states_are_distinct() -> None:
    assert {state.value for state in TierState} == {
        "shipped",
        "disabled_until_grant",
        "experimental",
        "future",
    }


def test_document_uses_multiple_distinct_states_honestly() -> None:
    """VAL-002: the document itself must distinguish states, not merely define the enum."""
    document = build_capability_document()
    used = {tier.state for tier in document.tiers}
    used |= {tool.state for tool in document.tools}
    used |= {resource.state for resource in document.resources}
    used.add(document.task_support.state)
    # The current honest state uses shipped, future, and experimental as genuinely distinct states.
    assert {TierState.SHIPPED, TierState.FUTURE, TierState.EXPERIMENTAL} <= used
    # `shipped` appears only on the public tier — no privileged capability is shipped.
    shipped_tiers = {tier.tier for tier in document.tiers if tier.state == TierState.SHIPPED}
    assert shipped_tiers == {CapabilityTier.PUBLIC}


def test_shipped_public_tools_are_exactly_the_three_read_only_tools() -> None:
    document = build_capability_document()
    shipped = {
        tool.name
        for tool in document.tools
        if tool.tier == CapabilityTier.PUBLIC and tool.state == TierState.SHIPPED
    }
    assert shipped == _SHIPPED_PUBLIC_TOOLS


def test_no_privileged_capability_is_advertised_as_usable() -> None:
    document = build_capability_document()
    # Every privileged tier is future (not implemented), never shipped/disabled_until_grant.
    for tier in document.tiers:
        if tier.tier != CapabilityTier.PUBLIC:
            assert tier.state == TierState.FUTURE
    # No tool outside the shipped public three is marked usable.
    for tool in document.tools:
        if tool.name not in _SHIPPED_PUBLIC_TOOLS:
            assert tool.state in {TierState.FUTURE, TierState.EXPERIMENTAL}
    for resource in document.resources:
        if resource.uri_template != "bundleinspector://jobs/{job_id}":
            assert resource.state in {TierState.FUTURE, TierState.EXPERIMENTAL}


def test_tasks_are_experimental_and_active_is_disabled() -> None:
    document = build_capability_document()
    assert document.task_support.state == TierState.EXPERIMENTAL
    assert document.task_support.supported is False
    assert document.active_policy.state == "disabled"


def test_protocol_baseline_and_schema_versions_are_declared() -> None:
    document = build_capability_document()
    assert document.protocol_baseline == "2025-11-25"
    assert document.schema_version == CAPABILITIES_SCHEMA_VERSION
    assert ANALYSIS_SCHEMA_VERSION == "mcp-ai-analysis-9"
    assert document.envelope_schema_versions == {
        "success": "mcp-ai-1",
        "error": "mcp-ai-error-1",
        "capabilities": "mcp-ai-capabilities-2",
        "analysis": ANALYSIS_SCHEMA_VERSION,
    }
