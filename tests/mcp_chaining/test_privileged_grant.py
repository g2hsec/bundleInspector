"""Privileged grant model + validation (doc 09 sec. 6, MCP-AI-021 / MCP-AI-026)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.privileged import GrantError, GrantTier, PrivilegedGrant


def _grant(**overrides: object) -> PrivilegedGrant:
    base: dict[str, object] = {
        "principal_id": "local",
        "tier": GrantTier.PASSIVE,
        "analysis_ids": ("analysis-1", "analysis-2"),
        "permitted_tools": ("get_analysis_manifest", "query_findings"),
        "expiry_epoch_seconds": 1000,
        "nonce": "nonce-1",
        "policy_revision": "policy-1",
    }
    base.update(overrides)
    return PrivilegedGrant.model_validate(base)


def test_grant_authorizes_a_permitted_unexpired_in_scope_call() -> None:
    _grant().authorize(tool="query_findings", analysis_id="analysis-1", now_epoch_seconds=999)


@pytest.mark.parametrize(
    ("tool", "analysis_id", "now_epoch_seconds", "required_tier", "why"),
    [
        ("query_findings", "analysis-1", 1000, GrantTier.PASSIVE, "expired at boundary"),
        ("query_findings", "analysis-1", 1001, GrantTier.PASSIVE, "expired after"),
        ("unlisted_tool", "analysis-1", 500, GrantTier.PASSIVE, "tool not permitted"),
        ("query_findings", "analysis-9", 500, GrantTier.PASSIVE, "analysis not covered"),
        ("query_findings", "analysis-1", 500, GrantTier.COLLABORATION, "wrong tier"),
        ("query_findings", "analysis-1", 500, GrantTier.ACTIVE, "wrong tier active"),
    ],
)
def test_grant_denies(
    tool: str,
    analysis_id: str,
    now_epoch_seconds: int,
    required_tier: GrantTier,
    why: str,
) -> None:
    with pytest.raises(GrantError):
        _grant().authorize(
            tool=tool,
            analysis_id=analysis_id,
            now_epoch_seconds=now_epoch_seconds,
            required_tier=required_tier,
        )


def test_a_passive_grant_never_satisfies_a_collaboration_or_active_requirement() -> None:
    grant = _grant(tier=GrantTier.PASSIVE)
    for tier in (GrantTier.COLLABORATION, GrantTier.ACTIVE):
        with pytest.raises(GrantError):
            grant.authorize(tool="query_findings", analysis_id="analysis-1", now_epoch_seconds=1, required_tier=tier)


def test_grant_predicates() -> None:
    grant = _grant()
    assert grant.permits_tool("query_findings") and not grant.permits_tool("x")
    assert grant.covers_analysis("analysis-2") and not grant.covers_analysis("analysis-3")
    assert grant.is_expired(1000) and not grant.is_expired(999)


def test_grant_is_frozen_and_closed() -> None:
    grant = _grant()
    with pytest.raises(ValidationError):
        grant.__setattr__("principal_id", "attacker")
    with pytest.raises(ValidationError):
        PrivilegedGrant.model_validate(
            {"principal_id": "p", "tier": "passive-privileged", "analysis_ids": [], "permitted_tools": [],
             "expiry_epoch_seconds": 1, "nonce": "n", "policy_revision": "r", "escalate": True}
        )


@pytest.mark.parametrize("bad_expiry", [True, 1.5, -1, "10"])
def test_grant_expiry_is_a_strict_non_negative_int(bad_expiry: object) -> None:
    with pytest.raises(ValidationError):
        _grant(expiry_epoch_seconds=bad_expiry)
