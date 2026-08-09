"""Privileged grant model and validation (doc 09 sec. 6, MCP-AI-021 / MCP-AI-026).

A grant binds a principal to a tier, an explicit analysis set, permitted tools, expiry, nonce, and a
policy revision. Grants are provisioned only from a protected startup profile or an authenticated
control plane — never from a model-controlled tool argument (that isolation is enforced at the service
layer, sub-increment 2c). This module is the pure auth primitive: construction + validation, with no
I/O and no runtime state.
"""

from __future__ import annotations

from enum import Enum

from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt

__all__ = ["GrantError", "GrantTier", "PrivilegedGrant"]


class GrantError(Exception):
    """Raised when a grant does not authorize an operation.

    Internal messages are specific; the service layer collapses every denial to one indistinguishable
    error before it crosses the MCP boundary (doc 09 sec. 8.2).
    """


class GrantTier(str, Enum):
    """The privilege tiers a grant may bind (doc 09 sec. 6). Public is not a grant tier."""

    PASSIVE = "passive-privileged"
    COLLABORATION = "collaboration-privileged"
    ACTIVE = "active-privileged"


class PrivilegedGrant(ContractModel):
    """An immutable least-privilege grant.

    ``analysis_ids`` and ``permitted_tools`` are the explicit allowlists; membership alone authorizes.
    ``expiry_epoch_seconds`` is an exact integer (the canonical serializer rejects floats). The grant is
    a data object; it is never constructed from model input.
    """

    principal_id: str
    tier: GrantTier
    analysis_ids: tuple[str, ...]
    permitted_tools: tuple[str, ...]
    expiry_epoch_seconds: StrictNonNegativeInt
    nonce: str
    policy_revision: str

    def is_expired(self, now_epoch_seconds: int) -> bool:
        return now_epoch_seconds >= self.expiry_epoch_seconds

    def permits_tool(self, tool: str) -> bool:
        return tool in self.permitted_tools

    def covers_analysis(self, analysis_id: str) -> bool:
        return analysis_id in self.analysis_ids

    def authorize(
        self,
        *,
        tool: str,
        analysis_id: str,
        now_epoch_seconds: int,
        required_tier: GrantTier = GrantTier.PASSIVE,
    ) -> None:
        """Raise :class:`GrantError` unless this grant authorizes ``tool`` on ``analysis_id`` now.

        Checks are ordered tier -> expiry -> tool -> analysis so a wrong-tier or expired grant is
        rejected before any per-object reasoning. A passive grant can never satisfy a collaboration or
        active ``required_tier``.
        """
        if self.tier is not required_tier:
            raise GrantError("grant tier does not authorize this operation")
        if self.is_expired(now_epoch_seconds):
            raise GrantError("grant is expired")
        if not self.permits_tool(tool):
            raise GrantError("tool is not permitted by this grant")
        if not self.covers_analysis(analysis_id):
            raise GrantError("analysis is not covered by this grant")
