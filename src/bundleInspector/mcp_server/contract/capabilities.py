"""Capability-negotiation document (doc 09 sec. 7.1 ``MCP-AI-005`` / sec. 9.2, ``VAL-002``).

The document reports which tiers, tools, resources, analysis modes, limits, schema versions, task
support, and active-action policy the server actually offers, using four distinct machine-readable
states so a client can never mistake a not-yet-implemented capability for a usable one.

Phase I0 builds this as a pure, tested contract artifact; it is **not** wired into the shipped public
server (see the phase plan). As later phases land, each capability's ``state`` flips from ``future`` to
``shipped`` / ``disabled_until_grant`` together with its golden.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from bundleInspector.mcp_server.contract.analysis import ANALYSIS_SCHEMA_VERSION
from bundleInspector.mcp_server.contract.base import ContractModel
from bundleInspector.mcp_server.contract.collaboration import COLLABORATION_SCHEMA_VERSION
from bundleInspector.mcp_server.contract.envelopes import (
    ERROR_SCHEMA_VERSION,
    SUCCESS_SCHEMA_VERSION,
    CapabilityTier,
)
from bundleInspector.mcp_server.contract.limits import (
    EFFECTIVE_LIMITS,
    PRIVILEGED_EFFECTIVE_LIMITS,
    EffectiveLimits,
)

__all__ = [
    "CAPABILITIES_SCHEMA_VERSION",
    "ActivePolicy",
    "AnalysisModeDescriptor",
    "CapabilityDocument",
    "ResourceDescriptor",
    "TaskSupport",
    "TierDescriptor",
    "TierState",
    "ToolDescriptor",
    "build_capability_document",
    "build_privileged_capability_document",
]

# Passive-tier tools served by the privileged server (doc 09 sec. 9.2).
_PASSIVE_TOOLS: tuple[tuple[str, str], ...] = (
    ("list_authorized_analyses", "List privileged analyses this grant authorizes, by opaque id."),
    ("get_analysis_manifest", "Pin an analysis: revisions, counts, feature availability, completeness."),
    ("query_findings", "Deterministically filter/sort/paginate finding summaries (no regex)."),
    ("get_finding_context", "One finding summary plus typed availability links to its evidence."),
    ("get_completeness", "Report/stage completeness so reduced coverage is never a clean result."),
    ("plan_source_disclosure", "Atomically reserve bounded spans from opaque AEAD source anchors."),
    ("get_source_slice", "Fetch one reserved, credential-redacted UTF-8 source slice."),
    ("cancel_source_disclosure_plan", "Release a disclosure plan's uncommitted reservations."),
    ("get_provenance", "Collector/parser/sourcemap/load-context records (no absolute paths)."),
    ("get_correlation_neighborhood", "Bounded correlation-graph expansion around finding/correlation refs."),
    (
        "get_request_contract",
        "Credential-free reconstructed request contract for a replayable HTTP finding.",
    ),
    ("get_flow_path", "Ordered credential-free source->sink data-flow path for a taint finding."),
)

_COLLABORATION_TOOLS: tuple[tuple[str, str], ...] = (
    ("create_validation_handoff", "Create a vendor-neutral, non-authorizing validation handoff."),
    ("get_collaboration_manifest", "Read the current append-only external-evidence lineage head."),
    ("append_validation_evidence", "Append bounded caller-asserted external observations."),
    ("query_validation_evidence", "Query immutable external observations at an exact evidence revision."),
    ("append_feedback_assessment", "Append a cited supports/refutes/inconclusive overlay assessment."),
    ("get_feedback_overlay", "Read revision-pinned feedback without changing detector output."),
)

CAPABILITIES_SCHEMA_VERSION: Literal["mcp-ai-capabilities-2"] = "mcp-ai-capabilities-2"


class TierState(str, Enum):
    """The four distinct implementation states of a capability (``VAL-002``)."""

    SHIPPED = "shipped"
    DISABLED_UNTIL_GRANT = "disabled_until_grant"
    EXPERIMENTAL = "experimental"
    FUTURE = "future"


class TierDescriptor(ContractModel):
    tier: CapabilityTier
    state: TierState


class ToolDescriptor(ContractModel):
    name: str
    tier: CapabilityTier
    state: TierState
    summary: str


class ResourceDescriptor(ContractModel):
    uri_template: str
    tier: CapabilityTier
    state: TierState
    mime_type: str


class AnalysisModeDescriptor(ContractModel):
    mode: Literal["remote", "local"]
    state: TierState


class TaskSupport(ContractModel):
    state: TierState
    supported: bool
    description: str


class ActivePolicy(ContractModel):
    state: str
    description: str


class CapabilityDocument(ContractModel):
    """The machine-readable capability document returned by ``get_capabilities``."""

    schema_version: Literal["mcp-ai-capabilities-2"] = CAPABILITIES_SCHEMA_VERSION
    server_name: str = "BundleInspector"
    protocol_baseline: str = "2025-11-25"
    envelope_schema_versions: dict[str, str]
    tiers: tuple[TierDescriptor, ...]
    tools: tuple[ToolDescriptor, ...]
    resources: tuple[ResourceDescriptor, ...]
    analysis_modes: tuple[AnalysisModeDescriptor, ...]
    limits: EffectiveLimits
    task_support: TaskSupport
    active_policy: ActivePolicy


def build_capability_document() -> CapabilityDocument:
    """Build the honest current-state capability document.

    Phase I0 reality: the three public read-only tools and the job-status resource are ``shipped``;
    the capability tool/resource contract is fixed but ``future`` (not yet served); every privileged
    tier is ``future`` (not implemented); MCP tasks are ``experimental``; active actions are disabled.
    """
    return CapabilityDocument(
        envelope_schema_versions={
            "success": SUCCESS_SCHEMA_VERSION,
            "error": ERROR_SCHEMA_VERSION,
            "capabilities": CAPABILITIES_SCHEMA_VERSION,
            "analysis": ANALYSIS_SCHEMA_VERSION,
        },
        tiers=(
            TierDescriptor(tier=CapabilityTier.PUBLIC, state=TierState.SHIPPED),
            TierDescriptor(tier=CapabilityTier.PASSIVE, state=TierState.FUTURE),
            TierDescriptor(tier=CapabilityTier.COLLABORATION, state=TierState.FUTURE),
            TierDescriptor(tier=CapabilityTier.ACTIVE, state=TierState.FUTURE),
        ),
        tools=(
            ToolDescriptor(
                name="list_jobs",
                tier=CapabilityTier.PUBLIC,
                state=TierState.SHIPPED,
                summary="List accessible analysis jobs using a revision-bound opaque cursor.",
            ),
            ToolDescriptor(
                name="get_report_page",
                tier=CapabilityTier.PUBLIC,
                state=TierState.SHIPPED,
                summary="Read one allowlisted, redacted, revision-bound report page.",
            ),
            ToolDescriptor(
                name="get_job_status",
                tier=CapabilityTier.PUBLIC,
                state=TierState.SHIPPED,
                summary="Read public lifecycle state for an accessible job.",
            ),
            ToolDescriptor(
                name="get_capabilities",
                tier=CapabilityTier.PUBLIC,
                state=TierState.FUTURE,
                summary="Negotiate capabilities; contract fixed in I0, not yet served as a tool.",
            ),
        ),
        resources=(
            ResourceDescriptor(
                uri_template="bundleinspector://jobs/{job_id}",
                tier=CapabilityTier.PUBLIC,
                state=TierState.SHIPPED,
                mime_type="application/json",
            ),
            ResourceDescriptor(
                uri_template="bundleinspector://capabilities",
                tier=CapabilityTier.PUBLIC,
                state=TierState.FUTURE,
                mime_type="application/json",
            ),
        ),
        analysis_modes=(
            AnalysisModeDescriptor(mode="remote", state=TierState.FUTURE),
            AnalysisModeDescriptor(mode="local", state=TierState.FUTURE),
        ),
        limits=EFFECTIVE_LIMITS,
        task_support=TaskSupport(
            state=TierState.EXPERIMENTAL,
            supported=False,
            description=(
                "MCP tasks are experimental in protocol 2025-11-25 and are never required for "
                "correctness or interoperability."
            ),
        ),
        active_policy=ActivePolicy(
            state="disabled",
            description=(
                "Active target actions are disabled and separately configured; the default policy "
                "denies all target egress."
            ),
        ),
    )


def build_privileged_capability_document(
    *,
    collaboration_enabled: bool = False,
    enabled_analysis_modes: frozenset[str] | None = None,
    enabled_passive_tools: frozenset[str] | None = None,
    enabled_collaboration_tools: frozenset[str] | None = None,
) -> CapabilityDocument:
    """Build the capability document served by the running privileged passive server (phase I1/W1).

    The privileged process is separate from the public three-tool server, so it advertises only the
    capability tool/resource and the tools this process actually registers. Collaboration tools appear
    only when a separately provisioned collaboration service is present. The wire preflights canonical
    tool data at 128 KiB and enforces the advertised 256 KiB host-visible response ceiling. Token
    estimation and execution-time limits remain ``null`` instead of advertising unserved guarantees.
    """
    capability_tool = (
        ToolDescriptor(
            name="get_capabilities", tier=CapabilityTier.PUBLIC, state=TierState.SHIPPED,
            summary="Negotiate capabilities: tiers, tools, resources, limits, schema versions.",
        ),
    )
    passive_tool_names = (
        enabled_passive_tools
        if enabled_passive_tools is not None
        else frozenset(name for name, _ in _PASSIVE_TOOLS)
    )
    passive_tools = tuple(
        ToolDescriptor(
            name=name,
            tier=CapabilityTier.PASSIVE,
            state=(
                TierState.SHIPPED
                if name in passive_tool_names
                else TierState.DISABLED_UNTIL_GRANT
            ),
            summary=summary,
        )
        for name, summary in _PASSIVE_TOOLS
    )
    collaboration_tool_names = (
        enabled_collaboration_tools
        if enabled_collaboration_tools is not None
        else frozenset(name for name, _ in _COLLABORATION_TOOLS)
    )
    collaboration_tools = tuple(
        ToolDescriptor(
            name=name,
            tier=CapabilityTier.COLLABORATION,
            state=(
                TierState.SHIPPED
                if name in collaboration_tool_names
                else TierState.DISABLED_UNTIL_GRANT
            ),
            summary=summary,
        )
        for name, summary in _COLLABORATION_TOOLS
    ) if collaboration_enabled else ()
    modes = enabled_analysis_modes if enabled_analysis_modes is not None else frozenset({"remote", "local"})
    envelope_schema_versions = {
        "success": SUCCESS_SCHEMA_VERSION,
        "error": ERROR_SCHEMA_VERSION,
        "capabilities": CAPABILITIES_SCHEMA_VERSION,
        "analysis": ANALYSIS_SCHEMA_VERSION,
    }
    if collaboration_enabled:
        envelope_schema_versions["collaboration"] = COLLABORATION_SCHEMA_VERSION
    return CapabilityDocument(
        envelope_schema_versions=envelope_schema_versions,
        tiers=(
            TierDescriptor(tier=CapabilityTier.PUBLIC, state=TierState.SHIPPED),
            TierDescriptor(tier=CapabilityTier.PASSIVE, state=TierState.SHIPPED),
            TierDescriptor(
                tier=CapabilityTier.COLLABORATION,
                state=(TierState.SHIPPED if collaboration_enabled else TierState.DISABLED_UNTIL_GRANT),
            ),
            TierDescriptor(tier=CapabilityTier.ACTIVE, state=TierState.FUTURE),
        ),
        tools=capability_tool + passive_tools + collaboration_tools,
        resources=(
            ResourceDescriptor(
                uri_template="bundleinspector://capabilities", tier=CapabilityTier.PUBLIC,
                state=TierState.SHIPPED, mime_type="application/json",
            ),
        ),
        analysis_modes=(
            AnalysisModeDescriptor(
                mode="remote",
                state=(TierState.SHIPPED if "remote" in modes else TierState.DISABLED_UNTIL_GRANT),
            ),
            AnalysisModeDescriptor(
                mode="local",
                state=(TierState.SHIPPED if "local" in modes else TierState.DISABLED_UNTIL_GRANT),
            ),
        ),
        limits=PRIVILEGED_EFFECTIVE_LIMITS,
        task_support=TaskSupport(
            state=TierState.EXPERIMENTAL,
            supported=False,
            description=(
                "MCP tasks are experimental in protocol 2025-11-25 and are never required for "
                "correctness or interoperability."
            ),
        ),
        active_policy=ActivePolicy(
            state="disabled",
            description=(
                "Active target actions are disabled and separately configured; the default policy "
                "denies all target egress."
            ),
        ),
    )
