"""FastMCP adapter for the separate, default-off privileged evidence server.

The process serves grant-gated passive analysis and, only when separately provisioned, host-mediated
collaboration tools. It never starts from an unsigned profile, never calls an external MCP or target,
and does not alter the three-tool public MCP server.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Generic, Literal, TypeVar, overload

from pydantic import AfterValidator, Field

from bundleInspector.core.source_limits import SOURCE_DISCLOSURE_CANDIDATES_MAX
from bundleInspector.mcp_server.contract import (
    CapabilityTier,
    build_privileged_capability_document,
)
from bundleInspector.mcp_server.contract.analysis import (
    AnalysisManifest,
    FindingContext,
    FindingQuery,
    FindingSortKey,
)
from bundleInspector.mcp_server.contract.base import ContractModel
from bundleInspector.mcp_server.contract.collaboration import (
    ExternalObservationInput,
    FeedbackAssessmentInput,
    ObservationKind,
)
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState, ReasonCode
from bundleInspector.mcp_server.contract.flow import FLOW_MAX_STEPS
from bundleInspector.mcp_server.contract.neighborhood import (
    MAX_NEIGHBORHOOD_EDGES,
    MAX_NEIGHBORHOOD_HOPS,
    MAX_NEIGHBORHOOD_NODES,
)
from bundleInspector.mcp_server.contract.provenance import PROVENANCE_MAX_RECORDS
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationMCPService,
    CollaborationServiceUnavailable,
)
from bundleInspector.mcp_server.privileged.projector import (
    PrivilegedProjectionError,
)
from bundleInspector.mcp_server.privileged.runtime import (
    load_privileged_runtime,
    load_privileged_service,
)
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    ContextUnavailable,
    PassiveMCPService,
    PassiveResourceUnavailable,
    RevisionConflict,
)
from bundleInspector.storage.models import Category, Confidence, EdgeType, RiskTier, Severity
from bundleInspector.utils.process_tuning import tune_garbage_collection

__all__ = [
    "PrivilegedToolError",
    "create_privileged_server",
    "load_privileged_runtime",
    "load_privileged_service",
    "main",
]

_T = TypeVar("_T")
_F = TypeVar("_F", bound=Callable[..., Any])
_SAFE_TOKEN_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"
_BASE64URL_PATTERN = r"^[A-Za-z0-9_-]+$"
_INVALID_SCALAR_PATTERN = r"[\u0000-\u001F\u007F\uD800-\uDFFF]"
_JSON_SAFE_INTEGER_MAX = (1 << 53) - 1
_AnalysisId = Annotated[
    str,
    Field(
        strict=True,
        min_length=38,
        max_length=38,
        pattern=r"^priv-analysis-[A-Za-z0-9_-]{24}$",
    ),
]
_FindingId = Annotated[
    str,
    Field(
        strict=True,
        min_length=37,
        max_length=37,
        pattern=r"^priv-finding-[A-Za-z0-9_-]{24}$",
    ),
]
_ProvenanceRef = Annotated[
    str,
    Field(
        strict=True,
        min_length=35,
        max_length=37,
        pattern=r"^priv-(?:finding|asset)-[A-Za-z0-9_-]{24}$",
    ),
]
_NeighborhoodRef = Annotated[
    str,
    Field(
        strict=True,
        min_length=37,
        max_length=41,
        pattern=r"^priv-(?:finding|correlation|cluster)-[A-Za-z0-9_-]{24}$",
    ),
]
_DashboardAnalysisRef = Annotated[
    str,
    Field(
        strict=True,
        min_length=51,
        max_length=51,
        pattern=r"^dashboard-analysis-[0-9a-f]{32}$",
    ),
]
_DashboardFindingRef = Annotated[
    str,
    Field(
        strict=True,
        min_length=50,
        max_length=50,
        pattern=r"^dashboard-finding-[0-9a-f]{32}$",
    ),
]
_RevisionToken = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=160,
        pattern=_SAFE_TOKEN_PATTERN,
    ),
]
_EvidenceRevision = Annotated[
    str,
    Field(strict=True, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$"),
]
_SafeToken = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=160,
        pattern=_SAFE_TOKEN_PATTERN,
    ),
]
_Cursor = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=4096,
        pattern=_BASE64URL_PATTERN,
    ),
]
_DisclosurePlanId = Annotated[
    str,
    Field(
        strict=True,
        min_length=35,
        max_length=35,
        pattern=r"^disclosure-[0-9a-f]{24}$",
    ),
]
_DisclosureItemId = Annotated[
    str,
    Field(
        strict=True,
        min_length=22,
        max_length=22,
        pattern=r"^slice-[0-9a-f]{16}$",
    ),
]
_SliceAnchor = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=4096,
        pattern=_BASE64URL_PATTERN,
    ),
]
_DisclosureIdempotencyKey = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=128,
        pattern=_SAFE_TOKEN_PATTERN,
    ),
]
_CollaborationIdempotencyKey = Annotated[
    str,
    Field(
        strict=True,
        min_length=8,
        max_length=128,
        pattern=_SAFE_TOKEN_PATTERN,
    ),
]
_PageLimit = Annotated[int, Field(strict=True, ge=1, le=100)]
_ProvenanceLimit = Annotated[
    int,
    Field(strict=True, ge=1, le=PROVENANCE_MAX_RECORDS),
]
_FilterValue = Annotated[str, Field(strict=True, max_length=100)]
_FilterLiteral = Annotated[str, Field(strict=True, max_length=256)]
_ProvenanceRefs = Annotated[list[_ProvenanceRef], Field(min_length=1, max_length=20)]
_NeighborhoodRefs = Annotated[list[_NeighborhoodRef], Field(min_length=1, max_length=20)]
_FindingRefs = Annotated[list[_FindingId], Field(min_length=1, max_length=20)]
_SubjectRefs = Annotated[list[_SafeToken], Field(min_length=1, max_length=20)]
_NeighborhoodHops = Annotated[
    int,
    Field(strict=True, ge=0, le=MAX_NEIGHBORHOOD_HOPS),
]
_NeighborhoodNodes = Annotated[
    int,
    Field(strict=True, ge=1, le=MAX_NEIGHBORHOOD_NODES),
]
_NeighborhoodEdges = Annotated[
    int,
    Field(strict=True, ge=1, le=MAX_NEIGHBORHOOD_EDGES),
]
_FlowSteps = Annotated[int, Field(strict=True, ge=1, le=FLOW_MAX_STEPS)]
_HandoffTTL = Annotated[int, Field(strict=True, ge=1, le=900)]
_ObservationRequirements = Annotated[
    list[ObservationKind],
    Field(min_length=1, max_length=8),
]
_ExternalObservations = Annotated[
    list[ExternalObservationInput],
    Field(min_length=1, max_length=100),
]
_AllowedEdgeTypes = Annotated[list[EdgeType], Field(min_length=1, max_length=len(EdgeType))]
_FieldName = Annotated[str, Field(strict=True, min_length=1, max_length=200)]
_FieldSelector = Annotated[list[_FieldName], Field(min_length=1, max_length=200)]
_ContextLines = Annotated[int, Field(strict=True, ge=0, le=50)]
_SliceBytes = Annotated[int, Field(strict=True, ge=1, le=16 * 1024)]
_OPAQUE_DIRECT_ARGUMENTS = frozenset(
    {
        "analysis_id",
        "dashboard_analysis_ref",
        "dashboard_finding_ref",
        "disclosure_plan_id",
        "finding_id",
        "handoff_id",
        "item_id",
    }
)
_OPAQUE_COLLECTION_ARGUMENTS = frozenset(
    {"finding_refs", "refs", "subject_ids", "subject_refs"}
)
_OPAQUE_NESTED_SCALARS = frozenset(
    {"asset_ref", "finding_ref", "handoff_id", "slice_anchor_id"}
)


class _DisclosureCandidateInput(ContractModel):
    """Wire-only bounded form of a source-disclosure candidate."""

    slice_anchor_id: _SliceAnchor
    before: _ContextLines = 3
    after: _ContextLines = 3
    max_utf8_bytes: _SliceBytes = 16 * 1024
    purpose_code: _SafeToken | None = None

    def to_contract(self) -> DisclosureCandidate:
        return DisclosureCandidate(**self.model_dump(mode="python"))


def _unique_disclosure_candidates(
    candidates: list[_DisclosureCandidateInput],
) -> list[_DisclosureCandidateInput]:
    anchor_ids = [candidate.slice_anchor_id for candidate in candidates]
    if len(set(anchor_ids)) != len(anchor_ids):
        raise ValueError("source disclosure candidates must use unique anchors")
    return candidates


_DisclosureCandidates = Annotated[
    list[_DisclosureCandidateInput],
    Field(min_length=1, max_length=SOURCE_DISCLOSURE_CANDIDATES_MAX),
    AfterValidator(_unique_disclosure_candidates),
]
_SAFE_ERRORS: tuple[type[Exception], ...] = (
    PassiveResourceUnavailable,
    CollaborationServiceUnavailable,
    RevisionConflict,
    PrivilegedProjectionError,
    AuditError,
    ContextUnavailable,
)


class PrivilegedToolError(RuntimeError):
    """Generic, leak-free error for an unexpected privileged-tool failure."""


class _FixedOrdinaryExceptionBoundary:
    """Translate ordinary failures without retaining their exceptions or tracebacks."""

    def __init__(self, passthrough: tuple[type[Exception], ...] = ()) -> None:
        self._passthrough = passthrough

    def __enter__(self) -> _FixedOrdinaryExceptionBoundary:
        return self

    def __exit__(
        self,
        _error_type: type[BaseException] | None,
        error: BaseException | None,
        _traceback: object,
    ) -> Literal[False]:
        if error is None or not isinstance(error, Exception):
            return False
        if isinstance(error, self._passthrough):
            return False
        raise PrivilegedToolError("internal error") from None


class _OrdinaryExceptionResultBoundary(Generic[_T]):
    """Project an ordinary failure immediately and retain only its safe result DTO."""

    def __init__(self, project: Callable[[Exception], _T]) -> None:
        self._project = project
        self._results: list[_T] = []

    def __enter__(self) -> _OrdinaryExceptionResultBoundary[_T]:
        return self

    def __exit__(
        self,
        _error_type: type[BaseException] | None,
        error: BaseException | None,
        _traceback: object,
    ) -> bool:
        if isinstance(error, Exception):
            self._results.append(self._project(error))
            return True
        return False

    def projected_result(self) -> _T:
        if len(self._results) != 1:
            raise PrivilegedToolError("internal error")
        return self._results[0]


async def _guard(awaitable: Awaitable[_T]) -> _T:
    with _FixedOrdinaryExceptionBoundary(_SAFE_ERRORS):
        result = await awaitable
    return result


def _validation_path(error: object) -> tuple[str | int, ...]:
    path = getattr(error, "absolute_path", ())
    return tuple(part for part in path if isinstance(part, (str, int)))


def _is_opaque_selector_validation(error: object) -> bool:
    path = _validation_path(error)
    if len(path) == 1 and path[0] in _OPAQUE_DIRECT_ARGUMENTS:
        return True
    for index, part in enumerate(path):
        if part in _OPAQUE_NESTED_SCALARS:
            return True
        if (
            part in _OPAQUE_COLLECTION_ARGUMENTS
            and index + 1 < len(path)
            and isinstance(path[index + 1], int)
        ):
            return True
    return False


def _closed_input_schema(input_schema: Mapping[str, Any]) -> dict[str, Any]:
    schema = copy.deepcopy(dict(input_schema))
    if schema.get("type") != "object":
        raise PrivilegedToolError("internal error")
    schema["additionalProperties"] = False

    def close_scalars(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                close_scalars(item)
            return
        if not isinstance(node, dict):
            return
        node_type = node.get("type")
        if node_type == "string":
            node.setdefault("allOf", []).append(
                {"not": {"pattern": _INVALID_SCALAR_PATTERN}}
            )
            if node.get("pattern") == r"^[0-9a-f]{64}$":
                node.setdefault("minLength", 64)
                node.setdefault("maxLength", 64)
            if not any(
                key in node for key in ("const", "enum", "maxLength", "pattern")
            ):
                raise PrivilegedToolError("internal error")
        elif node_type == "integer":
            node.setdefault("maximum", _JSON_SAFE_INTEGER_MAX)
        elif node_type == "array" and "maxItems" not in node:
            raise PrivilegedToolError("internal error")
        for value in tuple(node.values()):
            close_scalars(value)

    close_scalars(schema)
    return schema


@overload
def _normalize_collaboration_discoverability(
    value: AnalysisManifest,
    *,
    collaboration_enabled: bool,
    service: PassiveMCPService,
) -> AnalysisManifest: ...


@overload
def _normalize_collaboration_discoverability(
    value: FindingContext,
    *,
    collaboration_enabled: bool,
    service: PassiveMCPService,
) -> FindingContext: ...


def _normalize_collaboration_discoverability(
    value: AnalysisManifest | FindingContext,
    *,
    collaboration_enabled: bool,
    service: PassiveMCPService,
) -> AnalysisManifest | FindingContext:
    """Apply a trusted runtime fact only to service-issued typed passive DTOs."""
    reason = (
        ReasonCode.COLLABORATION_EVIDENCE_NOT_COLLECTED
        if collaboration_enabled
        else ReasonCode.COLLABORATION_TIER_NOT_ENABLED
    )
    if isinstance(value, AnalysisManifest):
        features = tuple(
            feature.model_copy(
                update={
                    "state": AvailabilityState.NOT_COLLECTED,
                    "reason_code": reason,
                }
            )
            if feature.feature == "external_validation"
            else feature
            for feature in value.feature_availability
        )
        manifest = value.model_copy(update={"feature_availability": features})
        return service.rebind_analysis_manifest(manifest)
    if isinstance(value, FindingContext):
        links = tuple(
            link.model_copy(
                update={
                    "state": AvailabilityState.NOT_COLLECTED,
                    "reason_code": reason,
                    "anchor": None,
                }
            )
            if link.component.value == "validation"
            else link
            for link in value.links
        )
        context = value.model_copy(update={"links": links})
        return service.rebind_finding_context(context)
    return value


def create_privileged_server(
    service: PassiveMCPService,
    collaboration_service: CollaborationMCPService | None = None,
) -> Any:
    try:
        import jsonschema
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("MCP support requires: pip install 'bundleInspector[mcp]'") from exc
    from bundleInspector.mcp_server.privileged import wire

    class _PrivilegedFastMCP(FastMCP):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._wire_input_validators: Mapping[str, Any] | None = None
            self._wire_validator_lock = asyncio.Lock()
            self._wire_registration_sealed = False

        def add_tool(
            self,
            fn: Callable[..., Any],
            name: str | None = None,
            title: str | None = None,
            description: str | None = None,
            annotations: Any = None,
            icons: list[Any] | None = None,
            meta: dict[str, Any] | None = None,
            structured_output: bool | None = None,
        ) -> None:
            if self._wire_registration_sealed:
                raise RuntimeError("privileged tool registration is sealed")
            super().add_tool(
                fn,
                name=name,
                title=title,
                description=description,
                annotations=annotations,
                icons=icons,
                meta=meta,
                structured_output=structured_output,
            )

        def remove_tool(self, name: str) -> None:
            if self._wire_registration_sealed:
                raise RuntimeError("privileged tool registration is sealed")
            super().remove_tool(name)

        def seal_wire_contract(self) -> None:
            self._wire_registration_sealed = True

        async def list_tools(self) -> list[Any]:
            tools = await super().list_tools()
            closed_tools: list[Any] = []
            for tool in tools:
                schema = _closed_input_schema(tool.inputSchema)
                closed_tools.append(
                    tool.model_copy(
                        update={
                            "inputSchema": schema,
                            "outputSchema": wire.tool_output_schema(tool.name),
                        }
                    )
                )
            return closed_tools

        async def _input_validators(self) -> Mapping[str, Any]:
            validators = self._wire_input_validators
            if validators is not None:
                return validators
            async with self._wire_validator_lock:
                validators = self._wire_input_validators
                if validators is not None:
                    return validators
                compiled: dict[str, Any] = {}
                for tool in await self.list_tools():
                    schema = copy.deepcopy(tool.inputSchema)
                    jsonschema.Draft202012Validator.check_schema(schema)
                    compiled[tool.name] = jsonschema.Draft202012Validator(schema)
                validators = MappingProxyType(compiled)
                self._wire_input_validators = validators
                return validators

        async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
            def project_error(error: Exception) -> object:
                if isinstance(error, jsonschema.ValidationError):
                    if _validation_path(error) == ("cursor",):
                        return wire.cursor_invalid_result()
                    if _is_opaque_selector_validation(error):
                        return wire.error_result(PassiveResourceUnavailable())
                    return wire.error_result(ValueError("invalid argument"))
                return wire.error_result(error)

            boundary = _OrdinaryExceptionResultBoundary(project_error)
            with _FixedOrdinaryExceptionBoundary():
                with boundary:
                    validators = await self._input_validators()
                    validator = validators.get(name)
                    if validator is None:
                        return wire.capability_denied_result()
                    validator.validate(arguments)
                    return await super().call_tool(name, arguments)
                return boundary.projected_result()

    mcp = _PrivilegedFastMCP("BundleInspector-Privileged")

    def wire_tool() -> Callable[[_F], _F]:
        def decorator(function: _F) -> _F:
            # FastMCP explicitly supports Annotated[CallToolResult, OutputModel]. Injecting the
            # optional-MCP type here keeps importing this module safe when the extra is not installed.
            function.__annotations__["return"] = wire.PrivilegedToolResult
            mcp.add_tool(function)
            return function

        return decorator

    collaboration_tools = (
        collaboration_service.permitted_tools
        if collaboration_service is not None
        else frozenset()
    )
    capability_document = build_privileged_capability_document(
        collaboration_enabled=collaboration_service is not None,
        enabled_analysis_modes=service.enabled_analysis_modes,
        enabled_passive_tools=service.permitted_tools,
        enabled_collaboration_tools=collaboration_tools,
    )
    capabilities = capability_document.model_dump(mode="json")

    @wire_tool()
    async def get_capabilities() -> wire.PrivilegedToolResult:
        """Negotiate capabilities: tiers, tools, resources, limits, schema versions."""
        return wire.success_result(
            "get_capabilities",
            capability_document,
            capability_tier=CapabilityTier.PUBLIC,
        )

    @wire_tool()
    async def list_authorized_analyses(
        limit: _PageLimit = 50,
        dashboard_analysis_ref: _DashboardAnalysisRef | None = None,
        cursor: _Cursor | None = None,
    ) -> wire.PrivilegedToolResult:
        """List privileged analyses this grant authorizes, by opaque id."""
        page = await _guard(
            service.list_authorized_analyses_page(
                limit=limit,
                dashboard_analysis_ref=dashboard_analysis_ref,
                cursor=cursor,
            )
        )
        return wire.success_result(
            "list_authorized_analyses",
            page,
            capability_tier=CapabilityTier.PASSIVE,
            request_context=wire.WireRequestContext(
                limit=limit,
                cursor_present=cursor is not None,
                dashboard_analysis_ref=dashboard_analysis_ref,
            ),
        )

    @wire_tool()
    async def get_analysis_manifest(
        analysis_id: _AnalysisId,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Pin an analysis: revisions, counts, feature availability, and stage completeness."""
        manifest = await _guard(
            service.get_analysis_manifest(
                analysis_id, expected_analysis_revision=expected_analysis_revision
            )
        )
        manifest = _normalize_collaboration_discoverability(
            manifest,
            collaboration_enabled=collaboration_service is not None,
            service=service,
        )
        return wire.success_result(
            "get_analysis_manifest",
            manifest,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                collaboration_enabled=collaboration_service is not None
            ),
        )

    @wire_tool()
    async def query_findings(
        analysis_id: _AnalysisId,
        category: Category | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        risk_tier: RiskTier | None = None,
        value_type: _FilterValue | None = None,
        tag: _FilterValue | None = None,
        is_noise: bool | None = None,
        confirmed: bool | None = None,
        likely_false_positive: bool | None = None,
        literal: _FilterLiteral | None = None,
        dashboard_finding_ref: _DashboardFindingRef | None = None,
        sort: FindingSortKey = FindingSortKey.SEVERITY,
        limit: _PageLimit = 50,
        cursor: _Cursor | None = None,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Deterministically filter/sort/paginate finding summaries (no regex)."""
        query = FindingQuery(
            category=category, severity=severity, confidence=confidence, risk_tier=risk_tier,
            value_type=value_type, tag=tag, literal=literal,
            is_noise=is_noise, confirmed=confirmed,
            likely_false_positive=likely_false_positive,
            dashboard_finding_ref=dashboard_finding_ref, sort=sort,
        )
        page = await _guard(
            service.query_findings(
                analysis_id,
                query=query,
                limit=limit,
                cursor=cursor,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "query_findings",
            page,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                finding_query=query,
                limit=limit,
                cursor_present=cursor is not None,
            ),
        )

    @wire_tool()
    async def get_finding_context(
        analysis_id: _AnalysisId,
        finding_id: _FindingId,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """One finding summary plus typed availability links to its evidence."""
        context = await _guard(
            service.get_finding_context(
                analysis_id,
                finding_id,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        context = _normalize_collaboration_discoverability(
            context,
            collaboration_enabled=collaboration_service is not None,
            service=service,
        )
        return wire.success_result(
            "get_finding_context",
            context,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                finding_id=finding_id,
                collaboration_enabled=collaboration_service is not None,
            ),
        )

    @wire_tool()
    async def get_completeness(
        analysis_id: _AnalysisId,
        expected_analysis_revision: _RevisionToken | None = None,
        limit: _PageLimit = 100,
        cursor: _Cursor | None = None,
    ) -> wire.PrivilegedToolResult:
        """Report/stage completeness so reduced coverage is never mistaken for a clean result."""
        view = await _guard(
            service.get_completeness(
                analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                limit=limit,
                cursor=cursor,
            )
        )
        return wire.success_result(
            "get_completeness",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                limit=limit,
                cursor_present=cursor is not None,
            ),
        )

    @wire_tool()
    async def plan_source_disclosure(
        analysis_id: _AnalysisId,
        candidates: _DisclosureCandidates,
        idempotency_key: _DisclosureIdempotencyKey,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Reserve budget-bounded source spans from 1-20 server-issued slice anchors (no source text)."""
        view = await _guard(
            service.plan_source_disclosure(
                analysis_id,
                candidates=tuple(candidate.to_contract() for candidate in candidates),
                idempotency_key=idempotency_key,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "plan_source_disclosure",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                candidate_anchor_refs=tuple(
                    candidate.slice_anchor_id for candidate in candidates
                )
            ),
        )

    @wire_tool()
    async def get_source_slice(
        analysis_id: _AnalysisId,
        disclosure_plan_id: _DisclosurePlanId,
        item_id: _DisclosureItemId,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Fetch one reserved, original UTF-8 source slice (<=16 KiB; no caller offsets)."""
        source_slice = await _guard(
            service.get_source_slice(
                analysis_id,
                disclosure_plan_id=disclosure_plan_id,
                item_id=item_id,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "get_source_slice",
            source_slice,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                disclosure_plan_id=disclosure_plan_id,
                item_id=item_id,
            ),
        )

    @wire_tool()
    async def cancel_source_disclosure_plan(
        analysis_id: _AnalysisId,
        disclosure_plan_id: _DisclosurePlanId,
        idempotency_key: _DisclosureIdempotencyKey,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Release a disclosure plan's uncommitted reservations; committed bytes stay charged."""
        result = await _guard(
            service.cancel_source_disclosure_plan(
                analysis_id,
                disclosure_plan_id=disclosure_plan_id,
                idempotency_key=idempotency_key,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "cancel_source_disclosure_plan",
            result,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                disclosure_plan_id=disclosure_plan_id
            ),
        )

    @wire_tool()
    async def get_provenance(
        analysis_id: _AnalysisId,
        subject_ids: _ProvenanceRefs,
        limit: _ProvenanceLimit = 50,
        cursor: _Cursor | None = None,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Collector/parser/sourcemap/load-context records for 1-20 findings/assets (no absolute paths)."""
        view = await _guard(
            service.get_provenance(
                analysis_id,
                subject_ids=tuple(subject_ids),
                limit=limit,
                cursor=cursor,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "get_provenance",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                subject_refs=tuple(subject_ids),
                limit=limit,
                cursor_present=cursor is not None,
            ),
        )

    @wire_tool()
    async def get_correlation_neighborhood(
        analysis_id: _AnalysisId,
        refs: _NeighborhoodRefs,
        allowed_edge_types: _AllowedEdgeTypes | None = None,
        max_hops: _NeighborhoodHops = 2,
        max_nodes: _NeighborhoodNodes = 200,
        max_edges: _NeighborhoodEdges = 400,
        cursor: _Cursor | None = None,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Bounded correlation-graph expansion around 1-20 finding/correlation/cluster refs (no source text)."""
        if len(set(refs)) != len(refs) or (
            allowed_edge_types is not None
            and len(set(allowed_edge_types)) != len(allowed_edge_types)
        ):
            raise ValueError("invalid argument")
        view = await _guard(
            service.get_correlation_neighborhood(
                analysis_id,
                refs=tuple(refs),
                allowed_edge_types=tuple(allowed_edge_types) if allowed_edge_types else None,
                max_hops=max_hops,
                max_nodes=max_nodes,
                max_edges=max_edges,
                cursor=cursor,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "get_correlation_neighborhood",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                seed_refs=tuple(sorted(refs)),
                allowed_edge_types=(
                    tuple(sorted(edge.value for edge in allowed_edge_types))
                    if allowed_edge_types is not None
                    else None
                ),
                max_hops=max_hops,
                max_nodes=max_nodes,
                max_edges=max_edges,
                cursor_present=cursor is not None,
            ),
        )

    @wire_tool()
    async def get_request_contract(
        analysis_id: _AnalysisId,
        finding_id: _FindingId,
        field_selector: _FieldSelector | None = None,
        limit: _PageLimit = 100,
        cursor: _Cursor | None = None,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Original-value reconstructed request contract for an endpoint finding."""
        if field_selector is not None and len(set(field_selector)) != len(field_selector):
            raise ValueError("invalid argument")
        normalized_field_selector = (
            tuple(sorted(field_selector))
            if field_selector is not None
            else None
        )
        view = await _guard(
            service.get_request_contract(
                analysis_id,
                finding_id,
                field_selector=normalized_field_selector,
                limit=limit,
                cursor=cursor,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "get_request_contract",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                finding_id=finding_id,
                field_selector=normalized_field_selector,
                limit=limit,
                cursor_present=cursor is not None,
            ),
        )

    @wire_tool()
    async def get_flow_path(
        analysis_id: _AnalysisId,
        finding_id: _FindingId,
        direction: Literal["forward", "backward"] = "forward",
        max_steps: _FlowSteps = 8,
        cursor: _Cursor | None = None,
        expected_analysis_revision: _RevisionToken | None = None,
    ) -> wire.PrivilegedToolResult:
        """Ordered source->sink data-flow path for a taint-flow finding."""
        view = await _guard(
            service.get_flow_path(
                analysis_id,
                finding_id,
                direction=direction,
                max_steps=max_steps,
                cursor=cursor,
                expected_analysis_revision=expected_analysis_revision,
            )
        )
        return wire.success_result(
            "get_flow_path",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=analysis_id,
            expected_analysis_revision=expected_analysis_revision,
            request_context=wire.WireRequestContext(
                finding_id=finding_id,
                direction=direction,
                max_steps=max_steps,
                cursor_present=cursor is not None,
            ),
        )

    if collaboration_service is not None:

        @wire_tool()
        async def create_validation_handoff(
            analysis_id: _AnalysisId,
            finding_refs: _FindingRefs,
            observation_requirements: _ObservationRequirements,
            expected_analysis_revision: _RevisionToken,
            idempotency_key: _CollaborationIdempotencyKey,
            ttl_seconds: _HandoffTTL = 900,
        ) -> wire.PrivilegedToolResult:
            """Create a non-authorizing handoff for an independently registered external MCP."""
            if (
                len(set(finding_refs)) != len(finding_refs)
                or len(set(observation_requirements)) != len(observation_requirements)
            ):
                raise ValueError("invalid argument")
            handoff = await _guard(
                collaboration_service.create_validation_handoff(
                    analysis_id,
                    finding_refs=tuple(finding_refs),
                    observation_requirements=tuple(observation_requirements),
                    expected_analysis_revision=expected_analysis_revision,
                    ttl_seconds=ttl_seconds,
                    idempotency_key=idempotency_key,
                )
            )
            return wire.success_result(
                "create_validation_handoff",
                handoff,
                capability_tier=CapabilityTier.COLLABORATION,
                analysis_id=analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                request_context=wire.WireRequestContext(
                    finding_refs=tuple(finding_refs),
                    observation_requirements=tuple(
                        requirement.value for requirement in observation_requirements
                    ),
                    ttl_seconds=ttl_seconds,
                ),
            )

        @wire_tool()
        async def get_collaboration_manifest(
            analysis_id: _AnalysisId,
            expected_analysis_revision: _RevisionToken,
            limit: _PageLimit = 100,
            cursor: _Cursor | None = None,
        ) -> wire.PrivilegedToolResult:
            """Read the current append-only external-evidence lineage head."""
            manifest = await _guard(
                collaboration_service.get_collaboration_manifest(
                    analysis_id,
                    expected_analysis_revision=expected_analysis_revision,
                    limit=limit,
                    cursor=cursor,
                )
            )
            return wire.success_result(
                "get_collaboration_manifest",
                manifest,
                capability_tier=CapabilityTier.COLLABORATION,
                analysis_id=analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                request_context=wire.WireRequestContext(
                    limit=limit,
                    cursor_present=cursor is not None,
                ),
            )

        @wire_tool()
        async def append_validation_evidence(
            analysis_id: _AnalysisId,
            observations: _ExternalObservations,
            expected_analysis_revision: _RevisionToken,
            expected_parent_evidence_revision: _EvidenceRevision,
            idempotency_key: _CollaborationIdempotencyKey,
        ) -> wire.PrivilegedToolResult:
            """Append bounded caller-asserted observations without changing scanner output."""
            result = await _guard(
                collaboration_service.append_validation_evidence(
                    analysis_id,
                    observations=tuple(observations),
                    expected_analysis_revision=expected_analysis_revision,
                    expected_parent_evidence_revision=expected_parent_evidence_revision,
                    idempotency_key=idempotency_key,
                )
            )
            return wire.success_result(
                "append_validation_evidence",
                result,
                capability_tier=CapabilityTier.COLLABORATION,
                analysis_id=analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                expected_parent_evidence_revision=expected_parent_evidence_revision,
                request_context=wire.WireRequestContext(
                    observations=tuple(observations)
                ),
            )

        @wire_tool()
        async def query_validation_evidence(
            analysis_id: _AnalysisId,
            expected_analysis_revision: _RevisionToken,
            evidence_revision: _EvidenceRevision,
            handoff_id: _SafeToken | None = None,
            subject_refs: _SubjectRefs | None = None,
            limit: _PageLimit = 50,
            cursor: _Cursor | None = None,
        ) -> wire.PrivilegedToolResult:
            """Read immutable external observations at one exact evidence revision."""
            if subject_refs is not None and len(set(subject_refs)) != len(subject_refs):
                raise ValueError("invalid argument")
            page = await _guard(
                collaboration_service.query_validation_evidence(
                    analysis_id,
                    expected_analysis_revision=expected_analysis_revision,
                    evidence_revision=evidence_revision,
                    handoff_id=handoff_id,
                    subject_refs=tuple(subject_refs) if subject_refs is not None else None,
                    limit=limit,
                    cursor=cursor,
                )
            )
            return wire.success_result(
                "query_validation_evidence",
                page,
                capability_tier=CapabilityTier.COLLABORATION,
                analysis_id=analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                expected_evidence_revision=evidence_revision,
                request_context=wire.WireRequestContext(
                    handoff_id=handoff_id,
                    subject_refs=(
                        tuple(subject_refs) if subject_refs is not None else None
                    ),
                    limit=limit,
                    cursor_present=cursor is not None,
                ),
            )

        @wire_tool()
        async def append_feedback_assessment(
            analysis_id: _AnalysisId,
            assessment: FeedbackAssessmentInput,
            expected_analysis_revision: _RevisionToken,
            expected_parent_evidence_revision: _EvidenceRevision,
            idempotency_key: _CollaborationIdempotencyKey,
        ) -> wire.PrivilegedToolResult:
            """Append a cited supports/refutes/inconclusive feedback overlay."""
            result = await _guard(
                collaboration_service.append_feedback_assessment(
                    analysis_id,
                    assessment=assessment,
                    expected_analysis_revision=expected_analysis_revision,
                    expected_parent_evidence_revision=expected_parent_evidence_revision,
                    idempotency_key=idempotency_key,
                )
            )
            return wire.success_result(
                "append_feedback_assessment",
                result,
                capability_tier=CapabilityTier.COLLABORATION,
                analysis_id=analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                expected_parent_evidence_revision=expected_parent_evidence_revision,
                request_context=wire.WireRequestContext(assessment=assessment),
            )

        @wire_tool()
        async def get_feedback_overlay(
            analysis_id: _AnalysisId,
            expected_analysis_revision: _RevisionToken,
            evidence_revision: _EvidenceRevision,
            handoff_id: _SafeToken | None = None,
            subject_refs: _SubjectRefs | None = None,
            include_superseded: bool = False,
            limit: _PageLimit = 50,
            cursor: _Cursor | None = None,
        ) -> wire.PrivilegedToolResult:
            """Read a revision-pinned feedback overlay without rewriting detector findings."""
            if subject_refs is not None and len(set(subject_refs)) != len(subject_refs):
                raise ValueError("invalid argument")
            page = await _guard(
                collaboration_service.get_feedback_overlay(
                    analysis_id,
                    expected_analysis_revision=expected_analysis_revision,
                    evidence_revision=evidence_revision,
                    handoff_id=handoff_id,
                    subject_refs=tuple(subject_refs) if subject_refs is not None else None,
                    include_superseded=include_superseded,
                    limit=limit,
                    cursor=cursor,
                )
            )
            return wire.success_result(
                "get_feedback_overlay",
                page,
                capability_tier=CapabilityTier.COLLABORATION,
                analysis_id=analysis_id,
                expected_analysis_revision=expected_analysis_revision,
                expected_evidence_revision=evidence_revision,
                request_context=wire.WireRequestContext(
                    handoff_id=handoff_id,
                    subject_refs=(
                        tuple(subject_refs) if subject_refs is not None else None
                    ),
                    include_superseded=include_superseded,
                    limit=limit,
                    cursor_present=cursor is not None,
                ),
            )

    @mcp.resource("bundleinspector://capabilities", mime_type="application/json")
    async def capabilities_resource() -> str:
        return json.dumps(
            capabilities, allow_nan=False, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )

    mcp.seal_wire_contract()
    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(
        description="BundleInspector PRIVILEGED MCP server (disabled by default)"
    )
    parser.add_argument("--config", type=Path)
    parser.add_argument("--config-key", type=Path)
    parser.add_argument("--transport", choices=("stdio",), default="stdio")
    args = parser.parse_args()
    config_path = args.config or os.environ.get("BUNDLEINSPECTOR_PRIVILEGED_CONFIG")
    key_path = args.config_key or os.environ.get("BUNDLEINSPECTOR_PRIVILEGED_CONFIG_KEY")
    if not config_path or not key_path:
        raise SystemExit(
            "the privileged MCP server is disabled by default; provide protected startup "
            "configuration and its dedicated key via --config/--config-key or "
            "BUNDLEINSPECTOR_PRIVILEGED_CONFIG/BUNDLEINSPECTOR_PRIVILEGED_CONFIG_KEY"
        )
    tune_garbage_collection()
    runtime = load_privileged_runtime(Path(config_path), key_path=Path(key_path))
    try:
        server = create_privileged_server(runtime.passive, runtime.collaboration)
        server.run(transport="stdio")
    finally:
        runtime.close()


if __name__ == "__main__":
    main()
