"""Correlation-neighborhood DTOs (doc 09 sec. 9.2 ``get_correlation_neighborhood``; sub-increment 2f-2).

A deterministic, bounded expansion of the report's correlation graph around 1-20 seed
findings/correlations/clusters: typed edges between findings, each node carrying only safe classification
facts and an opaque finding ref. ``Correlation.metadata`` is internal-only and is never projected; no
source text is emitted. Expansion is bounded by hops/nodes/edges and reports truncation honestly.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import Field, StrictBool, model_validator

from bundleInspector.mcp_server.contract.analysis import (
    ANALYSIS_SCHEMA_VERSION,
    AnalysisRef,
    EvidenceRef,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt

__all__ = [
    "MAX_NEIGHBORHOOD_EDGES",
    "MAX_NEIGHBORHOOD_HOPS",
    "MAX_NEIGHBORHOOD_NODES",
    "EDGE_TYPE_REASONING",
    "CorrelationNeighborhoodView",
    "NeighborhoodEdge",
    "NeighborhoodEdgeType",
    "NeighborhoodNode",
]

MAX_NEIGHBORHOOD_HOPS = 4
MAX_NEIGHBORHOOD_NODES = 200
MAX_NEIGHBORHOOD_EDGES = 400
_BoundedSeedRef = Annotated[
    str,
    Field(
        strict=True,
        pattern=r"^priv-(?:finding|correlation|cluster)-[A-Za-z0-9_-]{24}$",
    ),
]
_FindingRef = Annotated[
    str,
    Field(strict=True, pattern=r"^priv-finding-[A-Za-z0-9_-]{24}$"),
]
_CorrelationRef = Annotated[
    str,
    Field(strict=True, pattern=r"^priv-correlation-[A-Za-z0-9_-]{24}$"),
]
_AssetRef = Annotated[
    str,
    Field(strict=True, pattern=r"^priv-asset-[A-Za-z0-9_-]{24}$"),
]
_BoundedCursor = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]
_StrictHopBudget = Annotated[int, Field(strict=True, ge=0, le=MAX_NEIGHBORHOOD_HOPS)]
_StrictNodeBudget = Annotated[int, Field(strict=True, ge=1, le=MAX_NEIGHBORHOOD_NODES)]
_StrictEdgeBudget = Annotated[int, Field(strict=True, ge=1, le=MAX_NEIGHBORHOOD_EDGES)]


class NeighborhoodEdgeType(str, Enum):
    """The exact correlation edge vocabulary exposed to privileged clients."""

    SAME_FILE = "same_file"
    IMPORT = "import"
    CALL_CHAIN = "call_chain"
    CONFIG = "config"
    ENV = "env"
    RUNTIME = "runtime"
    TAINT = "taint"


EDGE_TYPE_REASONING: Mapping[NeighborhoodEdgeType, str] = MappingProxyType(
    {
        NeighborhoodEdgeType.SAME_FILE: "findings located in the same asset",
        NeighborhoodEdgeType.IMPORT: "connected by an import relationship",
        NeighborhoodEdgeType.CALL_CHAIN: "connected by a call chain",
        NeighborhoodEdgeType.CONFIG: "share a configuration reference",
        NeighborhoodEdgeType.ENV: "share an environment branch",
        NeighborhoodEdgeType.RUNTIME: "loaded in the same runtime context",
        NeighborhoodEdgeType.TAINT: "connected by a taint data-flow",
    }
)
_EdgeTypeFilter = Annotated[tuple[NeighborhoodEdgeType, ...], Field(max_length=7)]


class NeighborhoodNode(ContractModel):
    """One finding reached in the neighborhood, with safe classification facts only."""

    finding_ref: _FindingRef
    evidence_ref: EvidenceRef
    category: Literal[
        "endpoint",
        "secret",
        "config",
        "domain",
        "flag",
        "debug",
        "sink",
        "upload",
    ]
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: Literal["high", "medium", "low"]
    risk_tier: Literal["P0", "P1", "P2", "P3"] | None = None
    asset_ref: _AssetRef | None = None
    hop: StrictNonNegativeInt


class NeighborhoodEdge(ContractModel):
    """One typed correlation between two findings (no internal correlation metadata)."""

    edge_id: _CorrelationRef
    evidence_ref: EvidenceRef
    edge_type: NeighborhoodEdgeType
    source_ref: _FindingRef
    target_ref: _FindingRef
    confidence: Literal["high", "medium", "low"]
    reasoning: str

    @model_validator(mode="after")
    def _exact_reasoning(self) -> NeighborhoodEdge:
        if self.reasoning != EDGE_TYPE_REASONING[self.edge_type]:
            raise ValueError("edge reasoning does not match its edge type")
        return self


class CorrelationNeighborhoodView(ContractModel):
    """A bounded, deterministically ordered slice of the correlation graph (doc 09 sec. 9.2)."""

    schema_version: Literal["mcp-ai-analysis-7"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    seed_refs: tuple[_BoundedSeedRef, ...] = Field(min_length=1, max_length=20)
    allowed_edge_types: _EdgeTypeFilter | None = None
    max_hops: _StrictHopBudget
    max_nodes: _StrictNodeBudget
    max_edges: _StrictEdgeBudget
    nodes: tuple[NeighborhoodNode, ...]
    edges: tuple[NeighborhoodEdge, ...]
    node_count: StrictNonNegativeInt
    edge_count: StrictNonNegativeInt
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    has_cycles: StrictBool
    truncated: StrictBool
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> CorrelationNeighborhoodView:
        if not self.evidence_ref.matches_analysis(
            self.analysis_ref
        ) or not self.evidence_ref.matches_subject(finding_id=None, asset_ref=None):
            raise ValueError("neighborhood evidence must match its aggregate analysis claim")
        if (
            self.node_count != len(self.nodes)
            or self.edge_count != len(self.edges)
            or self.returned != self.node_count + self.edge_count
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("neighborhood page counts and continuation must agree")
        if self.seed_refs != tuple(sorted(set(self.seed_refs))):
            raise ValueError("neighborhood seed refs must be sorted and unique")
        if self.allowed_edge_types is not None:
            edge_types = tuple(item.value for item in self.allowed_edge_types)
            if edge_types != tuple(sorted(set(edge_types))):
                raise ValueError("allowed edge types must be sorted and unique")
        if any(
            not node.evidence_ref.matches_analysis(self.analysis_ref)
            or not node.evidence_ref.matches_subject(
                finding_id=node.finding_ref,
                asset_ref=node.asset_ref,
            )
            for node in self.nodes
        ):
            raise ValueError("neighborhood node evidence bindings are inconsistent")
        if any(
            not edge.evidence_ref.matches_analysis(self.analysis_ref)
            or not edge.evidence_ref.matches_subject(finding_id=None, asset_ref=None)
            for edge in self.edges
        ):
            raise ValueError("neighborhood edge evidence bindings are inconsistent")
        return self
