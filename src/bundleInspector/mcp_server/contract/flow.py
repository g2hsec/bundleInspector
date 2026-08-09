"""Flow-path DTOs (doc 09 sec. 9.2 ``get_flow_path``; sub-increment 2f-4).

An ordered, credential-free projection of a taint-flow finding's source→sink path: the source and sink
endpoints (kind + line, never a raw value) and the ordered, redacted flow steps, plus the
confirmed/probable evidence state. Bounded by a step-depth budget with honest truncation.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, StrictBool, model_validator

from bundleInspector.mcp_server.contract.analysis import (
    ANALYSIS_SCHEMA_VERSION,
    AnalysisRef,
    EvidenceRef,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt

__all__ = [
    "FLOW_MAX_STEPS",
    "FlowEndpoint",
    "FlowPathView",
    "FlowStep",
]

FLOW_MAX_STEPS = 8
_BoundedCursor = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]


def _same_evidence_scope(left: EvidenceRef, right: EvidenceRef) -> bool:
    return (
        left.analysis_id == right.analysis_id
        and left.analysis_revision == right.analysis_revision
        and left.projection_revision == right.projection_revision
        and left.finding_id == right.finding_id
        and left.asset_ref == right.asset_ref
    )


class FlowStep(ContractModel):
    """One ordered step along the data-flow path (a redacted human-readable description)."""

    order: StrictNonNegativeInt
    description: str
    evidence_ref: EvidenceRef


class FlowEndpoint(ContractModel):
    """A flow source or sink: its kind and line, never a raw captured value."""

    kind: str
    evidence_ref: EvidenceRef
    line: StrictNonNegativeInt | None = None
    attribute: str | None = None
    sink_source: str | None = None


class FlowPathView(ContractModel):
    """An ordered source→sink flow path for one taint-flow finding (doc 09 sec. 9.2)."""

    schema_version: Literal["mcp-ai-analysis-7"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    finding_ref: str = Field(strict=True, min_length=1, max_length=160)
    state: str
    direction: str
    source: FlowEndpoint
    sink: FlowEndpoint
    steps: tuple[FlowStep, ...] = Field(max_length=FLOW_MAX_STEPS)
    step_count: StrictNonNegativeInt
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: StrictBool
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> FlowPathView:
        if (
            self.step_count != len(self.steps)
            or self.returned != self.step_count
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("flow-path page counts and continuation must agree")
        if not self.evidence_ref.matches_analysis(
            self.analysis_ref
        ) or self.evidence_ref.finding_id != self.finding_ref:
            raise ValueError("flow-path evidence must match analysis_ref and finding_ref")
        nested_refs = (
            self.source.evidence_ref,
            self.sink.evidence_ref,
            *(step.evidence_ref for step in self.steps),
        )
        if any(
            not _same_evidence_scope(self.evidence_ref, evidence_ref)
            for evidence_ref in nested_refs
        ):
            raise ValueError("flow-path nested evidence bindings are inconsistent")
        return self
