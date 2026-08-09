"""Export JSON Schema 2020-12 documents for the wire-contract DTOs (``G0``/``VAL-030``).

Pydantic emits draft-2020-12-compatible schemas; this module pins the ``$schema`` dialect and gives a
stable, named registry so the committed schema goldens can be regenerated and drift-checked.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from bundleInspector.mcp_server.contract.analysis import (
    AnalysisCompletenessView,
    AnalysisManifest,
    AuthorizedAnalysis,
    EvidenceRef,
    FindingContext,
    FindingQuery,
    FindingQueryPage,
    FindingSummary,
)
from bundleInspector.mcp_server.contract.capabilities import CapabilityDocument
from bundleInspector.mcp_server.contract.collaboration import (
    CollaborationManifest,
    EvidenceAppendResult,
    ExternalObservationInput,
    FeedbackAppendResult,
    FeedbackAssessmentInput,
    FeedbackOverlayPage,
    ValidationEvidencePage,
    ValidationHandoff,
)
from bundleInspector.mcp_server.contract.envelopes import (
    AvailabilityComponent,
    ErrorEnvelope,
    SuccessEnvelope,
)
from bundleInspector.mcp_server.contract.flow import FlowPathView
from bundleInspector.mcp_server.contract.neighborhood import CorrelationNeighborhoodView
from bundleInspector.mcp_server.contract.provenance import ProvenanceView
from bundleInspector.mcp_server.contract.request_contract import RequestContractView
from bundleInspector.mcp_server.contract.source import (
    CancelPlanView,
    DisclosureCandidate,
    DisclosurePlanView,
    SourceSlice,
)

__all__ = ["JSON_SCHEMA_DIALECT", "SCHEMA_MODELS", "export_schema", "all_schemas"]

JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"

# Golden file stem -> model. Every closed DTO reachable from these appears in the generated ``$defs``.
SCHEMA_MODELS: dict[str, type[BaseModel]] = {
    "success_envelope": SuccessEnvelope,
    "error_envelope": ErrorEnvelope,
    "availability_component": AvailabilityComponent,
    "capability_document": CapabilityDocument,
    "analysis_manifest": AnalysisManifest,
    "finding_summary": FindingSummary,
    "finding_context": FindingContext,
    "analysis_completeness_view": AnalysisCompletenessView,
    "evidence_ref": EvidenceRef,
    "finding_query": FindingQuery,
    "finding_query_page": FindingQueryPage,
    "authorized_analysis": AuthorizedAnalysis,
    "disclosure_candidate": DisclosureCandidate,
    "disclosure_plan_view": DisclosurePlanView,
    "source_slice": SourceSlice,
    "cancel_plan_view": CancelPlanView,
    "provenance_view": ProvenanceView,
    "correlation_neighborhood_view": CorrelationNeighborhoodView,
    "request_contract_view": RequestContractView,
    "flow_path_view": FlowPathView,
    "validation_handoff": ValidationHandoff,
    "collaboration_manifest": CollaborationManifest,
    "external_observation_input": ExternalObservationInput,
    "evidence_append_result": EvidenceAppendResult,
    "validation_evidence_page": ValidationEvidencePage,
    "feedback_assessment_input": FeedbackAssessmentInput,
    "feedback_append_result": FeedbackAppendResult,
    "feedback_overlay_page": FeedbackOverlayPage,
}


def export_schema(model: type[BaseModel]) -> dict[str, Any]:
    """Return the JSON Schema 2020-12 document for ``model`` with the dialect pinned."""
    schema = model.model_json_schema()
    return {"$schema": JSON_SCHEMA_DIALECT, **schema}


def all_schemas() -> dict[str, dict[str, Any]]:
    """Return every registered schema keyed by its golden file stem."""
    return {name: export_schema(model) for name, model in SCHEMA_MODELS.items()}
