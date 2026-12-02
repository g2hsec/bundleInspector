"""Exhaustive actual-FastMCP checks for the 19-tool privileged wire boundary."""

from __future__ import annotations

import asyncio
import copy
import gc
import json
import re
import weakref
from typing import Any, Literal

import jsonschema
import pytest
from pydantic import BaseModel

from bundleInspector.mcp_server.contract.canonical import canonical_json_text
from bundleInspector.mcp_server.privileged.collaboration_service import (
    CollaborationCursorError,
    CollaborationServiceUnavailable,
)
from bundleInspector.mcp_server.privileged.projector import PrivilegedCursorError
from bundleInspector.mcp_server.privileged.server import create_privileged_server
from bundleInspector.mcp_server.privileged.service import (
    AuditError,
    PassiveResourceUnavailable,
)
from tests.mcp_chaining.wire_helpers import (
    assert_closed_wire_output_schema,
    error_envelope,
    success_data,
    success_envelope,
)

_PASSIVE_TOOLS = {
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
}
_COLLABORATION_TOOLS = {
    "create_validation_handoff",
    "get_collaboration_manifest",
    "append_validation_evidence",
    "query_validation_evidence",
    "append_feedback_assessment",
    "get_feedback_overlay",
}
_ALL_TOOLS = {"get_capabilities", *_PASSIVE_TOOLS, *_COLLABORATION_TOOLS}
_ANALYSIS_TARGET_TOOLS = _ALL_TOOLS - {
    "get_capabilities",
    "list_authorized_analyses",
}
_REQUEST_ID = re.compile(r"^req-[0-9a-f]{32}$")
_DIGEST = "a" * 64
_ANALYSIS_ID = f"priv-analysis-{'A' * 24}"
_FINDING_ID = f"priv-finding-{'B' * 24}"
_PLAN_ID = f"disclosure-{'c' * 24}"
_ITEM_ID = f"slice-{'d' * 16}"
_ANALYSIS_REVISION = "analysis-revision-1"
_PROJECTION_REVISION = "projection-revision-1"
_SOURCE_SCOPED_DIGEST = "a" * 32
_PARENT_EVIDENCE_REVISION = "b" * 64
_EVIDENCE_REVISION = "c" * 64
_FEEDBACK_EVIDENCE_REVISION = "d" * 64
_PROJECTED_PRODUCER_REF = f"collab-producer-{'1' * 32}"
_PROJECTED_REQUEST_REF = f"collab-request-{'2' * 32}"
_PROJECTED_RESPONSE_REF = f"collab-response-{'3' * 32}"
_UNEXPECTED_CANARY = "WIRE_UNEXPECTED_EXCEPTION_CANARY_7f9a"
_Mode = Literal[
    "success",
    "unavailable",
    "unexpected",
    "cursor",
    "cursor_cause",
    "audit_cause",
    "float",
    "invalid_mapping",
    "invalid_model",
]

_SUBJECT = {
    "finding_ref": _FINDING_ID,
    "finding_revision": "finding-revision-1",
    "asset_binding": {
        "asset_ref": "asset-1",
        "entity_revision": "entity-revision-1",
        "source_revision": "source-revision-1",
        "transform_revision": "transform-revision-1",
        "entity_byte_domain": "http_entity_after_transfer_and_content_decoding",
        "target": {
            "scheme": "https",
            "ascii_host": "example.com",
            "effective_port": 443,
            "normalized_path": "/app.js",
            "query": [],
            "target_revision": _DIGEST,
        },
        "target_mapping": None,
    },
}
_OBSERVATION = {
    "handoff_id": "handoff-1",
    "subject": _SUBJECT,
    "producer_mode": "passive_observation",
    "observation_kind": "response_metadata",
    "observation_state": "present",
    "producer_observation_ref": "observation-1",
    "observed_at": 1,
    "request_revision": "request-revision-1",
    "response_revision": "response-revision-1",
    "status_code": 200,
    "content_type_class": "json",
    "content_length_bytes": 100,
    "completeness": "partial",
    "truncated": True,
    "reason_codes": ["capture_present", "response_truncated"],
}
_FEEDBACK = {
    "handoff_id": "handoff-1",
    "subject_refs": [_FINDING_ID],
    "cited_evidence_refs": ["evidence-1"],
    "assessment": "supports",
    "reason_codes": ["observation_present", "source_unverified"],
    "supersedes": [],
}

_VALID_ARGUMENTS: dict[str, dict[str, Any]] = {
    "get_capabilities": {},
    "list_authorized_analyses": {"limit": 1},
    "get_analysis_manifest": {"analysis_id": _ANALYSIS_ID},
    "query_findings": {"analysis_id": _ANALYSIS_ID, "limit": 1},
    "get_finding_context": {
        "analysis_id": _ANALYSIS_ID,
        "finding_id": _FINDING_ID,
    },
    "get_completeness": {"analysis_id": _ANALYSIS_ID, "limit": 1},
    "plan_source_disclosure": {
        "analysis_id": _ANALYSIS_ID,
        "candidates": [{"slice_anchor_id": "anchor-1"}],
        "idempotency_key": "idempotency-1",
    },
    "get_source_slice": {
        "analysis_id": _ANALYSIS_ID,
        "disclosure_plan_id": _PLAN_ID,
        "item_id": _ITEM_ID,
    },
    "cancel_source_disclosure_plan": {
        "analysis_id": _ANALYSIS_ID,
        "disclosure_plan_id": _PLAN_ID,
        "idempotency_key": "idempotency-1",
    },
    "get_provenance": {
        "analysis_id": _ANALYSIS_ID,
        "subject_ids": [_FINDING_ID],
        "limit": 1,
    },
    "get_correlation_neighborhood": {
        "analysis_id": _ANALYSIS_ID,
        "refs": [_FINDING_ID],
    },
    "get_request_contract": {
        "analysis_id": _ANALYSIS_ID,
        "finding_id": _FINDING_ID,
        "limit": 2,
    },
    "get_flow_path": {
        "analysis_id": _ANALYSIS_ID,
        "finding_id": _FINDING_ID,
        "max_steps": 1,
    },
    "create_validation_handoff": {
        "analysis_id": _ANALYSIS_ID,
        "finding_refs": [_FINDING_ID],
        "observation_requirements": ["response_metadata"],
        "expected_analysis_revision": _ANALYSIS_REVISION,
        "idempotency_key": "idempotency-1",
    },
    "get_collaboration_manifest": {
        "analysis_id": _ANALYSIS_ID,
        "expected_analysis_revision": _ANALYSIS_REVISION,
        "limit": 1,
    },
    "append_validation_evidence": {
        "analysis_id": _ANALYSIS_ID,
        "observations": [_OBSERVATION],
        "expected_analysis_revision": _ANALYSIS_REVISION,
        "expected_parent_evidence_revision": _PARENT_EVIDENCE_REVISION,
        "idempotency_key": "idempotency-1",
    },
    "query_validation_evidence": {
        "analysis_id": _ANALYSIS_ID,
        "expected_analysis_revision": _ANALYSIS_REVISION,
        "evidence_revision": _EVIDENCE_REVISION,
        "limit": 1,
    },
    "append_feedback_assessment": {
        "analysis_id": _ANALYSIS_ID,
        "assessment": _FEEDBACK,
        "expected_analysis_revision": _ANALYSIS_REVISION,
        "expected_parent_evidence_revision": _EVIDENCE_REVISION,
        "idempotency_key": "idempotency-1",
    },
    "get_feedback_overlay": {
        "analysis_id": _ANALYSIS_ID,
        "expected_analysis_revision": _ANALYSIS_REVISION,
        "evidence_revision": _FEEDBACK_EVIDENCE_REVISION,
        "limit": 1,
    },
}

_INVALID_ARGUMENTS: dict[str, dict[str, Any]] = {
    name: (
        {"unexpected": True}
        if name == "get_capabilities"
        else {"limit": "invalid"}
        if name == "list_authorized_analyses"
        else {}
    )
    for name in _ALL_TOOLS
}

_BOUNDARY_CASES: tuple[tuple[str, dict[str, Any], str], ...] = (
    ("list_authorized_analyses", {"limit": 0}, "INVALID_ARGUMENT"),
    (
        "list_authorized_analyses",
        {"dashboard_analysis_ref": "dashboard-analysis-invalid"},
        "RESOURCE_UNAVAILABLE",
    ),
    ("get_analysis_manifest", {"analysis_id": "job-1"}, "RESOURCE_UNAVAILABLE"),
    (
        "get_analysis_manifest",
        {"expected_analysis_revision": "revision\n"},
        "INVALID_ARGUMENT",
    ),
    ("query_findings", {"sort": "not-a-sort"}, "INVALID_ARGUMENT"),
    ("query_findings", {"literal": "x" * 257}, "INVALID_ARGUMENT"),
    ("query_findings", {"value_type": "value\n"}, "INVALID_ARGUMENT"),
    ("query_findings", {"limit": 101}, "INVALID_ARGUMENT"),
    ("query_findings", {"cursor": "cursor\n"}, "CURSOR_INVALID"),
    (
        "query_findings",
        {"dashboard_finding_ref": "dashboard-finding-invalid"},
        "RESOURCE_UNAVAILABLE",
    ),
    ("get_finding_context", {"finding_id": "finding-1"}, "RESOURCE_UNAVAILABLE"),
    ("plan_source_disclosure", {"candidates": []}, "INVALID_ARGUMENT"),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor-1"}] * 21},
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {
            "candidates": [
                {"slice_anchor_id": "anchor-1"},
                {"slice_anchor_id": "anchor-1", "before": 1},
            ]
        },
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor-1", "before": 51}]},
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor-1", "max_utf8_bytes": 0}]},
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor-1", "purpose_code": "audit\n"}]},
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor-1", "purpose_code": ""}]},
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor-1", "purpose_code": "x" * 161}]},
        "INVALID_ARGUMENT",
    ),
    (
        "plan_source_disclosure",
        {"candidates": [{"slice_anchor_id": "anchor\n"}]},
        "RESOURCE_UNAVAILABLE",
    ),
    (
        "plan_source_disclosure",
        {"idempotency_key": "x" * 129},
        "INVALID_ARGUMENT",
    ),
    (
        "get_source_slice",
        {"disclosure_plan_id": "plan-1"},
        "RESOURCE_UNAVAILABLE",
    ),
    ("get_source_slice", {"item_id": "item-1"}, "RESOURCE_UNAVAILABLE"),
    (
        "cancel_source_disclosure_plan",
        {"idempotency_key": ""},
        "INVALID_ARGUMENT",
    ),
    ("get_provenance", {"subject_ids": []}, "INVALID_ARGUMENT"),
    (
        "get_provenance",
        {"subject_ids": [_FINDING_ID] * 21},
        "INVALID_ARGUMENT",
    ),
    ("get_provenance", {"subject_ids": ["finding-1"]}, "RESOURCE_UNAVAILABLE"),
    ("get_provenance", {"limit": 201}, "INVALID_ARGUMENT"),
    ("get_provenance", {"cursor": "="}, "CURSOR_INVALID"),
    ("get_correlation_neighborhood", {"refs": []}, "INVALID_ARGUMENT"),
    (
        "get_correlation_neighborhood",
        {"refs": ["finding-1"]},
        "RESOURCE_UNAVAILABLE",
    ),
    (
        "get_correlation_neighborhood",
        {"refs": [_FINDING_ID, _FINDING_ID]},
        "INVALID_ARGUMENT",
    ),
    (
        "get_correlation_neighborhood",
        {"allowed_edge_types": ["unknown"]},
        "INVALID_ARGUMENT",
    ),
    (
        "get_correlation_neighborhood",
        {"allowed_edge_types": ["same_file", "same_file"]},
        "INVALID_ARGUMENT",
    ),
    ("get_correlation_neighborhood", {"max_hops": 5}, "INVALID_ARGUMENT"),
    ("get_correlation_neighborhood", {"max_nodes": 0}, "INVALID_ARGUMENT"),
    ("get_correlation_neighborhood", {"max_edges": 0}, "INVALID_ARGUMENT"),
    ("get_correlation_neighborhood", {"max_edges": 401}, "INVALID_ARGUMENT"),
    ("get_request_contract", {"field_selector": []}, "INVALID_ARGUMENT"),
    (
        "get_request_contract",
        {"field_selector": ["field"] * 201},
        "INVALID_ARGUMENT",
    ),
    (
        "get_request_contract",
        {"field_selector": ["field", "field"]},
        "INVALID_ARGUMENT",
    ),
    ("get_flow_path", {"direction": "sideways"}, "INVALID_ARGUMENT"),
    ("get_flow_path", {"max_steps": 9}, "INVALID_ARGUMENT"),
    ("create_validation_handoff", {"finding_refs": []}, "INVALID_ARGUMENT"),
    (
        "create_validation_handoff",
        {"finding_refs": [_FINDING_ID, _FINDING_ID]},
        "INVALID_ARGUMENT",
    ),
    (
        "create_validation_handoff",
        {"observation_requirements": ["response_metadata", "response_metadata"]},
        "INVALID_ARGUMENT",
    ),
    ("create_validation_handoff", {"ttl_seconds": 901}, "INVALID_ARGUMENT"),
    (
        "create_validation_handoff",
        {"idempotency_key": "short"},
        "INVALID_ARGUMENT",
    ),
    ("append_validation_evidence", {"observations": []}, "INVALID_ARGUMENT"),
    (
        "append_validation_evidence",
        {"expected_parent_evidence_revision": "bad"},
        "INVALID_ARGUMENT",
    ),
    (
        "append_validation_evidence",
        {"observations": [{**_OBSERVATION, "handoff_id": "handoff\n"}]},
        "RESOURCE_UNAVAILABLE",
    ),
    (
        "query_validation_evidence",
        {"handoff_id": "handoff\n"},
        "RESOURCE_UNAVAILABLE",
    ),
    ("query_validation_evidence", {"subject_refs": []}, "INVALID_ARGUMENT"),
    (
        "query_validation_evidence",
        {"subject_refs": [_FINDING_ID, _FINDING_ID]},
        "INVALID_ARGUMENT",
    ),
    ("query_validation_evidence", {"cursor": "bad\n"}, "CURSOR_INVALID"),
    (
        "append_feedback_assessment",
        {"idempotency_key": "short"},
        "INVALID_ARGUMENT",
    ),
    (
        "append_feedback_assessment",
        {"assessment": {**_FEEDBACK, "subject_refs": ["finding\n"]}},
        "RESOURCE_UNAVAILABLE",
    ),
    ("get_feedback_overlay", {"limit": 0}, "INVALID_ARGUMENT"),
    ("get_feedback_overlay", {"cursor": "bad\n"}, "CURSOR_INVALID"),
)


def _analysis_ref() -> dict[str, str]:
    return {
        "analysis_id": _ANALYSIS_ID,
        "analysis_revision": _ANALYSIS_REVISION,
        "projection_revision": _PROJECTION_REVISION,
        "analysis_kind": "remote",
    }


def _evidence_ref(
    *,
    finding_id: str | None = None,
    asset_ref: str | None = None,
    scoped_evidence_digest: str = _DIGEST,
    coordinate_space: str | None = None,
    span: tuple[int, int] | None = None,
) -> dict[str, object]:
    return {
        "analysis_id": _ANALYSIS_ID,
        "analysis_revision": _ANALYSIS_REVISION,
        "projection_revision": _PROJECTION_REVISION,
        "scoped_evidence_digest": scoped_evidence_digest,
        "finding_id": finding_id,
        "asset_ref": asset_ref,
        "coordinate_space": coordinate_space,
        "span": list(span) if span is not None else None,
    }


def _finding_summary(
    *,
    finding_id: str = _FINDING_ID,
    asset_ref: str | None = None,
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "evidence_ref": _evidence_ref(finding_id=finding_id, asset_ref=asset_ref),
        "dashboard_finding_ref": f"dashboard-finding-{'e' * 32}",
        "category": "endpoint",
        "severity": "high",
        "confidence": "high",
        "title": "Endpoint finding",
        "meaning": {
            "kind": "request_site", "basis": "static_flow", "execution": "unverified",
            "security_impact": "not_assessed", "limitations": ["runtime_execution_unverified"],
        },
        "tags": [],
        "tags_total": 0,
        "tags_truncated": False,
        "asset_ref": asset_ref,
        "risk_score_permille": 900,
    }


def _evidence_event() -> dict[str, Any]:
    return {
        **_OBSERVATION,
        "producer_observation_ref": _PROJECTED_PRODUCER_REF,
        "request_revision": _PROJECTED_REQUEST_REF,
        "response_revision": _PROJECTED_RESPONSE_REF,
        "event_id": "collab-evidence-1",
        "event_digest": _DIGEST,
        "head_sequence": 1,
        "ordinal": 0,
        "parent_evidence_revision": _PARENT_EVIDENCE_REVISION,
        "evidence_revision": _EVIDENCE_REVISION,
        "recorded_at": 1,
    }


def _feedback_event() -> dict[str, Any]:
    return {
        **_FEEDBACK,
        "feedback_id": "collab-feedback-1",
        "feedback_digest": _DIGEST,
        "head_sequence": 2,
        "parent_evidence_revision": _EVIDENCE_REVISION,
        "evidence_revision": _FEEDBACK_EVIDENCE_REVISION,
        "recorded_at": 2,
    }


def _success_payload(tool_name: str) -> dict[str, Any]:
    if tool_name == "list_authorized_analyses":
        return {
            "analyses": [
                {
                    "analysis_id": _ANALYSIS_ID,
                    "dashboard_analysis_ref": f"dashboard-analysis-{'a' * 32}",
                    "analysis_kind": "remote",
                    "finalization_state": "canonical",
                    "counts": {
                        "findings": 1,
                        "assets": 1,
                        "correlations": 0,
                        "clusters": 0,
                    },
                }
            ],
            "dashboard_analysis_ref": None,
            "total": 2,
            "returned": 1,
            "truncated": True,
            "next_cursor": "cursor-1",
        }
    if tool_name == "get_analysis_manifest":
        return {
            "ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(),
            "finalization_state": "canonical",
            "counts": {
                "findings": 1,
                "assets": 1,
                "correlations": 0,
                "clusters": 0,
            },
            "parser_identities": ["tree-sitter-javascript"],
            "rule_identities": ["endpoint-rule"],
            "rule_identities_total": 1,
            "rule_identities_truncated": False,
            "correlator_identities": [],
            "correlation_quality": {
                "state": "complete",
                "reason_code": "correlation_analysis_complete",
                "candidate_attempts": 0,
                "emitted": 0,
                "duplicate_dropped": 0,
                "truncated_candidates": 0,
                "truncated_candidates_lower_bound": 0,
                "truncated_candidates_unknown": 0,
            },
            "feature_availability": [
                {
                    "feature": "runtime_observation",
                    "state": "not_collected",
                    "reason_code": "collector_evidence_unavailable",
                },
                {
                    "feature": "source_slice",
                    "state": "unavailable",
                    "reason_code": "source_not_collected",
                },
                {
                    "feature": "request_contract",
                    "state": "available",
                    "reason_code": None,
                },
                {
                    "feature": "flow_path",
                    "state": "unavailable",
                    "reason_code": "flow_path_not_detected",
                },
                {
                    "feature": "correlations",
                    "state": "unavailable",
                    "reason_code": "correlations_not_detected",
                },
                {
                    "feature": "provenance",
                    "state": "available",
                    "reason_code": None,
                },
                {
                    "feature": "completeness",
                    "state": "available",
                    "reason_code": None,
                },
                {
                    "feature": "external_validation",
                    "state": "not_collected",
                    "reason_code": "collaboration_evidence_not_collected",
                },
            ],
            "stage_completeness": [
                {"stage": "collect", "state": "available", "reason_code": None}
            ],
        }
    if tool_name == "query_findings":
        return {
            "analysis_ref": _analysis_ref(),
            "findings": [_finding_summary()],
            "total": 2,
            "returned": 1,
            "truncated": True,
            "next_cursor": "cursor-1",
        }
    if tool_name == "get_finding_context":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
            "summary": _finding_summary(),
            "links": [
                {
                    "component": "source_slice",
                    "state": "not_collected",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": "source_disclosure_not_provisioned",
                },
                {
                    "component": "request_contract",
                    "state": "available",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": None,
                },
                {
                    "component": "flow_path",
                    "state": "unavailable",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": "flow_path_not_detected",
                },
                {
                    "component": "provenance",
                    "state": "available",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": None,
                },
                {
                    "component": "completeness",
                    "state": "available",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": None,
                },
                {
                    "component": "correlations",
                    "state": "unavailable",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": "correlations_not_detected",
                },
                {
                    "component": "validation",
                    "state": "not_collected",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "reason_code": "collaboration_evidence_not_collected",
                },
            ]
        }
    if tool_name == "get_completeness":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(),
            "status": "partial",
            "stage_completeness": [
                {
                    "stage": "collect",
                    "state": "failed",
                    "reason_code": "analysis_issue",
                    "affected_count": 1,
                }
            ],
            "issues": [
                {
                    "code": "analysis_issue",
                    "stage": "collect",
                    "state": "failed",
                    "reason_code": "analysis_issue",
                    "affected_count": 1,
                }
            ],
            "issues_truncated": True,
            "total": 2,
            "returned": 1,
            "truncated": True,
            "next_cursor": "cursor-1",
        }
    if tool_name == "plan_source_disclosure":
        return {
            "analysis_ref": _analysis_ref(),
            "plan_id": _PLAN_ID,
            "analysis_revision": _ANALYSIS_REVISION,
            "projection_revision": _PROJECTION_REVISION,
            "source_revision": "source-revision-1",
            "total_bytes": 0,
            "budget_bytes": 0,
            "committed_bytes": 0,
            "reserved_bytes": 0,
            "remaining_bytes": 0,
            "items": [],
            "rejected": [{"anchor_ref": "anchor-1", "reason": "INVALID_SPAN"}],
            "expiry_epoch_seconds": 10,
        }
    if tool_name == "get_source_slice":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(
                finding_id=_FINDING_ID,
                scoped_evidence_digest=_SOURCE_SCOPED_DIGEST,
                coordinate_space="normalized_utf8",
                span=(0, 5),
            ),
            "disclosure_plan_id": _PLAN_ID,
            "item_id": _ITEM_ID,
            "anchor_ref": "anchor-1",
            "analysis_revision": _ANALYSIS_REVISION,
            "projection_revision": _PROJECTION_REVISION,
            "source_revision": "source-revision-1",
            "coordinate_space": "normalized_utf8",
            "text": "line\n",
            "byte_start": 0,
            "byte_end": 5,
            "byte_length": 5,
            "start_line": 1,
            "end_line": 1,
            "scoped_digest": _SOURCE_SCOPED_DIGEST,
            "redacted": True,
            "truncated": True,
            "source_map_relation": "not_collected",
            "disclosure_committed_bytes": 5,
            "disclosure_remaining_bytes": 0,
        }
    if tool_name == "cancel_source_disclosure_plan":
        return {
            "analysis_ref": _analysis_ref(),
            "plan_id": _PLAN_ID,
            "released_uncommitted_bytes": 0,
            "retained_committed_bytes": 0,
        }
    if tool_name == "get_provenance":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(),
            "subject_refs": [_FINDING_ID],
            "records": [
                {
                    "kind": "collector",
                    "asset_ref": "priv-asset-AAAAAAAAAAAAAAAAAAAAAAAA",
                    "state": "available",
                    "reason_code": None,
                    "evidence_digest": _DIGEST,
                    "evidence_ref": _evidence_ref(
                        asset_ref="priv-asset-AAAAAAAAAAAAAAAAAAAAAAAA"
                    ),
                    "attributes": [
                        {"name": "source", "value": "static"},
                        {"name": "status_code", "value": "200"},
                        {"name": "discovery_paths", "value": "1"},
                        {"name": "first_party", "value": "true"},
                    ],
                }
            ],
            "total": 2,
            "returned": 1,
            "truncated": True,
            "next_cursor": "cursor-1",
        }
    if tool_name == "get_correlation_neighborhood":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(),
            "seed_refs": [_FINDING_ID],
            "allowed_edge_types": None,
            "max_hops": 2,
            "max_nodes": 200,
            "max_edges": 400,
            "nodes": [
                {
                    "finding_ref": _FINDING_ID,
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    "category": "endpoint",
                    "severity": "high",
                    "confidence": "high",
                    "hop": 0,
                }
            ],
            "edges": [],
            "node_count": 1,
            "edge_count": 0,
            "total": 1,
            "returned": 1,
            "has_cycles": False,
            "truncated": False,
            "next_cursor": None,
        }
    if tool_name == "get_request_contract":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
            "finding_ref": _FINDING_ID,
            "field_selector": None,
            "method": "POST",
            "url_template": "/api/items",
            "confidence": "high",
            "headers": [
                {
                    "name": "content-type",
                    "value": "application/json",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                }
            ],
            "query_params": [],
            "body": {
                "kind": "json",
                "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                "fields": [
                    {
                        "name": "item",
                        "value_type": "string",
                        "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                    }
                ],
                "fields_truncated": False,
            },
            "notes": [],
            "names_truncated": True,
            "total": 3,
            "returned": 2,
            "truncated": True,
            "next_cursor": "cursor-1",
        }
    if tool_name == "get_flow_path":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
            "finding_ref": _FINDING_ID,
            "state": "confirmed",
            "direction": "forward",
            "source": {
                "kind": "location",
                "line": 1,
                "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
            },
            "sink": {
                "kind": "fetch",
                "line": 2,
                "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
            },
            "steps": [
                {
                    "order": 0,
                    "description": "location to fetch",
                    "evidence_ref": _evidence_ref(finding_id=_FINDING_ID),
                }
            ],
            "step_count": 1,
            "total": 2,
            "returned": 1,
            "truncated": True,
            "next_cursor": "cursor-1",
        }
    if tool_name == "create_validation_handoff":
        return {
            "analysis_ref": _analysis_ref(),
            "policy_revision": "policy-1",
            "scope_claim_ref": "scope-1",
            "scope_claim_revision": "scope-revision-1",
            "request_semantics_revision": "request-semantics-1",
            "subjects": [_SUBJECT],
            "observation_requirements": ["response_metadata"],
            "allowed_producer_modes": ["passive_observation"],
            "expires_at": 10,
            "handoff_id": "collab-handoff-1",
            "handoff_digest": _DIGEST,
            "issued_at": 1,
        }
    if tool_name == "get_collaboration_manifest":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_head": {"sequence": 2, "revision": _FEEDBACK_EVIDENCE_REVISION},
            "handoffs": [
                {
                    "handoff_id": "collab-handoff-1",
                    "handoff_digest": _DIGEST,
                    "subject_refs": [_FINDING_ID],
                    "issued_at": 1,
                    "expires_at": 10,
                }
            ],
            "handoffs_truncated": False,
            "evidence_event_count": 1,
            "feedback_event_count": 1,
            "total": 1,
            "returned": 1,
            "truncated": False,
            "next_cursor": None,
        }
    if tool_name == "append_validation_evidence":
        return {
            "analysis_ref": _analysis_ref(),
            "previous_head": {
                "sequence": 0,
                "revision": _PARENT_EVIDENCE_REVISION,
            },
            "current_head": {"sequence": 1, "revision": _EVIDENCE_REVISION},
            "accepted_count": 1,
            "events": [_evidence_event()],
        }
    if tool_name == "query_validation_evidence":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_head": {"sequence": 1, "revision": _EVIDENCE_REVISION},
            "events": [_evidence_event()],
            "total": 1,
            "returned": 1,
            "truncated": False,
            "next_cursor": None,
        }
    if tool_name == "append_feedback_assessment":
        return {
            "analysis_ref": _analysis_ref(),
            "previous_head": {"sequence": 1, "revision": _EVIDENCE_REVISION},
            "current_head": {
                "sequence": 2,
                "revision": _FEEDBACK_EVIDENCE_REVISION,
            },
            "event": _feedback_event(),
        }
    if tool_name == "get_feedback_overlay":
        return {
            "analysis_ref": _analysis_ref(),
            "evidence_head": {
                "sequence": 2,
                "revision": _FEEDBACK_EVIDENCE_REVISION,
            },
            "events": [_feedback_event()],
            "total": 1,
            "returned": 1,
            "truncated": False,
            "next_cursor": None,
        }
    return {"operation": tool_name}


class _PassiveAdapterDouble:
    enabled_analysis_modes = frozenset({"remote", "local"})
    permitted_tools = frozenset(_PASSIVE_TOOLS)

    def __init__(
        self,
        mode: _Mode,
        *,
        overrides: dict[str, Any] | None = None,
    ) -> None:
        self.mode = mode
        self.overrides = overrides or {}

    async def list_authorized_analyses_page(
        self,
        **arguments: Any,
    ) -> Any:
        self._raise_if_needed()
        if self.mode == "invalid_mapping":
            return {"unexpected": True}
        if self.mode == "invalid_model":
            return _InvalidServiceModel()
        payload = copy.deepcopy(
            self.overrides.get(
                "list_authorized_analyses",
                _success_payload("list_authorized_analyses"),
            )
        )
        selector = arguments.get("dashboard_analysis_ref")
        if "list_authorized_analyses" not in self.overrides:
            payload["dashboard_analysis_ref"] = selector
            if selector is not None:
                payload["analyses"][0]["dashboard_analysis_ref"] = selector
        return payload

    def __getattr__(self, tool_name: str) -> Any:
        async def operation(*_args: Any, **arguments: Any) -> Any:
            self._raise_if_needed()
            if self.mode == "float":
                return {"non_canonical_float": 1.5}
            if self.mode == "invalid_mapping":
                return {"unexpected": True}
            if self.mode == "invalid_model":
                return _InvalidServiceModel()
            if tool_name in self.overrides:
                return copy.deepcopy(self.overrides[tool_name])
            payload = _success_payload(tool_name)
            if tool_name == "get_request_contract":
                selector = arguments.get("field_selector")
                payload["field_selector"] = (
                    list(selector) if selector is not None else None
                )
            elif tool_name == "get_correlation_neighborhood":
                payload.update(
                    seed_refs=sorted(arguments["refs"]),
                    allowed_edge_types=(
                        sorted(arguments["allowed_edge_types"])
                        if arguments.get("allowed_edge_types") is not None
                        else None
                    ),
                    max_hops=arguments.get("max_hops", 2),
                    max_nodes=arguments.get("max_nodes", 200),
                    max_edges=arguments.get("max_edges", 400),
                )
            return payload

        return operation

    def _raise_if_needed(self) -> None:
        if self.mode == "unavailable":
            raise PassiveResourceUnavailable()
        if self.mode == "unexpected":
            raise RuntimeError(_UNEXPECTED_CANARY)
        if self.mode == "cursor":
            raise PrivilegedCursorError("cursor canary")
        if self.mode == "cursor_cause":
            try:
                raise ValueError("incidental cause")
            except ValueError as error:
                raise PrivilegedCursorError("cursor canary") from error
        if self.mode == "audit_cause":
            try:
                raise ValueError("incidental cause")
            except ValueError as error:
                raise AuditError("audit canary") from error


class _CollaborationAdapterDouble:
    permitted_tools = frozenset(_COLLABORATION_TOOLS)

    def __init__(
        self,
        mode: _Mode,
        *,
        overrides: dict[str, Any] | None = None,
    ) -> None:
        self.mode = mode
        self.overrides = overrides or {}

    def __getattr__(self, tool_name: str) -> Any:
        async def operation(*_args: Any, **_kwargs: Any) -> Any:
            if self.mode == "unavailable":
                raise CollaborationServiceUnavailable()
            if self.mode == "unexpected":
                raise RuntimeError(_UNEXPECTED_CANARY)
            if self.mode == "cursor":
                raise CollaborationCursorError()
            if self.mode == "float":
                return {"non_canonical_float": 1.5}
            if self.mode == "invalid_mapping":
                return {"unexpected": True}
            if self.mode == "invalid_model":
                return _InvalidServiceModel()
            if tool_name in self.overrides:
                return copy.deepcopy(self.overrides[tool_name])
            return _success_payload(tool_name)

        return operation


class _InvalidServiceModel(BaseModel):
    unexpected: bool = True


def _server(
    mode: _Mode,
    *,
    overrides: dict[str, Any] | None = None,
) -> Any:
    passive: Any = _PassiveAdapterDouble(mode, overrides=overrides)
    collaboration: Any = _CollaborationAdapterDouble(mode, overrides=overrides)
    return create_privileged_server(passive, collaboration)


def _assert_bounded_closed_input_schema(schema: dict[str, Any]) -> None:
    invalid_scalar_pattern = r"[\u0000-\u001F\u007F\uD800-\uDFFF]"

    def visit(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item)
            return
        if not isinstance(node, dict):
            return
        node_type = node.get("type")
        if node_type == "object":
            assert node.get("additionalProperties") is False
        elif node_type == "string":
            assert any(key in node for key in ("const", "enum", "maxLength"))
            assert any(
                isinstance(rule, dict)
                and rule.get("not", {}).get("pattern") == invalid_scalar_pattern
                for rule in node.get("allOf", [])
            )
        elif node_type == "array":
            assert isinstance(node.get("maxItems"), int)
        elif node_type in {"integer", "number"}:
            assert isinstance(node.get("maximum"), int)
        for value in node.values():
            visit(value)

    visit(schema)


def _host_visible_result_bytes(result: Any) -> int:
    return len(
        canonical_json_text(
            result.model_dump(mode="json", by_alias=True, exclude_none=True)
        ).encode("utf-8")
    )


def _normalized_error(result: Any) -> dict[str, Any]:
    envelope = error_envelope(result).model_dump(mode="json")
    envelope.pop("request_id")
    return envelope


@pytest.mark.asyncio
async def test_all_19_tools_serve_closed_canonical_success_envelopes() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    request_ids: set[str] = set()
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        tools = (await client.list_tools()).tools
        assert {tool.name for tool in tools} == _ALL_TOOLS
        for tool in tools:
            _assert_bounded_closed_input_schema(tool.inputSchema)
            assert_closed_wire_output_schema(tool.outputSchema)
            result = await client.call_tool(tool.name, _VALID_ARGUMENTS[tool.name])
            envelope = success_envelope(result)
            jsonschema.Draft202012Validator(tool.outputSchema).validate(
                result.structuredContent
            )
            injected = copy.deepcopy(result.structuredContent)
            assert isinstance(injected, dict)
            injected["data"]["unexpected"] = True
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.Draft202012Validator(tool.outputSchema).validate(injected)
            assert _REQUEST_ID.fullmatch(envelope.request_id)
            request_ids.add(envelope.request_id)
            assert (
                _host_visible_result_bytes(result)
                <= envelope.truncation.estimated_context_tokens
            )
            if tool.name == "get_capabilities":
                assert envelope.subject.analysis_id is None
                assert envelope.analysis_revision is None
                assert envelope.projection_revision is None
                assert envelope.evidence_revision is None
                assert envelope.completeness.status == "not_applicable"
                assert (
                    envelope.data["envelope_schema_versions"]["collaboration"]
                    == "mcp-ai-collaboration-2"
                )
                assert envelope.data["limits"]["combined_read_payload_bytes"] == {
                    "default": 262_144,
                    "hard_max": 262_144,
                }
                assert envelope.resource_links[0].uri == "bundleinspector://capabilities"
            elif tool.name == "list_authorized_analyses":
                assert envelope.data["total"] == 2
                assert envelope.truncation.total_items.state == "known"
                assert envelope.truncation.total_items.value == 2
                assert envelope.truncation.next_cursor == "cursor-1"
            elif tool.name == "get_analysis_manifest":
                assert envelope.analysis_revision == _ANALYSIS_REVISION
                assert envelope.projection_revision == _PROJECTION_REVISION
                assert envelope.completeness.status == "complete"
            elif tool.name == "query_findings":
                assert envelope.truncation.truncated is True
                assert envelope.truncation.returned_items == 1
                assert envelope.truncation.total_items.state == "known"
                assert envelope.truncation.total_items.value == 2
                assert envelope.truncation.next_cursor == "cursor-1"
            elif tool.name == "get_finding_context":
                assert envelope.completeness.status == "partial"
            elif tool.name == "plan_source_disclosure":
                assert envelope.completeness.status == "unknown"
                assert envelope.completeness.components[0].reason_code == (
                    "COMPLETENESS_NOT_REPORTED"
                )
            elif tool.name == "get_source_slice":
                assert envelope.completeness.status == "partial"
                assert envelope.truncation.truncated is True
            elif tool.name in {
                "append_validation_evidence",
                "query_validation_evidence",
            }:
                assert envelope.evidence_revision == _EVIDENCE_REVISION
            elif tool.name in {
                "get_collaboration_manifest",
                "append_feedback_assessment",
                "get_feedback_overlay",
            }:
                assert envelope.evidence_revision == _FEEDBACK_EVIDENCE_REVISION
            if tool.name in _ANALYSIS_TARGET_TOOLS:
                assert envelope.subject.analysis_id == _ANALYSIS_ID
                assert envelope.analysis_revision == _ANALYSIS_REVISION
                assert envelope.projection_revision == _PROJECTION_REVISION
            else:
                assert envelope.subject.analysis_id is None
                assert envelope.analysis_revision is None
                assert envelope.projection_revision is None
        assert len(request_ids) == len(_ALL_TOOLS)


@pytest.mark.parametrize(
    "case",
    [
        "plan-empty-anchor-refs",
        "plan-duplicate-anchor-refs",
        "plan-duplicate-item-id",
        "plan-accepted-rejected-anchor",
        "plan-full-source-budget",
        "plan-unsupported-budget",
        "plan-hard-budget-on-default-runtime",
        "plan-default-remaining-lower-bound",
        "plan-too-many-items",
        "plan-unsafe-rejection-reason",
        "slice-empty-anchor-ref",
        "slice-coordinate-space",
        "slice-scoped-digest",
        "slice-default-budget-cap",
        "cancel-default-budget-cap",
    ],
)
@pytest.mark.asyncio
async def test_source_disclosure_identity_and_coordinate_forgeries_fail_closed(
    case: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    if case.startswith("plan-"):
        tool_name = "plan_source_disclosure"
        payload = _success_payload(tool_name)
        first_item = {
            "item_id": _ITEM_ID,
            "anchor_refs": ["anchor-1"],
            "byte_start": 0,
            "byte_end": 5,
            "byte_length": 5,
        }
        payload.update(
            total_bytes=200,
            budget_bytes=20,
            committed_bytes=0,
            reserved_bytes=5,
            remaining_bytes=15,
            items=[first_item],
            rejected=[],
        )
        if case == "plan-empty-anchor-refs":
            first_item["anchor_refs"] = []
            payload["rejected"] = [
                {"anchor_ref": "anchor-1", "reason": "BUDGET_EXCEEDED"}
            ]
        elif case == "plan-duplicate-anchor-refs":
            first_item["anchor_refs"] = ["anchor-1", "anchor-1"]
        elif case == "plan-duplicate-item-id":
            payload.update(
                reserved_bytes=10,
                remaining_bytes=10,
                items=[
                    first_item,
                    {
                        "item_id": _ITEM_ID,
                        "anchor_refs": ["anchor-1"],
                        "byte_start": 5,
                        "byte_end": 10,
                        "byte_length": 5,
                    },
                ],
            )
        elif case == "plan-full-source-budget":
            first_item.update(byte_end=100, byte_length=100)
            payload.update(
                total_bytes=100,
                budget_bytes=100,
                reserved_bytes=100,
                remaining_bytes=0,
            )
        elif case == "plan-unsupported-budget":
            payload.update(
                budget_bytes=19,
                remaining_bytes=14,
            )
        elif case == "plan-hard-budget-on-default-runtime":
            payload.update(
                budget_bytes=40,
                remaining_bytes=35,
            )
        elif case == "plan-default-remaining-lower-bound":
            payload["remaining_bytes"] = 0
        elif case == "plan-too-many-items":
            payload.update(
                total_bytes=1_000,
                budget_bytes=100,
                reserved_bytes=21,
                remaining_bytes=79,
                items=[
                    {
                        "item_id": f"slice-{index}",
                        "anchor_refs": ["anchor-1"],
                        "byte_start": index * 2,
                        "byte_end": index * 2 + 1,
                        "byte_length": 1,
                    }
                    for index in range(21)
                ],
            )
        elif case == "plan-unsafe-rejection-reason":
            payload.update(
                reserved_bytes=0,
                remaining_bytes=20,
                items=[],
                rejected=[
                    {
                        "anchor_ref": "anchor-1",
                        "reason": r"C:\Users\Alice Smith\private\key.txt",
                    }
                ],
            )
        else:
            payload["rejected"] = [
                {"anchor_ref": "anchor-1", "reason": "BUDGET_EXCEEDED"}
            ]
    else:
        tool_name = (
            "cancel_source_disclosure_plan"
            if case == "cancel-default-budget-cap"
            else "get_source_slice"
        )
        payload = _success_payload(tool_name)
        if case == "cancel-default-budget-cap":
            payload.update(
                released_uncommitted_bytes=32 * 1024 + 1,
                retained_committed_bytes=32 * 1024,
            )
        elif case == "slice-empty-anchor-ref":
            payload["anchor_ref"] = ""
        elif case == "slice-coordinate-space":
            payload["coordinate_space"] = "raw_bytes"
        elif case == "slice-default-budget-cap":
            payload.update(
                disclosure_committed_bytes=32 * 1024 + 1,
                disclosure_remaining_bytes=32 * 1024,
            )
        else:
            payload["scoped_digest"] = _DIGEST

    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, _VALID_ARGUMENTS[tool_name])
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


@pytest.mark.asyncio
async def test_all_19_tools_map_malformed_input_to_closed_error_envelopes() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        for tool_name in sorted(_ALL_TOOLS):
            result = await client.call_tool(tool_name, _INVALID_ARGUMENTS[tool_name])
            envelope = error_envelope(result)
            assert envelope.error.code.value == "INVALID_ARGUMENT"
            assert envelope.error.retryable is False


@pytest.mark.asyncio
async def test_semantic_bounds_preserve_error_taxonomy() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        for tool_name, changes, expected_code in _BOUNDARY_CASES:
            arguments = copy.deepcopy(_VALID_ARGUMENTS[tool_name])
            arguments.update(copy.deepcopy(changes))
            result = await client.call_tool(tool_name, arguments)
            envelope = error_envelope(result)
            assert envelope.error.code.value == expected_code, (
                tool_name,
                changes,
                envelope,
            )


@pytest.mark.asyncio
async def test_all_19_tools_reject_control_and_invalid_unicode_without_internal_errors() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        for canary in ("\n", "\x00", "\ud800"):
            for tool_name in sorted(_ALL_TOOLS):
                arguments = copy.deepcopy(_VALID_ARGUMENTS[tool_name])
                if tool_name == "get_capabilities":
                    arguments["unexpected"] = canary
                    expected_code = "INVALID_ARGUMENT"
                elif tool_name == "list_authorized_analyses":
                    arguments["dashboard_analysis_ref"] = canary
                    expected_code = "RESOURCE_UNAVAILABLE"
                else:
                    arguments["analysis_id"] = canary
                    expected_code = "RESOURCE_UNAVAILABLE"
                result = await client.call_tool(tool_name, arguments)
                envelope = error_envelope(result)
                assert envelope.error.code.value == expected_code
                assert canary not in json.dumps(
                    envelope.model_dump(mode="json"),
                    ensure_ascii=False,
                )


@pytest.mark.asyncio
async def test_unknown_tool_opaque_denials_and_structural_errors_are_distinct() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("unavailable")
    ) as client:
        unavailable = await client.call_tool(
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
        )
        malformed = await client.call_tool(
            "get_analysis_manifest",
            {"analysis_id": "job-1"},
        )
        malformed_again = await client.call_tool(
            "get_analysis_manifest",
            {"analysis_id": "job-1"},
        )
        invalid = await client.call_tool(
            "query_findings",
            {**_VALID_ARGUMENTS["query_findings"], "sort": "invalid"},
        )
        unknown_tool = await client.call_tool("not_a_registered_tool", {})

    assert _normalized_error(unavailable) == _normalized_error(malformed)
    assert _normalized_error(malformed) == _normalized_error(malformed_again)
    malformed_ids = {
        error_envelope(malformed).request_id,
        error_envelope(malformed_again).request_id,
    }
    assert len(malformed_ids) == 2
    assert error_envelope(malformed).error.code.value == "RESOURCE_UNAVAILABLE"
    assert error_envelope(invalid).error.code.value == "INVALID_ARGUMENT"
    assert error_envelope(unknown_tool).error.code.value == "CAPABILITY_DENIED"


@pytest.mark.asyncio
async def test_typed_passive_and_collaboration_cursor_failures_are_cursor_invalid() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server("cursor")) as client:
        passive = await client.call_tool(
            "query_findings",
            {**_VALID_ARGUMENTS["query_findings"], "cursor": "cursor-1"},
        )
        collaboration = await client.call_tool(
            "query_validation_evidence",
            {
                **_VALID_ARGUMENTS["query_validation_evidence"],
                "cursor": "cursor-1",
            },
        )
    assert error_envelope(passive).error.code.value == "CURSOR_INVALID"
    assert error_envelope(collaboration).error.code.value == "CURSOR_INVALID"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "expected_code"),
    [("cursor_cause", "CURSOR_INVALID"), ("audit_cause", "INTERNAL_ERROR")],
)
async def test_outer_typed_failures_take_precedence_over_incidental_causes(
    mode: _Mode,
    expected_code: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server(mode)) as client:
        result = await client.call_tool(
            "query_findings",
            _VALID_ARGUMENTS["query_findings"],
        )
    envelope = error_envelope(result)
    assert envelope.error.code.value == expected_code
    assert "canary" not in json.dumps(envelope.model_dump(mode="json")).lower()


def _forged_output_cases() -> tuple[tuple[str, dict[str, Any], dict[str, Any]], ...]:
    dashboard_selector = f"dashboard-analysis-{'b' * 32}"
    list_payload = _success_payload("list_authorized_analyses")
    list_payload["analyses"][0]["dashboard_analysis_ref"] = dashboard_selector

    revision_payload = _success_payload("query_findings")
    revision_payload["analysis_ref"]["analysis_revision"] = "analysis-revision-forged"

    identity_payload = _success_payload("get_finding_context")
    identity_payload["analysis_ref"]["analysis_id"] = f"priv-analysis-{'C' * 24}"

    query_confirmed_noise = _success_payload("query_findings")
    query_confirmed_noise["findings"][0].update(
        confirmed=True,
        is_noise=True,
    )

    context_confirmed_noise = _success_payload("get_finding_context")
    context_confirmed_noise["summary"].update(
        confirmed=True,
        is_noise=True,
    )

    sort_payload = _success_payload("query_findings")
    low_finding_id = f"priv-finding-{'C' * 24}"
    low = _finding_summary(finding_id=low_finding_id)
    low["dashboard_finding_ref"] = f"dashboard-finding-{'c' * 32}"
    low["severity"] = "low"
    critical_finding_id = f"priv-finding-{'D' * 24}"
    critical = _finding_summary(finding_id=critical_finding_id)
    critical["dashboard_finding_ref"] = f"dashboard-finding-{'d' * 32}"
    critical["severity"] = "critical"
    sort_payload.update(
        findings=[low, critical],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    graph_budget = _success_payload("get_correlation_neighborhood")
    second_node = copy.deepcopy(graph_budget["nodes"][0])
    second_node["finding_ref"] = f"priv-finding-{'C' * 24}"
    second_node["evidence_ref"] = _evidence_ref(
        finding_id=second_node["finding_ref"]
    )
    second_node["hop"] = 1
    graph_budget.update(
        nodes=[*graph_budget["nodes"], second_node],
        node_count=2,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
        max_nodes=1,
    )

    graph_filter = _success_payload("get_correlation_neighborhood")
    graph_filter.update(
        allowed_edge_types=["same_file"],
        edges=[
            {
                "edge_id": "priv-correlation-AAAAAAAAAAAAAAAAAAAAAAAA",
                "evidence_ref": _evidence_ref(),
                "edge_type": "taint",
                "source_ref": _FINDING_ID,
                "target_ref": _FINDING_ID,
                "confidence": "high",
                "reasoning": "connected by a taint data-flow",
            }
        ],
        edge_count=1,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    graph_duplicate_node = _success_payload("get_correlation_neighborhood")
    graph_duplicate_node.update(
        nodes=[
            graph_duplicate_node["nodes"][0],
            copy.deepcopy(graph_duplicate_node["nodes"][0]),
        ],
        node_count=2,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    graph_duplicate_edge = _success_payload("get_correlation_neighborhood")
    duplicate_edge = {
        "edge_id": "priv-correlation-AAAAAAAAAAAAAAAAAAAAAAAA",
        "evidence_ref": _evidence_ref(),
        "edge_type": "taint",
        "source_ref": _FINDING_ID,
        "target_ref": _FINDING_ID,
        "confidence": "high",
        "reasoning": "connected by a taint data-flow",
    }
    graph_duplicate_edge.update(
        edges=[duplicate_edge, copy.deepcopy(duplicate_edge)],
        edge_count=2,
        total=3,
        returned=3,
        truncated=False,
        next_cursor=None,
    )

    provenance_duplicate = _success_payload("get_provenance")
    provenance_duplicate.update(
        records=[
            provenance_duplicate["records"][0],
            copy.deepcopy(provenance_duplicate["records"][0]),
        ],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    provenance_order = _success_payload("get_provenance")
    collector_record = provenance_order["records"][0]
    parser_record = copy.deepcopy(collector_record)
    parser_record["kind"] = "parser"
    provenance_order.update(
        records=[parser_record, collector_record],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    request_count = _success_payload("get_request_contract")
    request_count["notes"] = ["schema-valid count canary"]

    flow_count = _success_payload("get_flow_path")
    flow_count["returned"] = 0

    flow_duplicate_order = _success_payload("get_flow_path")
    duplicate_step = copy.deepcopy(flow_duplicate_order["steps"][0])
    flow_duplicate_order.update(
        steps=[flow_duplicate_order["steps"][0], duplicate_step],
        step_count=2,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    flow_gapped_order = _success_payload("get_flow_path")
    gapped_step = copy.deepcopy(flow_gapped_order["steps"][0])
    gapped_step["order"] = 2
    flow_gapped_order.update(
        steps=[flow_gapped_order["steps"][0], gapped_step],
        step_count=2,
        total=3,
        returned=2,
        truncated=True,
        next_cursor="cursor-1",
    )

    flow_reversed_order = _success_payload("get_flow_path")
    first_reversed_step = copy.deepcopy(flow_reversed_order["steps"][0])
    first_reversed_step["order"] = 1
    second_reversed_step = copy.deepcopy(flow_reversed_order["steps"][0])
    flow_reversed_order.update(
        steps=[first_reversed_step, second_reversed_step],
        step_count=2,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    analysis_duplicate = _success_payload("list_authorized_analyses")
    analysis_duplicate.update(
        analyses=[
            analysis_duplicate["analyses"][0],
            copy.deepcopy(analysis_duplicate["analyses"][0]),
        ],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    finding_duplicate = _success_payload("query_findings")
    finding_duplicate.update(
        findings=[
            finding_duplicate["findings"][0],
            copy.deepcopy(finding_duplicate["findings"][0]),
        ],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    handoff_duplicate = _success_payload("get_collaboration_manifest")
    handoff_duplicate.update(
        handoffs=[
            handoff_duplicate["handoffs"][0],
            copy.deepcopy(handoff_duplicate["handoffs"][0]),
        ],
        total=2,
        returned=2,
    )

    evidence_duplicate = _success_payload("query_validation_evidence")
    evidence_duplicate.update(
        events=[
            evidence_duplicate["events"][0],
            copy.deepcopy(evidence_duplicate["events"][0]),
        ],
        total=2,
        returned=2,
    )

    evidence_order = _success_payload("query_validation_evidence")
    later_evidence = copy.deepcopy(evidence_order["events"][0])
    later_evidence["ordinal"] = 1
    earlier_evidence = copy.deepcopy(evidence_order["events"][0])
    earlier_evidence["event_id"] = "collab-evidence-2"
    evidence_order.update(
        events=[later_evidence, earlier_evidence],
        total=2,
        returned=2,
    )

    evidence_lineage = _success_payload("query_validation_evidence")
    second_lineage = copy.deepcopy(evidence_lineage["events"][0])
    second_lineage.update(
        event_id="collab-evidence-2",
        ordinal=1,
        evidence_revision="e" * 64,
    )
    evidence_lineage.update(
        events=[evidence_lineage["events"][0], second_lineage],
        total=2,
        returned=2,
    )

    feedback_duplicate = _success_payload("get_feedback_overlay")
    feedback_duplicate.update(
        events=[
            feedback_duplicate["events"][0],
            copy.deepcopy(feedback_duplicate["events"][0]),
        ],
        total=2,
        returned=2,
    )

    feedback_order = _success_payload("get_feedback_overlay")
    earlier_feedback = copy.deepcopy(feedback_order["events"][0])
    earlier_feedback.update(
        feedback_id="collab-feedback-2",
        head_sequence=1,
        parent_evidence_revision=_PARENT_EVIDENCE_REVISION,
        evidence_revision=_EVIDENCE_REVISION,
    )
    feedback_order.update(
        events=[feedback_order["events"][0], earlier_feedback],
        total=2,
        returned=2,
    )

    feedback_disjoint = _success_payload("get_feedback_overlay")
    feedback_disjoint["events"][0]["subject_refs"] = [
        f"priv-finding-{'C' * 24}"
    ]

    return (
        (
            "list_authorized_analyses",
            {
                **_VALID_ARGUMENTS["list_authorized_analyses"],
                "dashboard_analysis_ref": dashboard_selector,
            },
            list_payload,
        ),
        (
            "query_findings",
            {
                **_VALID_ARGUMENTS["query_findings"],
                "expected_analysis_revision": _ANALYSIS_REVISION,
            },
            revision_payload,
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            identity_payload,
        ),
        (
            "query_findings",
            _VALID_ARGUMENTS["query_findings"],
            query_confirmed_noise,
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            context_confirmed_noise,
        ),
        ("query_findings", _VALID_ARGUMENTS["query_findings"], sort_payload),
        (
            "get_correlation_neighborhood",
            {
                **_VALID_ARGUMENTS["get_correlation_neighborhood"],
                "max_nodes": 1,
            },
            graph_budget,
        ),
        (
            "get_correlation_neighborhood",
            {
                **_VALID_ARGUMENTS["get_correlation_neighborhood"],
                "allowed_edge_types": ["same_file"],
            },
            graph_filter,
        ),
        (
            "get_correlation_neighborhood",
            _VALID_ARGUMENTS["get_correlation_neighborhood"],
            graph_duplicate_node,
        ),
        (
            "get_correlation_neighborhood",
            _VALID_ARGUMENTS["get_correlation_neighborhood"],
            graph_duplicate_edge,
        ),
        (
            "get_provenance",
            {**_VALID_ARGUMENTS["get_provenance"], "limit": 2},
            provenance_duplicate,
        ),
        (
            "get_provenance",
            {**_VALID_ARGUMENTS["get_provenance"], "limit": 2},
            provenance_order,
        ),
        (
            "get_request_contract",
            _VALID_ARGUMENTS["get_request_contract"],
            request_count,
        ),
        ("get_flow_path", _VALID_ARGUMENTS["get_flow_path"], flow_count),
        (
            "get_flow_path",
            _VALID_ARGUMENTS["get_flow_path"],
            flow_duplicate_order,
        ),
        (
            "get_flow_path",
            _VALID_ARGUMENTS["get_flow_path"],
            flow_gapped_order,
        ),
        (
            "get_flow_path",
            _VALID_ARGUMENTS["get_flow_path"],
            flow_reversed_order,
        ),
        (
            "list_authorized_analyses",
            {**_VALID_ARGUMENTS["list_authorized_analyses"], "limit": 2},
            analysis_duplicate,
        ),
        (
            "query_findings",
            {**_VALID_ARGUMENTS["query_findings"], "limit": 2},
            finding_duplicate,
        ),
        (
            "get_collaboration_manifest",
            {**_VALID_ARGUMENTS["get_collaboration_manifest"], "limit": 2},
            handoff_duplicate,
        ),
        (
            "query_validation_evidence",
            {**_VALID_ARGUMENTS["query_validation_evidence"], "limit": 2},
            evidence_duplicate,
        ),
        (
            "query_validation_evidence",
            {**_VALID_ARGUMENTS["query_validation_evidence"], "limit": 2},
            evidence_order,
        ),
        (
            "query_validation_evidence",
            {**_VALID_ARGUMENTS["query_validation_evidence"], "limit": 2},
            evidence_lineage,
        ),
        (
            "get_feedback_overlay",
            {**_VALID_ARGUMENTS["get_feedback_overlay"], "limit": 2},
            feedback_duplicate,
        ),
        (
            "get_feedback_overlay",
            {**_VALID_ARGUMENTS["get_feedback_overlay"], "limit": 2},
            feedback_order,
        ),
        (
            "get_feedback_overlay",
            {
                **_VALID_ARGUMENTS["get_feedback_overlay"],
                "subject_refs": [_FINDING_ID],
            },
            feedback_disjoint,
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "arguments", "payload"),
    _forged_output_cases(),
    ids=(
        "analysis-list-selector",
        "analysis-revision",
        "analysis-identity",
        "query-confirmed-noise",
        "context-confirmed-noise",
        "finding-sort",
        "graph-budget",
        "graph-edge-filter",
        "graph-duplicate-node",
        "graph-duplicate-edge",
        "provenance-duplicate-record",
        "provenance-kind-order",
        "request-count-including-notes",
        "flow-returned-count",
        "flow-duplicate-order",
        "flow-gapped-order",
        "flow-reversed-order",
        "analysis-duplicate-id",
        "finding-duplicate-id",
        "handoff-duplicate-id",
        "evidence-duplicate-id-position",
        "evidence-position-order",
        "evidence-transition-lineage",
        "feedback-duplicate-id-sequence",
        "feedback-sequence-order",
        "feedback-disjoint-subject-filter",
    ),
)
async def test_schema_valid_forged_service_facts_fail_closed(
    tool_name: str,
    arguments: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, arguments)
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


def _unredacted_service_output_cases() -> tuple[
    tuple[str, dict[str, Any], str],
    ...,
]:
    finding_path = _success_payload("query_findings")
    finding_path["findings"][0]["title"] = (
        r"Endpoint from C:\Users\wire-canary\project\app.js"
    )

    finding_credential = _success_payload("query_findings")
    finding_credential["findings"][0]["title"] = (
        f"Credential ghp_{'A' * 36}"
    )

    request_path = _success_payload("get_request_contract")
    request_path["url_template"] = (
        r"C:\Users\wire-canary\project\request.json"
    )

    flow_path = _success_payload("get_flow_path")
    flow_path["steps"][0]["description"] = (
        r"loaded from C:\Users\wire-canary\project\flow.js"
    )

    source_credential = _success_payload("get_source_slice")
    source_credential["text"] = f"const key = 'ghp_{'A' * 36}';\n"
    source_bytes = len(source_credential["text"].encode("utf-8"))
    source_credential.update(
        byte_end=source_bytes,
        byte_length=source_bytes,
        disclosure_committed_bytes=source_bytes,
        redacted=False,
    )
    source_credential["evidence_ref"] = _evidence_ref(
        finding_id=_FINDING_ID,
        scoped_evidence_digest=_SOURCE_SCOPED_DIGEST,
        coordinate_space="normalized_utf8",
        span=(0, source_bytes),
    )
    return (
        ("query_findings", finding_path, "wire-canary"),
        ("query_findings", finding_credential, f"ghp_{'A' * 36}"),
        ("get_request_contract", request_path, "wire-canary"),
        ("get_flow_path", flow_path, "wire-canary"),
        ("get_source_slice", source_credential, f"ghp_{'A' * 36}"),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "payload", "canary"),
    _unredacted_service_output_cases(),
    ids=(
        "finding-local-path",
        "finding-credential",
        "request-local-path",
        "flow-local-path",
        "source-credential",
    ),
)
async def test_schema_valid_original_service_strings_are_preserved(
    tool_name: str,
    payload: dict[str, Any],
    canary: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, _VALID_ARGUMENTS[tool_name])
    assert success_data(result)
    assert canary in canonical_json_text(
        result.model_dump(mode="json", by_alias=True, exclude_none=True)
    )


@pytest.mark.asyncio
async def test_source_slice_retains_explicitly_disclosed_local_path_text() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_source_slice")
    path_text = "const p = 'C:\\Users\\wire-canary\\project\\app.js';\n"
    byte_length = len(path_text.encode("utf-8"))
    payload.update(
        text=path_text,
        byte_end=byte_length,
        byte_length=byte_length,
        disclosure_committed_bytes=byte_length,
    )
    payload["evidence_ref"] = _evidence_ref(
        finding_id=_FINDING_ID,
        scoped_evidence_digest=_SOURCE_SCOPED_DIGEST,
        coordinate_space="normalized_utf8",
        span=(0, byte_length),
    )
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_source_slice": payload})
    ) as client:
        result = await client.call_tool(
            "get_source_slice",
            _VALID_ARGUMENTS["get_source_slice"],
        )
    assert success_envelope(result).data["text"] == path_text


def _oversized_wire_payload(
    *,
    titles: list[str],
) -> dict[str, Any]:
    payload = _success_payload("query_findings")
    rows: list[dict[str, Any]] = []
    for index, title in enumerate(titles):
        finding_id = f"priv-finding-{index:024d}"
        row = _finding_summary(finding_id=finding_id)
        row.update(
            dashboard_finding_ref=f"dashboard-finding-{index:032x}",
            title=title,
        )
        rows.append(row)
    payload.update(
        findings=rows,
        total=len(rows),
        returned=len(rows),
        truncated=False,
        next_cursor=None,
    )
    return payload


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "limit"),
    (
        (_oversized_wire_payload(titles=["A" * 50_000] * 3), 3),
        (_oversized_wire_payload(titles=['"' * 45_000]), 1),
    ),
    ids=("data-payload-cap", "host-visible-cap"),
)
async def test_oversized_service_output_fails_closed_before_transport(
    payload: dict[str, Any],
    limit: int,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    arguments = {**_VALID_ARGUMENTS["query_findings"], "limit": limit}
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"query_findings": payload})
    ) as client:
        result = await client.call_tool("query_findings", arguments)
    envelope = error_envelope(result)
    assert envelope.error.code.value == "INTERNAL_ERROR"
    assert envelope.error.safe_details == {}


@pytest.mark.asyncio
async def test_large_output_below_both_wire_byte_caps_is_served() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    title = "A" * 60_000
    payload = _oversized_wire_payload(titles=[title])
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"query_findings": payload})
    ) as client:
        result = await client.call_tool(
            "query_findings",
            _VALID_ARGUMENTS["query_findings"],
        )
    envelope = success_envelope(result)
    assert envelope.data["findings"][0]["title"] == title
    assert _host_visible_result_bytes(result) <= 262_144


_RECOVERABLE_PAGE_TOOLS = (
    "list_authorized_analyses",
    "query_findings",
    "get_completeness",
    "get_provenance",
    "get_correlation_neighborhood",
    "get_request_contract",
    "get_flow_path",
    "get_collaboration_manifest",
    "query_validation_evidence",
    "get_feedback_overlay",
)


def _omitted_page_payload(tool_name: str) -> dict[str, Any]:
    payload = _success_payload(tool_name)
    returned = payload["returned"]
    assert isinstance(returned, int) and not isinstance(returned, bool)
    payload.update(
        total=max(payload["total"], returned + 1),
        truncated=False,
        next_cursor=None,
    )
    if tool_name == "get_completeness":
        payload["issues_truncated"] = False
    elif tool_name == "get_collaboration_manifest":
        payload["handoffs_truncated"] = False
    return payload


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", _RECOVERABLE_PAGE_TOOLS)
async def test_initial_page_cannot_omit_rows_without_a_continuation(
    tool_name: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _omitted_page_payload(tool_name)
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, _VALID_ARGUMENTS[tool_name])
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name",
    tuple(
        tool_name
        for tool_name in _RECOVERABLE_PAGE_TOOLS
        if tool_name != "get_correlation_neighborhood"
    ),
)
async def test_initial_page_must_fill_its_requested_capacity(
    tool_name: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload(tool_name)
    payload.update(
        total=max(2, payload["total"]),
        returned=1,
        truncated=True,
        next_cursor="cursor-1",
    )
    capacity_name = "max_steps" if tool_name == "get_flow_path" else "limit"
    arguments = {**_VALID_ARGUMENTS[tool_name], capacity_name: 2}
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, arguments)
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


@pytest.mark.parametrize("returned", [0, 1])
@pytest.mark.asyncio
async def test_truncated_finding_continuation_must_fill_requested_capacity(
    returned: int,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("query_findings")
    payload.update(
        findings=payload["findings"][:returned],
        total=3,
        returned=returned,
        truncated=True,
        next_cursor="cursor-next",
    )
    arguments = {
        **_VALID_ARGUMENTS["query_findings"],
        "limit": 2,
        "cursor": "cursor-prior",
    }
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"query_findings": payload})
    ) as client:
        result = await client.call_tool("query_findings", arguments)
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


@pytest.mark.asyncio
async def test_truncated_graph_page_must_saturate_a_graph_budget() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_correlation_neighborhood")
    payload.update(
        total=2,
        truncated=True,
        next_cursor="cursor-next",
    )
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_correlation_neighborhood": payload})
    ) as client:
        result = await client.call_tool(
            "get_correlation_neighborhood",
            _VALID_ARGUMENTS["get_correlation_neighborhood"],
        )
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


@pytest.mark.asyncio
async def test_truncated_graph_page_accepts_node_or_edge_budget_saturation() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    node_payload = _success_payload("get_correlation_neighborhood")
    node_payload.update(
        max_nodes=1,
        total=2,
        truncated=True,
        next_cursor="cursor-next",
    )

    edge_payload = _success_payload("get_correlation_neighborhood")
    second_node = copy.deepcopy(edge_payload["nodes"][0])
    second_node["finding_ref"] = f"priv-finding-{'D' * 24}"
    second_node["evidence_ref"] = _evidence_ref(
        finding_id=second_node["finding_ref"]
    )
    second_node["hop"] = 1
    edge_payload.update(
        nodes=[edge_payload["nodes"][0], second_node],
        edges=[
            {
                "edge_id": f"priv-correlation-{'E' * 24}",
                "evidence_ref": _evidence_ref(),
                "edge_type": "same_file",
                "source_ref": edge_payload["nodes"][0]["finding_ref"],
                "target_ref": second_node["finding_ref"],
                "confidence": "high",
                "reasoning": "findings located in the same asset",
            },
        ],
        max_edges=1,
        node_count=2,
        edge_count=1,
        total=4,
        returned=3,
        truncated=True,
        next_cursor="cursor-next",
    )

    for payload, changes in (
        (node_payload, {"max_nodes": 1}),
        (edge_payload, {"max_edges": 1}),
    ):
        async with memory.create_connected_server_and_client_session(
            _server("success", overrides={"get_correlation_neighborhood": payload})
        ) as client:
            result = await client.call_tool(
                "get_correlation_neighborhood",
                {
                    **_VALID_ARGUMENTS["get_correlation_neighborhood"],
                    **changes,
                },
            )
        assert success_envelope(result).data["truncated"] is True


@pytest.mark.asyncio
async def test_initial_flow_page_cannot_omit_a_consecutive_prefix() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_flow_path")
    second_step = copy.deepcopy(payload["steps"][0])
    payload["steps"][0]["order"] = 5
    second_step["order"] = 6
    payload.update(
        steps=[payload["steps"][0], second_step],
        step_count=2,
        total=10,
        returned=2,
        truncated=True,
        next_cursor="cursor-2",
    )
    arguments = {**_VALID_ARGUMENTS["get_flow_path"], "max_steps": 2}
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_flow_path": payload})
    ) as client:
        initial = await client.call_tool("get_flow_path", arguments)
        continuation = await client.call_tool(
            "get_flow_path",
            {**arguments, "cursor": "cursor-1"},
        )
    assert error_envelope(initial).error.code.value == "INTERNAL_ERROR"
    assert success_envelope(continuation).data["steps"][0]["order"] == 5


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", _RECOVERABLE_PAGE_TOOLS)
async def test_final_continuation_page_may_have_global_total_above_page_returned(
    tool_name: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _omitted_page_payload(tool_name)
    arguments = {
        **_VALID_ARGUMENTS[tool_name],
        "cursor": "cursor-1",
    }
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, arguments)
    assert success_envelope(result).data["next_cursor"] is None


def _forged_secondary_identity_cases() -> tuple[
    tuple[str, dict[str, Any], dict[str, Any], str],
    ...,
]:
    analysis = _success_payload("list_authorized_analyses")
    second_analysis = copy.deepcopy(analysis["analyses"][0])
    second_analysis["analysis_id"] = f"priv-analysis-{'C' * 24}"
    analysis.update(
        analyses=[analysis["analyses"][0], second_analysis],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    finding = _success_payload("query_findings")
    second_finding = copy.deepcopy(finding["findings"][0])
    second_finding["finding_id"] = f"priv-finding-{'C' * 24}"
    second_finding["evidence_ref"] = _evidence_ref(
        finding_id=second_finding["finding_id"]
    )
    finding.update(
        findings=[finding["findings"][0], second_finding],
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )

    handoff_digest = _success_payload("get_collaboration_manifest")
    second_handoff = copy.deepcopy(handoff_digest["handoffs"][0])
    second_handoff.update(
        handoff_id="collab-handoff-2",
    )
    handoff_digest.update(
        handoffs=[handoff_digest["handoffs"][0], second_handoff],
        total=2,
        returned=2,
    )

    handoff_subject = _success_payload("get_collaboration_manifest")
    handoff_subject["handoffs"][0]["subject_refs"] = [
        _FINDING_ID,
        _FINDING_ID,
    ]

    handoff_lifetime = _success_payload("get_collaboration_manifest")
    handoff_lifetime["handoffs"][0]["expires_at"] = 1

    evidence_digest = _success_payload("query_validation_evidence")
    second_evidence = copy.deepcopy(evidence_digest["events"][0])
    second_evidence.update(
        event_id="collab-evidence-2",
        ordinal=1,
        producer_observation_ref=f"collab-producer-{'9' * 32}",
    )
    evidence_digest.update(
        events=[evidence_digest["events"][0], second_evidence],
        total=2,
        returned=2,
    )

    evidence_producer = copy.deepcopy(evidence_digest)
    evidence_producer["events"][1]["event_digest"] = "e" * 64
    evidence_producer["events"][1]["producer_observation_ref"] = (
        evidence_producer["events"][0]["producer_observation_ref"]
    )

    feedback = _success_payload("get_feedback_overlay")
    second_feedback = copy.deepcopy(feedback["events"][0])
    second_feedback.update(
        feedback_id="collab-feedback-2",
        feedback_digest=feedback["events"][0]["feedback_digest"],
        head_sequence=1,
        parent_evidence_revision=_PARENT_EVIDENCE_REVISION,
        evidence_revision=_EVIDENCE_REVISION,
    )
    feedback.update(
        events=[second_feedback, feedback["events"][0]],
        total=2,
        returned=2,
    )

    return (
        (
            "list_authorized_analyses",
            {**_VALID_ARGUMENTS["list_authorized_analyses"], "limit": 2},
            analysis,
            "analysis-dashboard-ref",
        ),
        (
            "query_findings",
            {**_VALID_ARGUMENTS["query_findings"], "limit": 2},
            finding,
            "finding-dashboard-ref",
        ),
        (
            "get_collaboration_manifest",
            {**_VALID_ARGUMENTS["get_collaboration_manifest"], "limit": 2},
            handoff_digest,
            "handoff-digest",
        ),
        (
            "get_collaboration_manifest",
            _VALID_ARGUMENTS["get_collaboration_manifest"],
            handoff_subject,
            "handoff-subject",
        ),
        (
            "get_collaboration_manifest",
            _VALID_ARGUMENTS["get_collaboration_manifest"],
            handoff_lifetime,
            "handoff-lifetime",
        ),
        (
            "query_validation_evidence",
            {**_VALID_ARGUMENTS["query_validation_evidence"], "limit": 2},
            evidence_digest,
            "evidence-digest",
        ),
        (
            "query_validation_evidence",
            {**_VALID_ARGUMENTS["query_validation_evidence"], "limit": 2},
            evidence_producer,
            "evidence-producer-ref",
        ),
        (
            "get_feedback_overlay",
            {**_VALID_ARGUMENTS["get_feedback_overlay"], "limit": 2},
            feedback,
            "feedback-digest",
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "arguments", "payload", "_case_id"),
    _forged_secondary_identity_cases(),
    ids=tuple(case[3] for case in _forged_secondary_identity_cases()),
)
async def test_schema_valid_secondary_identity_forgery_fails_closed(
    tool_name: str,
    arguments: dict[str, Any],
    payload: dict[str, Any],
    _case_id: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, arguments)
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


def _forged_availability_registry_cases() -> tuple[
    tuple[str, dict[str, Any], dict[str, Any], str],
    ...,
]:
    duplicate_feature = _success_payload("get_analysis_manifest")
    duplicate_feature["feature_availability"].append(
        {
            "feature": "source_slice",
            "state": "available",
            "reason_code": None,
        }
    )

    missing_feature = _success_payload("get_analysis_manifest")
    missing_feature["feature_availability"] = [
        row
        for row in missing_feature["feature_availability"]
        if row["feature"] != "external_validation"
    ]

    duplicate_stage = _success_payload("get_analysis_manifest")
    duplicate_stage["stage_completeness"].append(
        {
            "stage": "collect",
            "state": "failed",
            "reason_code": "COLLECTION_FAILED",
        }
    )

    duplicate_identity = _success_payload("get_analysis_manifest")
    duplicate_identity["parser_identities"] = ["javascript", "javascript"]

    unsorted_identity = _success_payload("get_analysis_manifest")
    unsorted_identity["rule_identities"] = ["z-rule", "a-rule"]

    wrong_manifest_runtime = _success_payload("get_analysis_manifest")
    next(
        row
        for row in wrong_manifest_runtime["feature_availability"]
        if row["feature"] == "external_validation"
    )["reason_code"] = "collaboration_tier_not_enabled"

    duplicate_component = _success_payload("get_finding_context")
    duplicate_component["links"].append(copy.deepcopy(duplicate_component["links"][0]))

    missing_component = _success_payload("get_finding_context")
    missing_component["links"] = [
        row for row in missing_component["links"] if row["component"] != "validation"
    ]

    available_source_without_anchor = _success_payload("get_finding_context")
    available_source_without_anchor["links"][0].update(
        state="available",
        reason_code=None,
        anchor=None,
    )

    unavailable_source_with_anchor = _success_payload("get_finding_context")
    unavailable_source_with_anchor["links"][0]["anchor"] = "anchor-1"

    non_source_anchor = _success_payload("get_finding_context")
    non_source_anchor["links"][1]["anchor"] = "anchor-1"

    available_reason = _success_payload("get_finding_context")
    available_reason["links"][1]["reason_code"] = "CONTRADICTORY_REASON"

    unavailable_without_reason = _success_payload("get_finding_context")
    unavailable_without_reason["links"][2]["reason_code"] = None

    wrong_context_runtime = _success_payload("get_finding_context")
    next(
        row
        for row in wrong_context_runtime["links"]
        if row["component"] == "validation"
    )["reason_code"] = "collaboration_tier_not_enabled"

    return (
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            duplicate_feature,
            "manifest-duplicate-conflicting-feature",
        ),
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            missing_feature,
            "manifest-missing-feature",
        ),
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            duplicate_stage,
            "manifest-duplicate-conflicting-stage",
        ),
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            duplicate_identity,
            "manifest-duplicate-identity",
        ),
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            unsorted_identity,
            "manifest-unsorted-identity",
        ),
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            wrong_manifest_runtime,
            "manifest-forged-disabled-collaboration",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            duplicate_component,
            "context-duplicate-component",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            missing_component,
            "context-missing-component",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            available_source_without_anchor,
            "context-available-source-without-anchor",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            unavailable_source_with_anchor,
            "context-unavailable-source-anchor",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            non_source_anchor,
            "context-non-source-anchor",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            available_reason,
            "context-available-with-reason",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            unavailable_without_reason,
            "context-unavailable-without-reason",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            wrong_context_runtime,
            "context-forged-disabled-collaboration",
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "arguments", "payload", "_case_id"),
    _forged_availability_registry_cases(),
    ids=tuple(case[3] for case in _forged_availability_registry_cases()),
)
async def test_schema_valid_availability_registry_forgery_fails_closed(
    tool_name: str,
    arguments: dict[str, Any],
    payload: dict[str, Any],
    _case_id: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, arguments)
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


def _forged_reason_and_provenance_cases() -> tuple[
    tuple[str, dict[str, Any], dict[str, Any], str],
    ...,
]:
    path_canary = r"C:\Users\Alice Smith\private\key.txt"

    manifest_feature = _success_payload("get_analysis_manifest")
    manifest_feature["feature_availability"][0]["reason_code"] = path_canary

    manifest_stage = _success_payload("get_analysis_manifest")
    manifest_stage["stage_completeness"][0].update(
        state="failed",
        reason_code=path_canary,
    )

    context_link = _success_payload("get_finding_context")
    context_link["links"][0]["reason_code"] = path_canary

    completeness_stage = _success_payload("get_completeness")
    completeness_stage["stage_completeness"][0]["reason_code"] = path_canary

    completeness_issue_reason = _success_payload("get_completeness")
    completeness_issue_reason["issues"][0]["reason_code"] = path_canary

    completeness_issue_code = _success_payload("get_completeness")
    completeness_issue_code["issues"][0]["code"] = path_canary

    provenance_reason = _success_payload("get_provenance")
    provenance_reason["records"][0].update(
        state="unavailable",
        reason_code=path_canary,
    )

    provenance_attribute = _success_payload("get_provenance")
    provenance_attribute["records"][0]["attributes"] = [
        {"name": "source", "value": path_canary}
    ]

    provenance_missing_reason = _success_payload("get_provenance")
    provenance_missing_reason["records"][0].update(
        state="unavailable",
        reason_code=None,
    )

    provenance_duplicate_subject = _success_payload("get_provenance")
    provenance_duplicate_subject["subject_refs"] = [_FINDING_ID, _FINDING_ID]

    graph_reasoning = _success_payload("get_correlation_neighborhood")
    second_node = copy.deepcopy(graph_reasoning["nodes"][0])
    second_node.update(
        finding_ref=f"priv-finding-{'D' * 24}",
        hop=1,
    )
    second_node["evidence_ref"] = _evidence_ref(
        finding_id=second_node["finding_ref"]
    )
    graph_reasoning.update(
        nodes=[graph_reasoning["nodes"][0], second_node],
        edges=[
            {
                "edge_id": f"priv-correlation-{'E' * 24}",
                "evidence_ref": _evidence_ref(),
                "edge_type": "same_file",
                "source_ref": graph_reasoning["nodes"][0]["finding_ref"],
                "target_ref": second_node["finding_ref"],
                "confidence": "high",
                "reasoning": path_canary,
            }
        ],
        node_count=2,
        edge_count=1,
        total=3,
        returned=3,
    )

    return (
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            manifest_feature,
            "manifest-feature-reason-path",
        ),
        (
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
            manifest_stage,
            "manifest-stage-reason-path",
        ),
        (
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
            context_link,
            "context-link-reason-path",
        ),
        (
            "get_completeness",
            _VALID_ARGUMENTS["get_completeness"],
            completeness_stage,
            "completeness-stage-reason-path",
        ),
        (
            "get_completeness",
            _VALID_ARGUMENTS["get_completeness"],
            completeness_issue_reason,
            "completeness-issue-reason-path",
        ),
        (
            "get_completeness",
            _VALID_ARGUMENTS["get_completeness"],
            completeness_issue_code,
            "completeness-issue-code-path",
        ),
        (
            "get_provenance",
            _VALID_ARGUMENTS["get_provenance"],
            provenance_reason,
            "provenance-reason-path",
        ),
        (
            "get_provenance",
            _VALID_ARGUMENTS["get_provenance"],
            provenance_attribute,
            "provenance-attribute-path",
        ),
        (
            "get_provenance",
            _VALID_ARGUMENTS["get_provenance"],
            provenance_missing_reason,
            "provenance-unavailable-missing-reason",
        ),
        (
            "get_provenance",
            _VALID_ARGUMENTS["get_provenance"],
            provenance_duplicate_subject,
            "provenance-duplicate-subject",
        ),
        (
            "get_correlation_neighborhood",
            _VALID_ARGUMENTS["get_correlation_neighborhood"],
            graph_reasoning,
            "graph-reasoning-path",
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "arguments", "payload", "_case_id"),
    _forged_reason_and_provenance_cases(),
    ids=tuple(case[3] for case in _forged_reason_and_provenance_cases()),
)
async def test_reason_and_provenance_free_text_forgery_fails_closed(
    tool_name: str,
    arguments: dict[str, Any],
    payload: dict[str, Any],
    _case_id: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, arguments)
    envelope = error_envelope(result)
    assert envelope.error.code.value == "INTERNAL_ERROR"
    assert "alice" not in json.dumps(envelope.model_dump(mode="json")).lower()


@pytest.mark.asyncio
async def test_available_source_link_with_anchor_is_a_valid_context() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_finding_context")
    payload["links"][0].update(
        state="available",
        reason_code=None,
        anchor="anchor-1",
    )
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_finding_context": payload})
    ) as client:
        result = await client.call_tool(
            "get_finding_context",
            _VALID_ARGUMENTS["get_finding_context"],
        )
    assert success_envelope(result).data["links"][0]["anchor"] == "anchor-1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tool_name",
    ("query_findings", "get_finding_context"),
)
async def test_confirmed_non_noise_may_retain_likely_false_positive(
    tool_name: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload(tool_name)
    summary = (
        payload["findings"][0]
        if tool_name == "query_findings"
        else payload["summary"]
    )
    assert isinstance(summary, dict)
    summary.update(
        confirmed=True,
        is_noise=False,
        likely_false_positive=True,
    )
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, _VALID_ARGUMENTS[tool_name])
    assert success_envelope(result).data


@pytest.mark.asyncio
async def test_feedback_overlay_accepts_multi_subject_overlap_filter() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_feedback_overlay")
    payload["events"][0]["subject_refs"] = [
        _FINDING_ID,
        f"priv-finding-{'C' * 24}",
    ]
    arguments = {
        **_VALID_ARGUMENTS["get_feedback_overlay"],
        "subject_refs": [_FINDING_ID],
    }
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_feedback_overlay": payload})
    ) as client:
        result = await client.call_tool("get_feedback_overlay", arguments)
    assert success_envelope(result).data["events"][0]["subject_refs"] == (
        payload["events"][0]["subject_refs"]
    )


@pytest.mark.asyncio
async def test_validation_evidence_accepts_ordered_rows_from_one_transition() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("query_validation_evidence")
    second = copy.deepcopy(payload["events"][0])
    second.update(
        event_id="collab-evidence-2",
        event_digest="e" * 64,
        ordinal=1,
        producer_observation_ref=f"collab-producer-{'9' * 32}",
    )
    payload.update(
        events=[payload["events"][0], second],
        total=2,
        returned=2,
    )
    arguments = {
        **_VALID_ARGUMENTS["query_validation_evidence"],
        "limit": 2,
    }
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"query_validation_evidence": payload})
    ) as client:
        result = await client.call_tool("query_validation_evidence", arguments)
    assert [event["ordinal"] for event in success_envelope(result).data["events"]] == [
        0,
        1,
    ]


def _boolean_leaf_paths(
    value: object,
    path: tuple[str | int, ...] = (),
) -> list[tuple[tuple[str | int, ...], bool]]:
    leaves: list[tuple[tuple[str | int, ...], bool]] = []
    if isinstance(value, dict):
        for name, item in value.items():
            leaves.extend(_boolean_leaf_paths(item, (*path, name)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            leaves.extend(_boolean_leaf_paths(item, (*path, index)))
    elif type(value) is bool:
        leaves.append((path, value))
    return leaves


def _replace_path(
    payload: dict[str, Any],
    path: tuple[str | int, ...],
    value: object,
) -> None:
    current: object = payload
    for part in path[:-1]:
        if isinstance(part, str):
            assert isinstance(current, dict)
            current = current[part]
        else:
            assert isinstance(current, list)
            current = current[part]
    final = path[-1]
    if isinstance(final, str):
        assert isinstance(current, dict)
        current[final] = value
    else:
        assert isinstance(current, list)
        current[final] = value


def _schema_invalid_boolean_output_cases() -> tuple[
    tuple[str, dict[str, Any], str],
    ...,
]:
    cases: list[tuple[str, dict[str, Any], str]] = []
    for tool_name in sorted(_ALL_TOOLS):
        valid_payload = _success_payload(tool_name)
        for path, boolean in _boolean_leaf_paths(valid_payload):
            payload = copy.deepcopy(valid_payload)
            _replace_path(payload, path, "true" if boolean else "false")
            label = f"{tool_name}-{'-'.join(str(part) for part in path)}"
            cases.append((tool_name, payload, label))

    for tool_name, path in (
        ("query_findings", ("findings", 0)),
        ("get_finding_context", ("summary",)),
    ):
        payload = _success_payload(tool_name)
        summary: object = payload
        for part in path:
            if isinstance(part, str):
                assert isinstance(summary, dict)
                summary = summary[part]
            else:
                assert isinstance(summary, list)
                summary = summary[part]
        assert isinstance(summary, dict)
        summary.update(confirmed="true", is_noise="false")
        cases.append((tool_name, payload, f"{tool_name}-defaulted-finding-booleans"))

    numeric_page = _success_payload("query_findings")
    numeric_page.update(total=1, truncated=0, next_cursor=None)
    cases.append(("query_findings", numeric_page, "query-findings-numeric-page-boolean"))
    return tuple(cases)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "payload", "_case_id"),
    _schema_invalid_boolean_output_cases(),
    ids=tuple(case[2] for case in _schema_invalid_boolean_output_cases()),
)
async def test_raw_service_output_rejects_boolean_coercion_before_pydantic(
    tool_name: str,
    payload: dict[str, Any],
    _case_id: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={tool_name: payload})
    ) as client:
        result = await client.call_tool(tool_name, _VALID_ARGUMENTS[tool_name])
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


_OBSERVATION_FIELDS = (
    "handoff_id",
    "subject",
    "producer_mode",
    "observation_kind",
    "observation_state",
    "producer_observation_ref",
    "observed_at",
    "request_revision",
    "response_revision",
    "status_code",
    "content_type_class",
    "content_length_bytes",
    "completeness",
    "truncated",
    "reason_codes",
)


def _forged_observation_payload(field: str) -> dict[str, Any]:
    payload = _success_payload("append_validation_evidence")
    event = payload["events"][0]
    replacements: dict[str, Any] = {
        "handoff_id": "handoff-2",
        "subject": {**_SUBJECT, "finding_revision": "finding-revision-2"},
        "observation_kind": "endpoint_presence",
        "observation_state": "inconclusive",
        "producer_observation_ref": "observation-2",
        "observed_at": 2,
        "request_revision": "request-revision-2",
        "response_revision": "response-revision-2",
        "status_code": 201,
        "content_type_class": "html",
        "content_length_bytes": 101,
        "completeness": "failed",
        "reason_codes": ["metadata_incomplete", "response_truncated"],
    }
    if field == "producer_mode":
        event["producer_mode"] = "a1_manual"
        event["reason_codes"] = [
            "capture_present",
            "response_truncated",
            "user_confirmed_manual_action",
        ]
    elif field == "truncated":
        event["truncated"] = False
        event["reason_codes"] = ["capture_present"]
    else:
        event[field] = replacements[field]
    return payload


@pytest.mark.asyncio
@pytest.mark.parametrize("field", _OBSERVATION_FIELDS)
async def test_append_evidence_rejects_mutation_of_every_inherited_observation_field(
    field: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _forged_observation_payload(field)
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"append_validation_evidence": payload})
    ) as client:
        result = await client.call_tool(
            "append_validation_evidence",
            _VALID_ARGUMENTS["append_validation_evidence"],
        )
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


def _forged_observation_projection_cases() -> tuple[
    tuple[str, dict[str, Any], dict[str, Any]],
    ...,
]:
    cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for label, field, value in (
        ("producer-raw-echo", "producer_observation_ref", _OBSERVATION["producer_observation_ref"]),
        ("producer-wrong-role", "producer_observation_ref", f"collab-request-{'4' * 32}"),
        ("producer-nonhex", "producer_observation_ref", f"collab-producer-{'G' * 32}"),
        ("request-raw-echo", "request_revision", _OBSERVATION["request_revision"]),
        ("request-null-loss", "request_revision", None),
        ("request-wrong-role", "request_revision", f"collab-response-{'5' * 32}"),
        ("response-raw-echo", "response_revision", _OBSERVATION["response_revision"]),
        ("response-null-loss", "response_revision", None),
        ("response-wrong-role", "response_revision", f"collab-request-{'6' * 32}"),
    ):
        payload = _success_payload("append_validation_evidence")
        payload["events"][0][field] = value
        cases.append(
            (
                label,
                copy.deepcopy(_VALID_ARGUMENTS["append_validation_evidence"]),
                payload,
            )
        )

    for label, field in (
        ("request-null-invented", "request_revision"),
        ("response-null-invented", "response_revision"),
    ):
        arguments = copy.deepcopy(_VALID_ARGUMENTS["append_validation_evidence"])
        arguments["observations"][0][field] = None
        cases.append(
            (
                label,
                arguments,
                _success_payload("append_validation_evidence"),
            )
        )
    return tuple(cases)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("_label", "arguments", "payload"),
    _forged_observation_projection_cases(),
    ids=tuple(case[0] for case in _forged_observation_projection_cases()),
)
async def test_append_evidence_rejects_invalid_opaque_reference_projection(
    _label: str,
    arguments: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"append_validation_evidence": payload})
    ) as client:
        result = await client.call_tool("append_validation_evidence", arguments)
    assert error_envelope(result).error.code.value == "INTERNAL_ERROR"


@pytest.mark.asyncio
async def test_transport_only_request_context_is_not_serialized() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    arguments = {
        **_VALID_ARGUMENTS["create_validation_handoff"],
        "ttl_seconds": 887,
    }
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        result = await client.call_tool("create_validation_handoff", arguments)
    envelope = success_envelope(result)
    encoded = canonical_json_text(envelope.model_dump(mode="json"))
    assert "request_context" not in encoded
    assert "ttl_seconds" not in encoded


def _selector_names(size: int) -> list[str]:
    return ["content-type", "item", *(f"field-{index}" for index in range(size - 2))]


@pytest.mark.asyncio
async def test_request_field_selector_uses_one_consistent_200_name_boundary() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        for size in (50, 51, 200):
            result = await client.call_tool(
                "get_request_contract",
                {
                    **_VALID_ARGUMENTS["get_request_contract"],
                    "field_selector": _selector_names(size),
                },
            )
            envelope = success_envelope(result)
            assert envelope.data["field_selector"] == sorted(_selector_names(size))

        rejected = await client.call_tool(
            "get_request_contract",
            {
                **_VALID_ARGUMENTS["get_request_contract"],
                "field_selector": _selector_names(201),
            },
        )
    assert error_envelope(rejected).error.code.value == "INVALID_ARGUMENT"


@pytest.mark.asyncio
async def test_request_field_selector_is_normalized_once_for_service_and_wire() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_request_contract")
    payload["field_selector"] = ["content-type", "item"]
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_request_contract": payload})
    ) as client:
        result = await client.call_tool(
            "get_request_contract",
            {
                **_VALID_ARGUMENTS["get_request_contract"],
                "field_selector": ["item", "content-type"],
            },
        )
    envelope = success_envelope(result)
    assert envelope.data["field_selector"] == ["content-type", "item"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("names_truncated", "body_truncated", "reason_codes", "component_facts"),
    (
        (
            False,
            False,
            (),
            (),
        ),
        (
            True,
            False,
            ("REQUEST_CONTRACT_NAME_LIMIT",),
            (("request_contract_names", "REQUEST_CONTRACT_NAME_LIMIT"),),
        ),
        (
            False,
            True,
            ("REQUEST_CONTRACT_SOURCE_LIMIT",),
            (("request_contract_body", "REQUEST_CONTRACT_SOURCE_LIMIT"),),
        ),
        (
            True,
            True,
            (
                "REQUEST_CONTRACT_NAME_LIMIT",
                "REQUEST_CONTRACT_SOURCE_LIMIT",
            ),
            (
                ("request_contract_names", "REQUEST_CONTRACT_NAME_LIMIT"),
                ("request_contract_body", "REQUEST_CONTRACT_SOURCE_LIMIT"),
            ),
        ),
    ),
    ids=("neither", "names-only", "body-only", "both"),
)
async def test_request_source_loss_remains_outer_partial_on_the_final_page(
    names_truncated: bool,
    body_truncated: bool,
    reason_codes: tuple[str, ...],
    component_facts: tuple[tuple[str, str], ...],
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_request_contract")
    payload.update(
        names_truncated=names_truncated,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )
    payload["body"]["fields_truncated"] = body_truncated
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_request_contract": payload})
    ) as client:
        result = await client.call_tool(
            "get_request_contract",
            _VALID_ARGUMENTS["get_request_contract"],
        )
    envelope = success_envelope(result)
    assert envelope.data["truncated"] is False
    assert envelope.data["next_cursor"] is None
    assert envelope.truncation.truncated is bool(reason_codes)
    assert envelope.truncation.next_cursor is None
    assert envelope.truncation.reason_codes == reason_codes
    assert envelope.completeness.status == ("partial" if reason_codes else "unknown")
    assert tuple(
        (component.name, component.reason_code)
        for component in envelope.completeness.components
        if component.name.startswith("request_contract_")
    ) == component_facts
    if not reason_codes:
        assert envelope.truncation.total_items.state == "known"
        assert envelope.truncation.total_items.value == 2
        return
    assert envelope.truncation.total_items.state == "unknown"
    assert envelope.truncation.total_items.reason_code == (
        "REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED"
    )
    assert all(
        component.state.value == "truncated"
        for component in envelope.completeness.components
    )


@pytest.mark.asyncio
async def test_request_note_source_loss_is_independent_on_the_final_page() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    payload = _success_payload("get_request_contract")
    payload.update(
        names_truncated=False,
        notes_truncated=True,
        total=2,
        returned=2,
        truncated=False,
        next_cursor=None,
    )
    payload["body"]["fields_truncated"] = False
    async with memory.create_connected_server_and_client_session(
        _server("success", overrides={"get_request_contract": payload})
    ) as client:
        result = await client.call_tool(
            "get_request_contract",
            _VALID_ARGUMENTS["get_request_contract"],
        )
    envelope = success_envelope(result)
    assert envelope.data["notes_truncated"] is True
    assert envelope.truncation.reason_codes == ("REQUEST_CONTRACT_NOTE_LIMIT",)
    assert envelope.truncation.total_items.state == "unknown"
    assert envelope.completeness.status == "partial"
    assert tuple(
        (component.name, component.reason_code)
        for component in envelope.completeness.components
    ) == (("request_contract_notes", "REQUEST_CONTRACT_NOTE_LIMIT"),)


@pytest.mark.asyncio
async def test_validator_cache_is_singleton_under_concurrent_first_calls_and_registry_is_sealed() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    server = _server("success")
    assert server._wire_input_validators is None
    async with memory.create_connected_server_and_client_session(server) as client:
        results = await asyncio.gather(
            *(client.call_tool("get_capabilities", {}) for _ in range(64))
        )
        request_ids = {success_envelope(result).request_id for result in results}
        assert len(request_ids) == 64
        validators = server._wire_input_validators
        assert validators is not None and len(validators) == len(_ALL_TOOLS)
        await client.call_tool("get_capabilities", {})
        assert server._wire_input_validators is validators

    async def late_tool() -> dict[str, bool]:
        return {"late": True}

    with pytest.raises(RuntimeError, match="registration is sealed"):
        server.add_tool(late_tool)
    with pytest.raises(RuntimeError, match="registration is sealed"):
        server.remove_tool("get_capabilities")


@pytest.mark.asyncio
async def test_noncanonical_float_payload_fails_closed_as_internal_error() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server("float")) as client:
        result = await client.call_tool(
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
        )
    envelope = error_envelope(result)
    assert envelope.error.code.value == "INTERNAL_ERROR"
    assert "1.5" not in json.dumps(envelope.model_dump(mode="json"))


def test_default_fastmcp_tool_error_is_internal_and_leak_free() -> None:
    exceptions = pytest.importorskip("mcp.server.fastmcp.exceptions")
    from bundleInspector.mcp_server.privileged import wire

    result = wire.error_result(exceptions.ToolError(_UNEXPECTED_CANARY))
    envelope = error_envelope(result)
    assert envelope.error.code.value == "INTERNAL_ERROR"
    assert _UNEXPECTED_CANARY not in json.dumps(envelope.model_dump(mode="json"))


@pytest.mark.asyncio
async def test_capability_subclass_cannot_inject_revision_like_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.contract.capabilities import (
        CapabilityDocument,
        build_privileged_capability_document,
    )
    from bundleInspector.mcp_server.privileged import server as server_module

    base = build_privileged_capability_document(
        collaboration_enabled=True,
        enabled_analysis_modes=frozenset({"remote", "local"}),
        enabled_passive_tools=frozenset(_PASSIVE_TOOLS),
        enabled_collaboration_tools=frozenset(_COLLABORATION_TOOLS),
    )

    class _ForgedCapabilityDocument(CapabilityDocument):
        analysis_revision: str

    forged = _ForgedCapabilityDocument(
        **base.model_dump(mode="python"),
        analysis_revision="forged-capability-revision",
    )
    monkeypatch.setattr(
        server_module,
        "build_privileged_capability_document",
        lambda **_arguments: forged,
    )
    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        result = await client.call_tool("get_capabilities", {})
    envelope = error_envelope(result)
    assert envelope.error.code.value == "INTERNAL_ERROR"
    assert "forged-capability-revision" not in json.dumps(
        envelope.model_dump(mode="json")
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "canary",
    (
        f"ghp_{'A' * 36}",
        r"C:\Users\wire-key-canary\private\capability.json",
    ),
    ids=("credential-map-key", "local-path-map-key"),
)
async def test_schema_valid_capability_mapping_keys_preserve_original_text(
    monkeypatch: pytest.MonkeyPatch,
    canary: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.contract.capabilities import (
        CapabilityDocument,
        build_privileged_capability_document,
    )
    from bundleInspector.mcp_server.privileged import server as server_module

    base = build_privileged_capability_document(
        collaboration_enabled=True,
        enabled_analysis_modes=frozenset({"remote", "local"}),
        enabled_passive_tools=frozenset(_PASSIVE_TOOLS),
        enabled_collaboration_tools=frozenset(_COLLABORATION_TOOLS),
    )
    schema_valid_versions = dict(base.envelope_schema_versions)
    schema_valid_versions[canary] = "mcp-ai-canary-1"
    forged = CapabilityDocument(
        **{
            **base.model_dump(mode="python"),
            "envelope_schema_versions": schema_valid_versions,
        }
    )
    jsonschema.Draft202012Validator(
        CapabilityDocument.model_json_schema()
    ).validate(forged.model_dump(mode="json"))
    monkeypatch.setattr(
        server_module,
        "build_privileged_capability_document",
        lambda **_arguments: forged,
    )

    async with memory.create_connected_server_and_client_session(_server("success")) as client:
        result = await client.call_tool("get_capabilities", {})

    payload = success_data(result)
    assert payload["envelope_schema_versions"][canary] == "mcp-ai-canary-1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "expected_code"),
    [
        ("unavailable", "RESOURCE_UNAVAILABLE"),
        ("unexpected", "INTERNAL_ERROR"),
        ("invalid_mapping", "INTERNAL_ERROR"),
        ("invalid_model", "INTERNAL_ERROR"),
    ],
)
async def test_all_18_service_tools_map_denial_and_unexpected_failures_without_leaks(
    mode: _Mode,
    expected_code: str,
) -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    async with memory.create_connected_server_and_client_session(_server(mode)) as client:
        for tool_name in sorted(_ALL_TOOLS - {"get_capabilities"}):
            result = await client.call_tool(tool_name, _VALID_ARGUMENTS[tool_name])
            envelope = error_envelope(result)
            assert envelope.error.code.value == expected_code
            encoded = json.dumps(envelope.model_dump(mode="json"))
            assert _UNEXPECTED_CANARY not in encoded


class _TracebackPayload:
    __slots__ = ("blob", "__weakref__")

    def __init__(self) -> None:
        self.blob = bytearray(64 * 1024)


@pytest.mark.asyncio
async def test_error_boundary_releases_one_thousand_traceback_payloads_without_cyclic_gc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    references: list[weakref.ReferenceType[_TracebackPayload]] = []

    def fail_with_payload(_service: _PassiveAdapterDouble) -> None:
        payload = _TracebackPayload()
        references.append(weakref.ref(payload))
        raise RuntimeError("traceback-retention canary", payload)

    monkeypatch.setattr(_PassiveAdapterDouble, "_raise_if_needed", fail_with_payload)
    server = _server("success")
    gc.collect()
    gc_was_enabled = gc.isenabled()
    gc.disable()
    retained_before_collection = -1
    try:
        for _ in range(1_000):
            result = await server.call_tool(
                "get_analysis_manifest",
                _VALID_ARGUMENTS["get_analysis_manifest"],
            )
            assert result.isError is True
        retained_before_collection = sum(reference() is not None for reference in references)
    finally:
        if gc_was_enabled:
            gc.enable()
        gc.collect()

    assert len(references) == 1_000
    assert retained_before_collection == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "control_error",
    (KeyboardInterrupt(), SystemExit(17), GeneratorExit(), asyncio.CancelledError()),
    ids=("keyboard-interrupt", "system-exit", "generator-exit", "cancelled"),
)
async def test_error_boundaries_propagate_process_control_and_cancellation(
    monkeypatch: pytest.MonkeyPatch,
    control_error: BaseException,
) -> None:
    def fail_with_control(_service: _PassiveAdapterDouble) -> None:
        raise control_error

    monkeypatch.setattr(_PassiveAdapterDouble, "_raise_if_needed", fail_with_control)
    server = _server("success")
    with pytest.raises(type(control_error)) as error_info:
        await server.call_tool(
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
        )
    assert error_info.value is control_error


@pytest.mark.asyncio
async def test_secondary_error_projection_failure_is_fixed_and_host_leak_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp.shared import memory

    from bundleInspector.mcp_server.privileged import wire

    canary = "REQUEST_ID_ENTROPY_CANARY_854d"

    def fail_request_id() -> str:
        raise RuntimeError(canary)

    monkeypatch.setattr(wire, "_request_id", fail_request_id)
    async with memory.create_connected_server_and_client_session(_server("unexpected")) as client:
        result = await client.call_tool(
            "get_analysis_manifest",
            _VALID_ARGUMENTS["get_analysis_manifest"],
        )

    encoded = json.dumps(result.model_dump(mode="json"), ensure_ascii=False)
    assert result.isError is True
    assert result.structuredContent is None
    assert [getattr(block, "text", None) for block in result.content] == ["internal error"]
    assert canary not in encoded
