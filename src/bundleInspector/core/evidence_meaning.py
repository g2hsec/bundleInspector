"""Closed evidence vocabulary shared by persistence, reports and API contracts."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ROUTE_DEFINITION_VALUE_TYPES = frozenset({"client_route"})

CredentialRole = Literal[
    "csrf", "session", "authentication", "password", "api_key", "private_key",
]
MeaningLimitation = Literal[
    "runtime_execution_unverified", "runtime_route_availability_unverified",
    "credential_validity_unverified", "exploitability_unverified",
    "resource_availability_unverified", "request_details_incomplete",
    "semantic_classification_unavailable", "request_target_unresolved",
    "conditional_projection_unverified",
]


class FindingMeaning(BaseModel):
    """Describe evidence separately from review priority and execution authority."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    kind: Literal[
        "string_clue", "route_definition", "request_site", "runtime_request",
        "data_flow", "credential_candidate", "configuration", "module_reference",
        "resource_reference", "code_usage", "unclassified",
    ]
    basis: Literal["text", "syntax", "static_flow", "runtime", "unknown"]
    execution: Literal["not_applicable", "unverified", "observed"]
    security_impact: Literal["not_assessed", "unverified"]
    source_context_roles: tuple[CredentialRole, ...] = Field(default=(), max_length=6)
    source_context_basis: Literal["none", "syntax", "conditional_table_projection"] = "none"
    limitations: tuple[MeaningLimitation, ...] = Field(default=(), max_length=9)
