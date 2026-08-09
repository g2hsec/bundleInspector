"""Request-contract DTOs (doc 09 sec. 9.2 ``get_request_contract``; sub-increment 2f-3).

A credential-free view of a detected HTTP endpoint's request shape: method, URL template (with ``${...}``
symbolic placeholders preserved), header/param NAMES and non-secret literal values, auth scheme/location
(never the credential value), and the body/GraphQL field shape (field names + value types, never the
resolved literal body ``raw_preview``). Live/bearer values are excluded; total header+param names are
bounded (doc 09: "parameter/header/cookie names bounded to 200 total").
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
from bundleInspector.reporter.redaction import credential_slot_for_name

__all__ = [
    "CONTRACT_MAX_BODY_FIELDS",
    "CONTRACT_MAX_NAMES",
    "CONTRACT_MAX_NOTES",
    "CONTRACT_PAGE_MAX_ITEMS",
    "ContractBodyField",
    "ContractField",
    "RequestContractAuth",
    "RequestContractBody",
    "RequestContractView",
    "request_auth_is_consistent",
]

CONTRACT_MAX_NAMES = 200
CONTRACT_MAX_BODY_FIELDS = 50
CONTRACT_MAX_NOTES = 100
CONTRACT_PAGE_MAX_ITEMS = 100
_BoundedCursor = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]
_BoundedFieldSelector = Annotated[str, Field(strict=True, min_length=1, max_length=200)]
_BoundedAuthFieldName = Annotated[str, Field(strict=True, min_length=1, max_length=200)]
_FieldSelector = Annotated[
    tuple[_BoundedFieldSelector, ...],
    Field(min_length=1, max_length=CONTRACT_MAX_NAMES),
]
_CredentialSlot = Literal[
    "authorization", "api_key", "cookie", "token", "credential", "signature"
]
_AuthScheme = Literal[
    "bearer",
    "basic",
    "digest",
    "bearer?",
    "apikey",
    "cookie",
    "token",
    "credential",
    "signature",
]
_AUTH_SCHEMES_BY_SLOT: dict[str, frozenset[str]] = {
    "authorization": frozenset(("bearer", "basic", "digest", "bearer?")),
    "api_key": frozenset(("apikey",)),
    "cookie": frozenset(("cookie",)),
    "token": frozenset(("token", "bearer?")),
    "credential": frozenset(("credential",)),
    "signature": frozenset(("signature",)),
}
_AUTH_LOCATIONS_BY_SLOT: dict[str, frozenset[str]] = {
    "authorization": frozenset(("header",)),
    "api_key": frozenset(("header", "query")),
    "cookie": frozenset(("header",)),
    "token": frozenset(("header", "query")),
    "credential": frozenset(("header", "query")),
    "signature": frozenset(("header", "query")),
}


def _same_evidence_scope(left: EvidenceRef, right: EvidenceRef) -> bool:
    return (
        left.analysis_id == right.analysis_id
        and left.analysis_revision == right.analysis_revision
        and left.projection_revision == right.projection_revision
        and left.finding_id == right.finding_id
        and left.asset_ref == right.asset_ref
    )


def request_auth_is_consistent(
    *,
    scheme: str,
    location: str,
    field_name: str,
) -> bool:
    """Return whether auth metadata has one detector-compatible slot/scheme/location."""
    slot = credential_slot_for_name(field_name, location=location)
    return (
        slot is not None
        and scheme in _AUTH_SCHEMES_BY_SLOT[slot]
        and location in _AUTH_LOCATIONS_BY_SLOT[slot]
    )


class ContractField(ContractModel):
    """One header/query field with an optional non-secret literal or typed credential slot."""

    name: str
    evidence_ref: EvidenceRef
    value: str | None = None
    required: bool | None = None
    credential_slot: _CredentialSlot | None = None

    @model_validator(mode="after")
    def _credential_has_no_literal(self) -> ContractField:
        if self.credential_slot is not None and self.value is not None:
            raise ValueError("credential fields cannot carry literal values")
        return self


class ContractBodyField(ContractModel):
    """One body/GraphQL field: its name and inferred value type (never a literal value)."""

    name: str
    value_type: str
    evidence_ref: EvidenceRef


class RequestContractAuth(ContractModel):
    """The auth scheme and where it sits — never the credential value itself."""

    scheme: _AuthScheme
    location: Literal["header", "query"]
    field_name: _BoundedAuthFieldName
    evidence_ref: EvidenceRef

    @model_validator(mode="after")
    def _scheme_matches_semantic_field(self) -> RequestContractAuth:
        if not request_auth_is_consistent(
            scheme=self.scheme,
            location=self.location,
            field_name=self.field_name,
        ):
            raise ValueError("auth scheme, location, and field name are inconsistent")
        return self


class RequestContractBody(ContractModel):
    """The request body shape: kind + field names/types, never the resolved literal body."""

    kind: str
    evidence_ref: EvidenceRef
    fields: tuple[ContractBodyField, ...] = Field(default=(), max_length=CONTRACT_PAGE_MAX_ITEMS)
    fields_truncated: StrictBool = False

    @model_validator(mode="after")
    def _consistent_field_evidence(self) -> RequestContractBody:
        if any(
            not _same_evidence_scope(self.evidence_ref, field.evidence_ref)
            for field in self.fields
        ):
            raise ValueError("request-body field evidence bindings are inconsistent")
        return self


class RequestContractView(ContractModel):
    """A credential-free reconstructed request contract for one endpoint finding (doc 09 sec. 9.2)."""

    schema_version: Literal["mcp-ai-analysis-7"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    finding_ref: str = Field(strict=True, min_length=1, max_length=160)
    field_selector: _FieldSelector | None = None
    method: str
    url_template: str
    content_type: str | None = None
    confidence: str
    auth: RequestContractAuth | None = None
    headers: tuple[ContractField, ...] = Field(default=(), max_length=CONTRACT_PAGE_MAX_ITEMS)
    query_params: tuple[ContractField, ...] = Field(default=(), max_length=CONTRACT_PAGE_MAX_ITEMS)
    body: RequestContractBody
    notes: tuple[str, ...] = Field(default=(), max_length=CONTRACT_MAX_NOTES)
    notes_truncated: StrictBool = False
    names_truncated: StrictBool = False
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: StrictBool
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> RequestContractView:
        page_size = (
            len(self.headers)
            + len(self.query_params)
            + len(self.body.fields)
            + len(self.notes)
        )
        if (
            self.returned != page_size
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("request-contract page counts and continuation must agree")
        if not self.evidence_ref.matches_analysis(
            self.analysis_ref
        ) or self.evidence_ref.finding_id != self.finding_ref:
            raise ValueError("request-contract evidence must match analysis_ref and finding_ref")
        nested_refs = (
            *(field.evidence_ref for field in self.headers),
            *(field.evidence_ref for field in self.query_params),
            self.body.evidence_ref,
            *(field.evidence_ref for field in self.body.fields),
            *((self.auth.evidence_ref,) if self.auth is not None else ()),
        )
        if any(
            not _same_evidence_scope(self.evidence_ref, evidence_ref)
            for evidence_ref in nested_refs
        ):
            raise ValueError("request-contract nested evidence bindings are inconsistent")
        return self
