"""Provenance DTOs (doc 09 sec. 9.2 ``get_provenance``; sub-increment 2f-1).

Closed, frozen records describing how an analyzed asset was discovered, loaded, parsed, and source-mapped
— the collector / parser / sourcemap / load-context evidence trail. Every value is a safe enum, boolean,
count, or opaque hash: raw ``url`` / ``initiator`` / ``load_context`` / ``sourcemap_url`` / parse-error
free text is **never** projected, because those fields can carry absolute filesystem paths
(``file:///C:/...``, a raw ``C:\\...`` initiator, ``webpack://`` sourcemap sources) that the privileged
redaction does not strip. The tool therefore cannot emit an absolute path (doc 09 sec. 9.2: "absolute
paths and arbitrary headers/metadata excluded").
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal

from pydantic import Field, model_validator

from bundleInspector.mcp_server.contract.analysis import (
    ANALYSIS_SCHEMA_VERSION,
    AnalysisRef,
    EvidenceRef,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState, ReasonCode

__all__ = [
    "PROVENANCE_MAX_RECORDS",
    "ProvenanceAttribute",
    "ProvenanceKind",
    "ProvenanceRecord",
    "ProvenanceView",
]

PROVENANCE_MAX_RECORDS = 200
_ProvenanceSubjectRef = Annotated[
    str,
    Field(
        strict=True,
        pattern=r"^priv-(?:asset|finding)-[A-Za-z0-9_-]{24}$",
    ),
]
_AssetRef = Annotated[
    str,
    Field(strict=True, pattern=r"^priv-asset-[A-Za-z0-9_-]{24}$"),
]
_EvidenceDigest = Annotated[
    str,
    Field(strict=True, pattern=r"^[0-9a-f]{64}$"),
]
_BoundedCursor = Annotated[str, Field(strict=True, min_length=1, max_length=4096)]
_BoundedAttributeName = Annotated[str, Field(strict=True, min_length=1, max_length=32)]
_BoundedAttributeValue = Annotated[str, Field(strict=True, min_length=1, max_length=32)]

_PROVENANCE_ATTRIBUTE_ORDER = {
    "collector": ("source", "status_code", "discovery_paths", "first_party"),
    "parser": (
        "language",
        "backend",
        "parse_success",
        "parse_errors",
        "ast_present",
        "normalized",
    ),
    "sourcemap": ("declared", "resolved"),
    "load_context": ("load_method", "first_party"),
}
_PROVENANCE_KIND_ORDER = {
    "collector": 0,
    "parser": 1,
    "sourcemap": 2,
    "load_context": 3,
}
_BOOLEAN_VALUES = frozenset({"true", "false"})
_SOURCE_VALUES = frozenset({"static", "headless", "manifest", "local"})
_LANGUAGE_VALUES = frozenset({"javascript", "jsx", "typescript", "tsx", "unknown"})
_PARSER_VALUES = frozenset(
    {
        "acorn",
        "esprima",
        "esprima-normalized",
        "pyjsparser",
        "regex",
        "tree-sitter",
        "tree-sitter-javascript",
        "tree-sitter-jsx",
        "tree-sitter-typescript",
        "tree-sitter-tsx",
        "unknown",
    }
)
_LOAD_METHOD_VALUES = frozenset(
    {
        "script_tag",
        "dynamic_import",
        "preload",
        "module_preload",
        "inline",
        "network_capture",
        "manifest",
        "local_file",
        "worker",
    }
)
_MAX_SAFE_INTEGER = (1 << 53) - 1


class ProvenanceKind(str, Enum):
    """The evidence-trail record kinds for one asset."""

    COLLECTOR = "collector"
    PARSER = "parser"
    SOURCEMAP = "sourcemap"
    LOAD_CONTEXT = "load_context"


class ProvenanceAttribute(ContractModel):
    """One safe (name, value) fact of a provenance record.

    ``value`` is always a safe scalar rendered as text: an enum value, ``"true"``/``"false"``, a
    non-negative count, or an opaque/derived hash — never a path or raw URL.
    """

    name: _BoundedAttributeName
    value: _BoundedAttributeValue


class ProvenanceRecord(ContractModel):
    """One collector/parser/sourcemap/load-context record for one asset."""

    kind: ProvenanceKind
    asset_ref: _AssetRef
    state: AvailabilityState
    reason_code: ReasonCode | None = None
    evidence_digest: _EvidenceDigest
    evidence_ref: EvidenceRef
    attributes: tuple[ProvenanceAttribute, ...] = ()

    @model_validator(mode="after")
    def _exact_kind_contract(self) -> ProvenanceRecord:
        if not self.evidence_ref.matches_subject(
            finding_id=None,
            asset_ref=self.asset_ref,
        ):
            raise ValueError("provenance evidence must match its asset subject")
        if self.evidence_ref.scoped_evidence_digest != self.evidence_digest:
            raise ValueError("provenance evidence digests must match")
        if self.kind is ProvenanceKind.SOURCEMAP:
            valid_state = (
                self.state is AvailabilityState.AVAILABLE
                and self.reason_code is None
            ) or (
                self.state is AvailabilityState.NOT_COLLECTED
                and self.reason_code is ReasonCode.NO_SOURCEMAP
            )
        else:
            valid_state = (
                self.state is AvailabilityState.AVAILABLE
                and self.reason_code is None
            )
        if not valid_state:
            raise ValueError("provenance kind state and reason_code are inconsistent")

        expected_names = _PROVENANCE_ATTRIBUTE_ORDER[self.kind.value]
        names = tuple(attribute.name for attribute in self.attributes)
        if names != expected_names:
            raise ValueError("provenance attributes have an invalid set or order")
        values = {attribute.name: attribute.value for attribute in self.attributes}
        if self.kind is ProvenanceKind.COLLECTOR:
            valid_values = (
                values["source"] in _SOURCE_VALUES
                and self._is_status_code(values["status_code"])
                and self._is_count(values["discovery_paths"])
                and values["first_party"] in _BOOLEAN_VALUES
            )
        elif self.kind is ProvenanceKind.PARSER:
            valid_values = (
                values["language"] in _LANGUAGE_VALUES
                and values["backend"] in _PARSER_VALUES
                and values["parse_success"] in _BOOLEAN_VALUES
                and self._is_count(values["parse_errors"])
                and values["ast_present"] in _BOOLEAN_VALUES
                and values["normalized"] in _BOOLEAN_VALUES
            )
        elif self.kind is ProvenanceKind.SOURCEMAP:
            valid_values = (
                values["declared"] in _BOOLEAN_VALUES
                and values["resolved"] in _BOOLEAN_VALUES
            )
            if self.state is AvailabilityState.NOT_COLLECTED:
                valid_values = (
                    valid_values
                    and values["declared"] == "false"
                    and values["resolved"] == "false"
                )
            else:
                valid_values = valid_values and (
                    values["declared"] == "true"
                    or values["resolved"] == "true"
                )
        else:
            valid_values = (
                values["load_method"] in _LOAD_METHOD_VALUES
                and values["first_party"] in _BOOLEAN_VALUES
            )
        if not valid_values:
            raise ValueError("provenance attributes contain an invalid value")
        return self

    @staticmethod
    def _is_count(value: str) -> bool:
        return (
            value == "0"
            or (
                value.isascii()
                and value.isdigit()
                and not value.startswith("0")
                and int(value) <= _MAX_SAFE_INTEGER
            )
        )

    @staticmethod
    def _is_status_code(value: str) -> bool:
        return ProvenanceRecord._is_count(value) and int(value) <= 999


class ProvenanceView(ContractModel):
    """A bounded, deterministically ordered page of provenance records (doc 09 sec. 9.2)."""

    schema_version: Literal["mcp-ai-analysis-9"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    subject_refs: tuple[_ProvenanceSubjectRef, ...] = Field(
        min_length=1,
        max_length=20,
    )
    records: tuple[ProvenanceRecord, ...]
    total: StrictNonNegativeInt
    returned: StrictNonNegativeInt
    truncated: bool
    next_cursor: _BoundedCursor | None = None

    @model_validator(mode="after")
    def _consistent_page(self) -> ProvenanceView:
        if not self.evidence_ref.matches_analysis(
            self.analysis_ref
        ) or not self.evidence_ref.matches_subject(finding_id=None, asset_ref=None):
            raise ValueError("provenance evidence must match its aggregate analysis claim")
        if (
            self.returned != len(self.records)
            or self.total < self.returned
            or self.truncated != (self.next_cursor is not None)
        ):
            raise ValueError("provenance page counts and continuation must agree")
        if self.subject_refs != tuple(sorted(set(self.subject_refs))):
            raise ValueError("provenance subject refs must be sorted and unique")
        record_keys = tuple(
            (record.asset_ref, _PROVENANCE_KIND_ORDER[record.kind.value])
            for record in self.records
        )
        if record_keys != tuple(sorted(set(record_keys))):
            raise ValueError("provenance records must be sorted and unique")
        if any(
            not record.evidence_ref.matches_analysis(self.analysis_ref)
            for record in self.records
        ):
            raise ValueError("provenance record evidence revisions must match analysis_ref")
        return self
