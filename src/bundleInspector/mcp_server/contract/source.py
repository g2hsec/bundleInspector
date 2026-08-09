"""Source-disclosure and source-slice DTOs (doc 09 sec. 5.3, 9.2; sub-increment 2e-ii).

Closed, frozen wire DTOs for ``plan_source_disclosure`` / ``get_source_slice`` /
``cancel_source_disclosure_plan``. Byte offsets index the immutable artifact snapshot, not a filesystem
path; the slice text is credential-redacted; the disclosure state carries the cumulative unique-byte
budget so an AI can see how much of an asset it may still read.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from bundleInspector.core.source_limits import (
    SOURCE_DISCLOSURE_CANDIDATES_MAX,
    SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES,
    SOURCE_DISCLOSURE_HARD_CAP_BYTES,
    source_disclosure_budget,
)
from bundleInspector.mcp_server.contract.analysis import (
    ANALYSIS_SCHEMA_VERSION,
    AnalysisRef,
    EvidenceRef,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt
from bundleInspector.mcp_server.contract.envelopes import AvailabilityState

__all__ = [
    "DEFAULT_SLICE_BYTES",
    "DEFAULT_DISCLOSURE_BUDGET_CAP_BYTES",
    "HARD_DISCLOSURE_BUDGET_CAP_BYTES",
    "CancelPlanView",
    "DisclosureCandidate",
    "DisclosurePlanItemView",
    "DisclosurePlanView",
    "RejectedAnchorView",
    "SourceSlice",
]

# Default per-call slice size. The engine independently clamps to the hard 16 KiB per-call ceiling
# (``privileged.disclosure.PER_CALL_MAX_BYTES``); this contract-layer default just names a sane value
# without importing the privileged layer (which sits above this base package).
DEFAULT_SLICE_BYTES = 16 * 1024
DEFAULT_DISCLOSURE_BUDGET_CAP_BYTES = SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES
HARD_DISCLOSURE_BUDGET_CAP_BYTES = SOURCE_DISCLOSURE_HARD_CAP_BYTES
_SliceByteLength = Annotated[
    int,
    Field(strict=True, ge=0, le=DEFAULT_SLICE_BYTES),
]
_AnchorRef = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=4096,
        pattern=r"^[A-Za-z0-9_-]+$",
    ),
]
_PurposeCode = Annotated[
    str,
    Field(
        strict=True,
        min_length=1,
        max_length=160,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    ),
]


def _disclosure_budget(total_bytes: int, *, hard: bool) -> int:
    return source_disclosure_budget(total_bytes, hard=hard)


class DisclosureCandidate(ContractModel):
    """One ``plan_source_disclosure`` candidate: a server-issued anchor plus clamped context.

    The caller never names a byte range or path — only an opaque AEAD ``slice_anchor_id`` minted by
    ``get_finding_context``, bounded context, and an optional audit purpose token
    (doc 09 sec. 9.2, VAL-038).
    """

    slice_anchor_id: _AnchorRef
    before: StrictNonNegativeInt = 3
    after: StrictNonNegativeInt = 3
    max_utf8_bytes: StrictNonNegativeInt = DEFAULT_SLICE_BYTES
    purpose_code: _PurposeCode | None = None


class DisclosurePlanItemView(ContractModel):
    """One reserved, fetchable interval in a disclosure plan."""

    item_id: str = Field(strict=True, min_length=1, max_length=160)
    anchor_refs: tuple[_AnchorRef, ...] = Field(
        min_length=1,
        max_length=SOURCE_DISCLOSURE_CANDIDATES_MAX,
    )
    byte_start: StrictNonNegativeInt
    byte_end: StrictNonNegativeInt
    byte_length: _SliceByteLength

    @model_validator(mode="after")
    def _consistent_coordinates(self) -> DisclosurePlanItemView:
        if len(set(self.anchor_refs)) != len(self.anchor_refs):
            raise ValueError("disclosure plan item anchor refs must be unique")
        if self.byte_end <= self.byte_start:
            raise ValueError("disclosure plan item must have a non-empty byte interval")
        if self.byte_length != self.byte_end - self.byte_start:
            raise ValueError("disclosure plan item byte length must match its interval")
        return self


class RejectedAnchorView(ContractModel):
    anchor_ref: _AnchorRef
    reason: Literal["INVALID_SPAN", "PER_CALL_LIMIT", "BUDGET_EXCEEDED"]


class DisclosurePlanView(ContractModel):
    """The result of ``plan_source_disclosure``: reserved spans + per-family budget state."""

    analysis_ref: AnalysisRef
    plan_id: str = Field(strict=True, min_length=1, max_length=160)
    analysis_revision: str
    projection_revision: str
    source_revision: str
    total_bytes: StrictNonNegativeInt
    budget_bytes: StrictNonNegativeInt = Field(
        description="Global cumulative disclosure budget for this principal/content family."
    )
    committed_bytes: StrictNonNegativeInt = Field(
        description="Global unique bytes durably committed for this principal/content family."
    )
    reserved_bytes: StrictNonNegativeInt = Field(
        description=(
            "Unique union length of this plan's currently uncommitted item intervals; this is "
            "plan-local, not the marginal global budget charge."
        )
    )
    remaining_bytes: StrictNonNegativeInt = Field(
        description=(
            "Authoritative global budget remaining after unique committed and all live-reserved "
            "intervals are charged."
        )
    )
    items: tuple[DisclosurePlanItemView, ...] = Field(
        max_length=SOURCE_DISCLOSURE_CANDIDATES_MAX
    )
    rejected: tuple[RejectedAnchorView, ...] = Field(
        max_length=SOURCE_DISCLOSURE_CANDIDATES_MAX
    )
    expiry_epoch_seconds: StrictNonNegativeInt

    @model_validator(mode="after")
    def _consistent_analysis_ref(self) -> DisclosurePlanView:
        if (
            self.analysis_revision != self.analysis_ref.analysis_revision
            or self.projection_revision != self.analysis_ref.projection_revision
        ):
            raise ValueError("disclosure plan revisions must match analysis_ref")
        supported_budgets = {
            _disclosure_budget(self.total_bytes, hard=False),
            _disclosure_budget(self.total_bytes, hard=True),
        }
        if self.budget_bytes not in supported_budgets:
            raise ValueError("disclosure plan budget does not match a supported profile")
        if self.committed_bytes > self.budget_bytes:
            raise ValueError("disclosure plan committed bytes cannot exceed the budget")
        if self.reserved_bytes > self.budget_bytes:
            raise ValueError("disclosure plan reserved bytes cannot exceed the budget")
        if self.committed_bytes + self.remaining_bytes > self.budget_bytes:
            raise ValueError("disclosure plan committed and remaining bytes exceed the budget")
        if self.reserved_bytes + self.remaining_bytes > self.budget_bytes:
            raise ValueError("disclosure plan reserved and remaining bytes exceed the budget")
        previous_end: int | None = None
        item_lengths: list[int] = []
        item_ids: set[str] = set()
        accepted_anchors: set[str] = set()
        for item in self.items:
            if item.item_id in item_ids:
                raise ValueError("disclosure plan item IDs must be unique")
            item_ids.add(item.item_id)
            accepted_anchors.update(item.anchor_refs)
            if item.byte_end > self.total_bytes:
                raise ValueError("disclosure plan item exceeds the source size")
            if previous_end is not None and item.byte_start < previous_end:
                raise ValueError("disclosure plan items must be ordered and non-overlapping")
            previous_end = item.byte_end
            item_lengths.append(item.byte_length)
        total_item_bytes = sum(item_lengths)
        possible_reserved_totals = 1
        for item_length in item_lengths:
            possible_reserved_totals |= possible_reserved_totals << item_length
        if (
            self.reserved_bytes > total_item_bytes
            or (possible_reserved_totals >> self.reserved_bytes) & 1 == 0
        ):
            raise ValueError(
                "disclosure plan reserved bytes must be an atomic item subset"
            )
        if total_item_bytes - self.reserved_bytes > self.committed_bytes:
            raise ValueError("disclosure plan committed item bytes exceed global committed bytes")
        if total_item_bytes + self.remaining_bytes > self.budget_bytes:
            raise ValueError("disclosure plan items and remaining bytes exceed the budget")
        rejected_anchors = [item.anchor_ref for item in self.rejected]
        if len(set(rejected_anchors)) != len(rejected_anchors):
            raise ValueError("disclosure plan rejected anchors must be unique")
        if accepted_anchors.intersection(rejected_anchors):
            raise ValueError("disclosure plan anchors cannot be accepted and rejected")
        candidate_count = len(accepted_anchors) + len(rejected_anchors)
        if not 1 <= candidate_count <= SOURCE_DISCLOSURE_CANDIDATES_MAX:
            raise ValueError("disclosure plan must account for 1-20 candidate anchors")
        if len(self.items) > len(accepted_anchors):
            raise ValueError("disclosure plan has more items than accepted anchors")
        return self


class CancelPlanView(ContractModel):
    analysis_ref: AnalysisRef
    plan_id: str = Field(strict=True, min_length=1, max_length=160)
    released_uncommitted_bytes: StrictNonNegativeInt = Field(
        description=(
            "Unique union of uncommitted reservation intervals removed from this plan; this is "
            "plan-local and not the marginal decrease in global charged bytes."
        )
    )
    retained_committed_bytes: StrictNonNegativeInt = Field(
        description=(
            "Unique union of this plan's committed item intervals retained durably; this is "
            "plan-local and not the family's global committed total."
        )
    )

    @model_validator(mode="after")
    def _bounded_charge(self) -> CancelPlanView:
        if (
            self.released_uncommitted_bytes + self.retained_committed_bytes
            > HARD_DISCLOSURE_BUDGET_CAP_BYTES
        ):
            raise ValueError("cancellation bytes exceed the supported hard budget")
        return self


class SourceSlice(ContractModel):
    """A bounded, credential-redacted UTF-8 slice with a keyed scoped digest (doc 09 sec. 5.3)."""

    schema_version: Literal["mcp-ai-analysis-7"] = ANALYSIS_SCHEMA_VERSION
    analysis_ref: AnalysisRef
    evidence_ref: EvidenceRef
    disclosure_plan_id: str = Field(strict=True, min_length=1, max_length=160)
    item_id: str = Field(strict=True, min_length=1, max_length=160)
    anchor_ref: _AnchorRef
    analysis_revision: str
    projection_revision: str
    source_revision: str
    coordinate_space: Literal["normalized_utf8"]
    text: str = Field(
        max_length=DEFAULT_SLICE_BYTES,
        description=(
            "Credential-redacted source text. The schema maxLength caps characters at 16,384; "
            "runtime validation separately caps the UTF-8 encoding at 16 KiB (16,384 bytes)."
        ),
    )
    byte_start: StrictNonNegativeInt
    byte_end: StrictNonNegativeInt
    byte_length: _SliceByteLength
    start_line: StrictNonNegativeInt
    end_line: StrictNonNegativeInt
    scoped_digest: str = Field(
        strict=True,
        min_length=32,
        max_length=32,
        pattern=r"^[0-9a-f]{32}$",
    )
    redacted: bool
    truncated: bool
    source_map_relation: AvailabilityState
    disclosure_committed_bytes: StrictNonNegativeInt
    disclosure_remaining_bytes: StrictNonNegativeInt

    @model_validator(mode="after")
    def _consistent_analysis_ref(self) -> SourceSlice:
        if (
            self.analysis_revision != self.analysis_ref.analysis_revision
            or self.projection_revision != self.analysis_ref.projection_revision
        ):
            raise ValueError("source-slice revisions must match analysis_ref")
        if not self.evidence_ref.matches_analysis(self.analysis_ref):
            raise ValueError("source-slice evidence revisions must match analysis_ref")
        if self.evidence_ref.finding_id is None:
            raise ValueError("source-slice evidence must retain its opaque finding subject")
        if (
            self.evidence_ref.coordinate_space != self.coordinate_space
            or self.evidence_ref.span != (self.byte_start, self.byte_end)
        ):
            raise ValueError("source-slice evidence coordinates must match its byte interval")
        if self.evidence_ref.scoped_evidence_digest != self.scoped_digest:
            raise ValueError("source-slice evidence digest must match scoped_digest")
        if self.byte_end <= self.byte_start:
            raise ValueError("source-slice must have a non-empty raw byte interval")
        if self.byte_length != self.byte_end - self.byte_start:
            raise ValueError("source-slice byte length must match its raw interval")
        if len(self.text.encode("utf-8")) > DEFAULT_SLICE_BYTES:
            raise ValueError("source-slice text exceeds the UTF-8 byte limit")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError("source-slice line coordinates are inconsistent")
        if self.start_line > self.byte_start + 1:
            raise ValueError("source-slice start line exceeds its byte-prefix capacity")
        if self.end_line - self.start_line + 1 > self.byte_length:
            raise ValueError("source-slice line span exceeds its raw byte interval")
        if self.disclosure_committed_bytes < self.byte_length:
            raise ValueError("source-slice committed bytes exclude its own interval")
        if (
            self.disclosure_committed_bytes + self.disclosure_remaining_bytes
            > HARD_DISCLOSURE_BUDGET_CAP_BYTES
        ):
            raise ValueError("source-slice budget facts exceed the supported hard budget")
        return self
