"""Shared effective limits for privileged-MCP tools (doc 09 sec. 8.3).

This is the general, non-cryptographic core of the shared-limits table advertised by the
capability document. The crypto/equality-specific limits (comparator admission, challenge
lifetimes, envelope sizes) are added with the collaboration phase (``I3``/``W2``) that
implements them, so the advertised limits never overstate what the server contracts today.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from bundleInspector.core.source_limits import (
    NORMALIZED_SOURCE_LINES_MAX,
    SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX,
    SOURCE_DISCLOSURE_CANDIDATES_MAX,
    SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES,
    SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS,
    SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE,
    SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS,
    SOURCE_DISCLOSURE_HARD_CAP_BYTES,
    SOURCE_DISCLOSURE_HARD_OUTSTANDING_PLANS,
    SOURCE_DISCLOSURE_HARD_PERCENTAGE,
    SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS,
)
from bundleInspector.mcp_server.contract.base import ContractModel, StrictNonNegativeInt

__all__ = [
    "EFFECTIVE_LIMITS",
    "PRIVILEGED_CANONICAL_DATA_TARGET_BYTES",
    "PRIVILEGED_EFFECTIVE_LIMITS",
    "PRIVILEGED_UNDERFILLED_PAGE_MIN_BYTES",
    "BeforeAfterLimit",
    "EffectiveLimits",
    "LimitRange",
    "SourceDisclosureBudgetLimits",
    "SourceDisclosureBudgetProfile",
]


# Producers stay well below the wire's unchanged 128-KiB data and 256-KiB host-visible hard
# ceilings. The lower bound lets the wire reject grossly underfilled byte-limited pages while
# still admitting the largest valid prefix for maximum collaboration events.
PRIVILEGED_CANONICAL_DATA_TARGET_BYTES = 96 * 1024
PRIVILEGED_UNDERFILLED_PAGE_MIN_BYTES = 64 * 1024


class LimitRange(ContractModel):
    """A default value and its inclusive hard maximum."""

    default: StrictNonNegativeInt
    hard_max: StrictNonNegativeInt


class BeforeAfterLimit(ContractModel):
    """Symmetric source-context window around a server-issued anchor."""

    before: StrictNonNegativeInt
    after: StrictNonNegativeInt


_StrictPercentage = Annotated[int, Field(strict=True, ge=0, le=100)]


class SourceDisclosureBudgetProfile(ContractModel):
    """One floor-percentage plus absolute-cap unique-disclosure profile."""

    percentage: _StrictPercentage
    percentage_rounding: Literal["floor"] = "floor"
    absolute_cap_bytes: StrictNonNegativeInt
    combination: Literal["minimum"] = "minimum"
    never_full: Literal[True] = True


class SourceDisclosureBudgetLimits(ContractModel):
    """Default and hard unique-disclosure profiles."""

    default: SourceDisclosureBudgetProfile
    hard_max: SourceDisclosureBudgetProfile

    @model_validator(mode="after")
    def _default_does_not_exceed_hard_max(self) -> SourceDisclosureBudgetLimits:
        if (
            self.default.percentage > self.hard_max.percentage
            or self.default.absolute_cap_bytes > self.hard_max.absolute_cap_bytes
        ):
            raise ValueError("default source-disclosure budget exceeds the hard maximum")
        return self


class EffectiveLimits(ContractModel):
    """Machine-readable effective limits for public/future or privileged profiles."""

    page_items: LimitRange
    cursor_length_bytes_max: StrictNonNegativeInt
    filter_literal_scalars_max: StrictNonNegativeInt
    finding_ids_per_batch: LimitRange
    source_lines_before_after_default: BeforeAfterLimit
    source_lines_before_after_max: BeforeAfterLimit
    source_slice_text_bytes: LimitRange
    flow_depth: LimitRange
    flow_nodes: LimitRange
    flow_edges: LimitRange
    provenance_records: LimitRange
    completeness_issues: LimitRange
    combined_read_payload_bytes: LimitRange | None
    combined_context_token_estimate: LimitRange | None
    passive_server_execution_seconds_max: StrictNonNegativeInt | None
    source_artifact_plaintext_bytes_max: StrictNonNegativeInt | None
    source_authority_aggregate_scan_bytes_max: StrictNonNegativeInt | None
    normalized_source_lines_max: StrictNonNegativeInt | None
    source_disclosure_candidates: LimitRange
    source_disclosure_unique_budget: SourceDisclosureBudgetLimits
    source_disclosure_outstanding_plans: LimitRange
    source_disclosure_plan_ttl_seconds: LimitRange


EFFECTIVE_LIMITS = EffectiveLimits(
    page_items=LimitRange(default=50, hard_max=100),
    cursor_length_bytes_max=4096,
    filter_literal_scalars_max=256,
    finding_ids_per_batch=LimitRange(default=20, hard_max=100),
    source_lines_before_after_default=BeforeAfterLimit(before=10, after=10),
    source_lines_before_after_max=BeforeAfterLimit(before=50, after=50),
    source_slice_text_bytes=LimitRange(default=4096, hard_max=16384),
    flow_depth=LimitRange(default=4, hard_max=8),
    flow_nodes=LimitRange(default=100, hard_max=200),
    flow_edges=LimitRange(default=200, hard_max=400),
    provenance_records=LimitRange(default=50, hard_max=200),
    completeness_issues=LimitRange(default=100, hard_max=500),
    combined_read_payload_bytes=LimitRange(default=65536, hard_max=262144),
    combined_context_token_estimate=LimitRange(default=8000, hard_max=16000),
    passive_server_execution_seconds_max=5,
    source_artifact_plaintext_bytes_max=None,
    source_authority_aggregate_scan_bytes_max=None,
    normalized_source_lines_max=None,
    source_disclosure_candidates=LimitRange(
        default=SOURCE_DISCLOSURE_CANDIDATES_MAX,
        hard_max=SOURCE_DISCLOSURE_CANDIDATES_MAX,
    ),
    source_disclosure_unique_budget=SourceDisclosureBudgetLimits(
        default=SourceDisclosureBudgetProfile(
            percentage=SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE,
            absolute_cap_bytes=SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES,
        ),
        hard_max=SourceDisclosureBudgetProfile(
            percentage=SOURCE_DISCLOSURE_HARD_PERCENTAGE,
            absolute_cap_bytes=SOURCE_DISCLOSURE_HARD_CAP_BYTES,
        ),
    ),
    source_disclosure_outstanding_plans=LimitRange(
        default=SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS,
        hard_max=SOURCE_DISCLOSURE_HARD_OUTSTANDING_PLANS,
    ),
    source_disclosure_plan_ttl_seconds=LimitRange(
        default=SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS,
        hard_max=SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS,
    ),
)


# The privileged source-tree server has different implemented defaults from the normative target
# above. ``None`` is deliberate for limits that the runtime does not yet enforce; advertising the
# target number there would let a client mistake a planned gate for a served guarantee. The wire
# adapter enforces one exact 256 KiB host-visible response ceiling, so its effective default and hard
# maximum are identical.
PRIVILEGED_EFFECTIVE_LIMITS = EffectiveLimits(
    page_items=LimitRange(default=50, hard_max=100),
    cursor_length_bytes_max=4096,
    filter_literal_scalars_max=256,
    finding_ids_per_batch=LimitRange(default=20, hard_max=20),
    source_lines_before_after_default=BeforeAfterLimit(before=3, after=3),
    source_lines_before_after_max=BeforeAfterLimit(before=50, after=50),
    source_slice_text_bytes=LimitRange(default=16384, hard_max=16384),
    flow_depth=LimitRange(default=8, hard_max=8),
    flow_nodes=LimitRange(default=200, hard_max=200),
    flow_edges=LimitRange(default=400, hard_max=400),
    provenance_records=LimitRange(default=50, hard_max=200),
    completeness_issues=LimitRange(default=100, hard_max=100),
    combined_read_payload_bytes=LimitRange(default=262144, hard_max=262144),
    combined_context_token_estimate=None,
    passive_server_execution_seconds_max=None,
    source_artifact_plaintext_bytes_max=SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    source_authority_aggregate_scan_bytes_max=SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX,
    normalized_source_lines_max=NORMALIZED_SOURCE_LINES_MAX,
    source_disclosure_candidates=LimitRange(
        default=SOURCE_DISCLOSURE_CANDIDATES_MAX,
        hard_max=SOURCE_DISCLOSURE_CANDIDATES_MAX,
    ),
    source_disclosure_unique_budget=SourceDisclosureBudgetLimits(
        default=SourceDisclosureBudgetProfile(
            percentage=SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE,
            absolute_cap_bytes=SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES,
        ),
        hard_max=SourceDisclosureBudgetProfile(
            percentage=SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE,
            absolute_cap_bytes=SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES,
        ),
    ),
    source_disclosure_outstanding_plans=LimitRange(
        default=SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS,
        hard_max=SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS,
    ),
    source_disclosure_plan_ttl_seconds=LimitRange(
        default=SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS,
        hard_max=SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS,
    ),
)
