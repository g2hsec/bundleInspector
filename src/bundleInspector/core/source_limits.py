"""Dependency-neutral source-disclosure and normalized-source limits."""

from __future__ import annotations

__all__ = [
    "AstStorageLimit",
    "CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX",
    "NORMALIZED_SOURCE_LINES_MAX",
    "SOURCE_ARTIFACT_CHUNK_BYTES",
    "SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX",
    "SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX",
    "SOURCE_DISCLOSURE_CANDIDATES_MAX",
    "SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES",
    "SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS",
    "SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE",
    "SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS",
    "SOURCE_DISCLOSURE_HARD_CAP_BYTES",
    "SOURCE_DISCLOSURE_HARD_OUTSTANDING_PLANS",
    "SOURCE_DISCLOSURE_HARD_PERCENTAGE",
    "SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS",
    "source_disclosure_budget",
]

SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX = 64 * 1024 * 1024
# F-05 §8 (F05-4): a JavaScript artifact above SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX is stored as
# authenticated chunks of SOURCE_ARTIFACT_CHUNK_BYTES, up to this size (the first-party storage
# ceiling, `core.collection_limits.FIRST_PARTY_STORAGE_CEILING_BYTES`).
CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX = 1 << 30
SOURCE_ARTIFACT_CHUNK_BYTES = 8 * 1024 * 1024


class AstStorageLimit(ValueError):
    """The optional serialized AST exceeds the artifact store's plaintext budget."""

    code = "ast_persistence_skipped_large"
    message = "The parsed AST exceeds the storage limit and will be rebuilt on resume"


SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX = 64 * 1024 * 1024
NORMALIZED_SOURCE_LINES_MAX = 1_000_000

SOURCE_DISCLOSURE_CANDIDATES_MAX = 20
SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE = 10
SOURCE_DISCLOSURE_HARD_PERCENTAGE = 20
SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES = 64 * 1024
SOURCE_DISCLOSURE_HARD_CAP_BYTES = 256 * 1024
SOURCE_DISCLOSURE_DEFAULT_OUTSTANDING_PLANS = 1
SOURCE_DISCLOSURE_HARD_OUTSTANDING_PLANS = 4
SOURCE_DISCLOSURE_DEFAULT_PLAN_TTL_SECONDS = 30
SOURCE_DISCLOSURE_HARD_PLAN_TTL_SECONDS = 60


def source_disclosure_budget(total_bytes: int, *, hard: bool) -> int:
    """Return the floor-percentage, absolute-cap, never-full unique-byte budget."""

    cap = (
        SOURCE_DISCLOSURE_HARD_CAP_BYTES
        if hard
        else SOURCE_DISCLOSURE_DEFAULT_CAP_BYTES
    )
    percentage = (
        SOURCE_DISCLOSURE_HARD_PERCENTAGE
        if hard
        else SOURCE_DISCLOSURE_DEFAULT_PERCENTAGE
    )
    return max(0, min(cap, (total_bytes * percentage) // 100, total_bytes - 1))
